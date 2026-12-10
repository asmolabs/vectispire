//! **The Rust agent against the Rust server, end to end**, over TCP, on the real database
//! `VECTISPIRE_TEST_DB_URL` names (fails without one, never skips). Each piece has its own tests — the
//! routes in `http.rs`, the agent's decisions against a fake in `vectispire-agent/tests/protocol.rs` —
//! and this is where a wiring between them that nobody exercised would show: the agent's bodies read
//! by the server's readers, its signatures by the server's verifiers, its sealed credential opened
//! with what the dispatch sealed, its findings folded.
//!
//! The executor is `Scripted`, the agent's test executor: the scanners are not ported yet.

#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration as StdDuration;
use vectispire_agent::agent::{Agent, Served};
use vectispire_agent::config::AgentConfig;
use vectispire_agent::executor::{ExecutionError, Scripted};
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::issue::Severity;
use vectispire_domain::scan_artifacts::{DependencyFinding, ScanArtifacts, ScanDuration};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures};

const AGENT: &str = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001";
/// The agent's result-signing seed; its public half is pinned on the agent's row.
const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const DEPLOY_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n";

fn test_key() -> vectispire_crypto::EncryptionKey {
    vectispire_crypto::EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=")
        .expect("key")
}

/// A control plane listening on a port, with a delegated agent whose key is pinned, and one repository
/// scan queued whose deployment key is stored encrypted at rest.
struct Plane {
    db: Database,
    clock: Clock,
    state: AppState,
    url: String,
    key: String,
    repository: i64,
    scan: i64,
}

impl Plane {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_agent_{name}"))
            .await
            .expect("a fresh database");
        let clock = Clock::fixed(Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"));
        let state = AppState::configured(
            db.clone(),
            clock.clone(),
            vec![test_key()],
            Default::default(),
            vectispire_server::outbound::Outbound::unrestricted(),
        )
        .expect("state");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let app = router(state.clone(), None).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

        // The agent: its integration key (scope `agent`), its row, delegated, its signing key pinned.
        let key_id = format!("{}k", &AGENT[..35]);
        let key = format!("zsk_{}", key_id.replace('-', "").repeat(2));
        let hash = vectispire_crypto::hash_password_with(&key, 64, 1, 1).expect("hash");
        fixtures::api_key(&db, &key_id, &key[..12], &hash, "agent", None, clock.now())
            .await
            .expect("key");
        let pinned = vectispire_crypto::attestation::public_key(SEED).expect("public key");
        let agent = fixtures::AgentFixture {
            id: AGENT,
            name: "edge-1",
            key_id: &key_id,
            enabled: true,
            max_concurrent: Some(2),
            signing_public_key: Some(&pinned),
        };
        fixtures::agent(&db, &agent, clock.now())
            .await
            .expect("agent");
        fixtures::execute(
            &db,
            &format!("update t_agent set credentials_mode = 'delegated' where id = '{AGENT}'"),
        )
        .await
        .expect("delegated");

        // A repository cloned over SSH with a deployment key, an active rule set, one scan queued.
        let repository = fixtures::repository(&db, "git@git.example:team/api.git", "api")
            .await
            .expect("repository");
        let ssh_key = "5d2c1a52-6a0e-4a35-9a43-0d3c2b1a0001";
        let sealed = vectispire_crypto::Keyring::from(test_key())
            .seal(
                DEPLOY_KEY,
                &vectispire_crypto::Context::ssh_private_key(ssh_key),
            )
            .expect("seal");
        fixtures::execute(&db, &format!("insert into t_ssh_key (id, name, private_key, created_at) values ('{ssh_key}', 'deploy', '{sealed}', '2026-06-01 12:00:00')"))
            .await
            .expect("ssh key");
        fixtures::execute(
            &db,
            &format!("update t_repository set ssh_key_id = '{ssh_key}' where id = {repository}"),
        )
        .await
        .expect("attach");
        fixtures::execute(
            &db,
            "insert into t_setting (`key`, value) values ('sast_enabled', 'true')",
        )
        .await
        .expect("sast");
        fixtures::execute(
            &db,
            r#"insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_at)
               values ('team rules', '[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: []"}]', 'abc123', 1, 1, 9, true, '2026-06-01 12:00:00')"#,
        )
        .await
        .expect("rules");
        let pending = fixtures::PendingScan {
            repository: Some(repository),
            container: None,
            required_label: None,
            created_at: clock.now() - Duration::minutes(5),
            not_before: None,
        };
        let scan = fixtures::pending_scan(&db, &pending).await.expect("scan");
        Self {
            db,
            clock,
            state,
            url: format!("http://{address}"),
            key,
            repository,
            scan,
        }
    }

    /// The agent, configured as an operator would, its loop running at a test's pace.
    fn agent(&self, executor: Scripted) -> Agent<Scripted> {
        let vars = [
            ("VECTISPIRE_AGENT_URL", self.url.clone()),
            ("VECTISPIRE_AGENT_TOKEN", self.key.clone()),
            ("VECTISPIRE_AGENT_SIGNING_KEY", SEED.to_owned()),
        ];
        let mut config = AgentConfig::from_lookup(
            &|n| vars.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone()),
            &|_| None,
        )
        .expect("config");
        config.timing.claim_wait = StdDuration::from_secs(1);
        config.timing.retry_delay = StdDuration::from_millis(200);
        config.timing.heartbeat = StdDuration::from_millis(100);
        Agent::new(&config, executor, 1_790_380_800_000).expect("agent")
    }

    async fn text(&self, sql: &str) -> String {
        fixtures::texts(&self.db, sql)
            .await
            .expect("query")
            .into_iter()
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_owned()
    }

    async fn status(&self) -> String {
        self.text(&format!(
            "select status from t_scan where id = {}",
            self.scan
        ))
        .await
    }

    async fn claimed_by_the_agent(&self) -> bool {
        self.text(&format!(
            "select coalesce(claimed_by, '-') from t_scan where id = {}",
            self.scan
        ))
        .await
            == AGENT
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!("select description from t_audit_log where operation_type = '{operation}' and resource_id = '{}'", self.scan),
        )
        .await
        .expect("audit")
    }
}

async fn wait_until<F: std::future::Future<Output = bool>>(mut condition: impl FnMut() -> F) {
    while !condition().await {
        tokio::time::sleep(StdDuration::from_millis(25)).await;
    }
}

/// Announces, then serves until `stop` completes — bounded, so a loop that never stops fails the test.
///
/// `stop` runs **beside** the loop, not inside it: the loop polls its stop only between claims (a claim
/// in flight is let finish, as Java's), and a test's condition must watch the database all along.
async fn run(agent: &Agent<Scripted>, stop: impl std::future::Future<Output = ()>) -> Served {
    agent
        .announce("e2e-host", "linux", "test")
        .await
        .expect("announced");
    let (stopped, told) = tokio::sync::oneshot::channel::<()>();
    let watching = async {
        stop.await;
        let _ = stopped.send(());
    };
    let serving = agent.serve(async {
        let _ = told.await;
    });
    let (served, ()) = tokio::time::timeout(StdDuration::from_secs(60), async {
        tokio::join!(serving, watching)
    })
    .await
    .expect("the agent stops");
    served.expect("served")
}

fn one_vulnerability() -> ScanArtifacts {
    ScanArtifacts {
        sbom: None,
        project: None,
        languages: None,
        dependencies: Some(vec![DependencyFinding {
            identifier: Some("CVE-2024-0001".into()),
            severity: Severity::High,
            package_name: Some("log4j-core".into()),
            installed_version: Some("2.14.0".into()),
            fix_versions: Some("2.17.1".into()),
            description: Some("JNDI lookup".into()),
            reference_url: None,
            purl: Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0".into()),
        }]),
        secrets: Some(Vec::new()),
        iac: None,
        sast: None,
        api_endpoints: None,
        api_contracts: None,
        plugins: Vec::new(),
        failures: Vec::new(),
        duration: Some(ScanDuration::from_millis(12_500)),
    }
}

#[tokio::test]
async fn the_agent_claims_beats_opens_its_credential_and_its_signed_result_completes_the_scan() {
    let plane = Plane::new("completed").await;
    let agent = plane.agent(
        Scripted::answering(Ok(one_vulnerability()))
            .after(StdDuration::from_millis(1_500))
            .fetching_rules(),
    );

    let renewed = std::sync::atomic::AtomicBool::new(false);
    let served = run(&agent, async {
        // Claimed: the clock moves a minute, and only a heartbeat renews the lease from it.
        wait_until(|| async { plane.status().await == "scanning" }).await;
        plane.clock.advance(Duration::minutes(1));
        // The claim leased it until 12:20; a beat under the advanced clock, until 12:21.
        let lease = format!(
            "select count(*) from t_scan where id = {} and lease_expires_at > {}",
            plane.scan,
            plane.instant("2026-06-01 12:20:30")
        );
        wait_until(|| async {
            if fixtures::scalar(&plane.db, &lease).await.expect("lease") == 1 {
                renewed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            plane.status().await != "scanning"
        })
        .await;
    })
    .await;

    assert!(
        renewed.load(std::sync::atomic::Ordering::SeqCst),
        "a heartbeat renewed the lease while the scan ran"
    );
    assert_eq!(
        served,
        Served {
            completed: 1,
            failed: 0,
            abandoned: 0
        }
    );
    // The sealing key was announced signed and verified, and the deployment key reached the executor
    // through its envelope — never in the clear.
    assert_eq!(
        plane
            .audited_agent("AGENT_SEALING_KEY_ACCEPTED")
            .await
            .len(),
        1
    );
    let seen = agent.executor().seen();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].scan_id, seen[0].attempt), (plane.scan, 1));
    assert_eq!(
        seen[0]
            .deployment_key
            .as_ref()
            .map(vectispire_domain::secret::Secret::expose),
        Some(DEPLOY_KEY)
    );
    assert_eq!(
        seen[0].rule_files,
        Some(1),
        "the task's rule set, fetched by its hash"
    );
    // The scan completed, its finding folded into the backlog.
    assert_eq!(
        plane
            .text(&format!(
                "select concat(status, '|', findings_count, '|', duration_ms, '|', coalesce(claimed_by, 'released')) from t_scan where id = {}",
                plane.scan
            ))
            .await,
        "completed|1|12500|released"
    );
    let issues = fixtures::pairs(
        &plane.db,
        &format!(
            "select identifier, state from t_issue where repo_id = {}",
            plane.repository
        ),
    )
    .await
    .expect("issues");
    assert_eq!(issues, [("CVE-2024-0001".to_owned(), "open".to_owned())]);
    // Accepted as attested: the server verified the agent's signature over the bytes it sent.
    vectispire_server::relay::relay(&plane.state, 20).await;
    let accepted = plane.audited("AGENT_RESULT_SUBMITTED").await;
    assert_eq!(accepted.len(), 1);
    assert!(
        accepted[0].contains(", attestation verified."),
        "{}",
        accepted[0]
    );
}

#[tokio::test]
async fn a_lease_taken_over_aborts_the_scan_and_nothing_is_handed_back() {
    let plane = Plane::new("lost_lease").await;
    let agent = plane
        .agent(Scripted::answering(Ok(one_vulnerability())).after(StdDuration::from_secs(120)));
    let started = std::time::Instant::now();

    let served = run(&agent, async {
        wait_until(|| plane.claimed_by_the_agent()).await;
        // Another worker took the scan over, as the lapsed-lease sweep would have handed it on.
        fixtures::execute(
            &plane.db,
            &format!(
                "update t_scan set claimed_by = 'another-worker' where id = {}",
                plane.scan
            ),
        )
        .await
        .expect("take over");
    })
    .await;

    assert_eq!(
        served,
        Served {
            completed: 0,
            failed: 0,
            abandoned: 1
        }
    );
    assert!(
        started.elapsed() < StdDuration::from_secs(30),
        "aborted at the refused heartbeat, not run to its end"
    );
    assert_eq!(
        plane
            .text(&format!(
                "select concat(status, '|', claimed_by) from t_scan where id = {}",
                plane.scan
            ))
            .await,
        "scanning|another-worker",
        "the successor's, untouched"
    );
    let issues = fixtures::scalar(
        &plane.db,
        &format!(
            "select count(*) from t_issue where repo_id = {}",
            plane.repository
        ),
    )
    .await
    .expect("issues");
    assert_eq!(issues, 0, "no result folded");
    assert!(plane.audited("AGENT_SCAN_FAILED").await.is_empty());
}

#[tokio::test]
async fn a_scan_that_cannot_run_is_reported_signed_and_fails_with_its_reason() {
    let plane = Plane::new("failure").await;
    let agent = plane.agent(Scripted::answering(Err(ExecutionError::permanent(
        format!("The clone was refused: the host key of git.example changed (key {DEPLOY_KEY})"),
    ))));

    let served = run(&agent, async {
        wait_until(|| async { plane.status().await == "failed" }).await;
    })
    .await;

    assert_eq!(
        served,
        Served {
            completed: 0,
            failed: 1,
            abandoned: 0
        }
    );
    // The opened key masked by value, before the private-key pattern could see it: Java's order.
    let error = plane
        .text(&format!(
            "select error from t_scan where id = {}",
            plane.scan
        ))
        .await;
    assert_eq!(
        error,
        "Attempt 1 of 3 could not run on agent \"edge-1\", and another attempt would meet the same refusal: The clone \
         was refused: the host key of git.example changed (key *** )"
    );
    assert_eq!(
        plane.audited("AGENT_SCAN_FAILED").await,
        [
            "Agent \"edge-1\" reported it could not run attempt 1 of 3 of the scan, a permanent failure, attestation \
          verified; the scan failed."
        ]
    );
}

impl Plane {
    /// A UTC instant as a literal both engines compare with their timestamp column.
    fn instant(&self, at: &str) -> String {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL").unwrap_or_default();
        if url.starts_with("postgres") {
            format!("timestamptz '{at}+00'")
        } else {
            format!("timestamp '{at}'")
        }
    }

    /// Audit entries about the agent itself (its sealing key), not about the scan.
    async fn audited_agent(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!("select description from t_audit_log where operation_type = '{operation}' and resource_id = '{AGENT}'"),
        )
        .await
        .expect("audit")
    }
}
