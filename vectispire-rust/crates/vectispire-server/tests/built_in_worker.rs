//! The built-in worker on a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `ScanDispatcherTest` cases about the worker, `CredentialedBacklogTest`, `UnroutableWorkerTest`,
//! `AgentExecutorsRoutesTest`'s built-in worker and `MaintenanceJobsTest`'s composition: what `main` starts
//! claims a queued scan and completes it through the agents' result path, the task's credential reaches the
//! executor in the clear and nowhere else, a daemon that does not answer claims nothing and the screen says
//! why, the worker's room is its own, a failure ends the attempt as an agent's report does, and the worker
//! counts as an executor while it runs. Fails without the URL; the executor is the agent crate's test one
//! (`Scripted`), the real one is `built_in_worker_docker.rs`'s.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration as StdDuration;
use tower::ServiceExt as _;
use vectispire_domain::agent::ExecutorTarget;
use vectispire_domain::agent_activity::Say;
use vectispire_domain::failure::FailureKind;
use vectispire_domain::issue::Severity;
use vectispire_domain::role::Role;
use vectispire_domain::scan_artifacts::{DependencyFinding, ScanArtifacts, ScanDuration};
use vectispire_domain::task::Step;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_scanning::executor::{
    Assignment, ExecutionError, Executor, Probe, Scripted, Supplies,
};
use vectispire_server::clock::Clock;
use vectispire_server::worker::{BuiltInWorker, Dispatched, ScanExecutor, WorkerSettings};
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, users};

const PASSWORD: &str = "a long enough passphrase";
const DEPLOY_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n";
const SSH_KEY: &str = "5d2c1a52-6a0e-4a35-9a43-0d3c2b1a0009";
const TOKEN_ID: &str = "7e2c1a52-6a0e-4a35-9a43-0d3c2b1a0009";
const HTTPS_TOKEN: &str = "glpat-clear-only-here";

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn test_key() -> vectispire_crypto::EncryptionKey {
    vectispire_crypto::EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=")
        .expect("key")
}

fn one_vulnerability() -> ScanArtifacts {
    ScanArtifacts {
        asvs_excerpts: None,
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
        duration: Some(ScanDuration::from_millis(1_000)),
        evidence: None,
    }
}

fn settings(max_concurrent: u32, labels: &[&str]) -> WorkerSettings {
    WorkerSettings {
        enabled: true,
        max_concurrent,
        labels: labels.iter().map(|l| (*l).to_owned()).collect(),
        interval: StdDuration::from_millis(50),
    }
}

/// An executor whose daemon answers or not, as the test says, and that records what it ran.
#[derive(Debug, Default)]
struct Switchable {
    down: AtomicBool,
    ran: std::sync::Mutex<Vec<i64>>,
}

impl Executor for Switchable {
    fn kind(&self) -> &'static str {
        "docker"
    }

    async fn probe(&self) -> Probe {
        Probe {
            targets: [ExecutorTarget::Repository, ExecutorTarget::Container].into(),
            unavailable: self
                .down
                .load(Ordering::SeqCst)
                .then(|| "The Docker daemon did not answer a ping: refused".to_owned()),
        }
    }

    async fn run(
        &self,
        assignment: &Assignment,
        _: &Supplies,
    ) -> Result<ScanArtifacts, ExecutionError> {
        self.ran.lock().expect("lock").push(assignment.scan_id);
        Ok(one_vulnerability())
    }
}

/// An executor that, running its first scan, hands the next one to another worker — the takeover a round
/// must notice before it runs that scan.
#[derive(Debug)]
struct TakingOver {
    db: Database,
    next: i64,
    ran: std::sync::Mutex<Vec<i64>>,
}

impl Executor for TakingOver {
    fn kind(&self) -> &'static str {
        "docker"
    }

    async fn probe(&self) -> Probe {
        Probe {
            targets: [ExecutorTarget::Repository].into(),
            unavailable: None,
        }
    }

    async fn run(
        &self,
        assignment: &Assignment,
        _: &Supplies,
    ) -> Result<ScanArtifacts, ExecutionError> {
        self.ran.lock().expect("lock").push(assignment.scan_id);
        fixtures::execute(
            &self.db,
            &format!(
                "update t_scan set claimed_by = 'elsewhere/0000' where id = {}",
                self.next
            ),
        )
        .await
        .expect("taken over");
        Ok(one_vulnerability())
    }
}

struct Plane {
    db: Database,
    state: AppState,
    router: Router,
}

impl Plane {
    async fn new(name: &str, worker: Option<(Arc<dyn ScanExecutor>, WorkerSettings)>) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_worker_{name}"))
            .await
            .expect("a fresh database");
        let worker = worker.map_or_else(BuiltInWorker::off, |(executor, settings)| {
            BuiltInWorker::on(executor, settings)
        });
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![test_key()])
            .worker(worker)
            .build()
            .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        Self { db, state, router }
    }

    async fn repository(&self, url: &str) -> i64 {
        fixtures::repository(&self.db, url, "api")
            .await
            .expect("repository")
    }

    async fn pending(&self, repository: i64, label: Option<&str>) -> i64 {
        fixtures::pending_scan(
            &self.db,
            &fixtures::PendingScan {
                repository: Some(repository),
                container: None,
                required_label: label,
                created_at: now() - Duration::minutes(5),
                not_before: None,
            },
        )
        .await
        .expect("scan")
    }

    /// The repository's deployment key and HTTPS token, sealed at rest as the credentials screen stores them.
    async fn credentials(&self, repository: i64) {
        let key = vectispire_crypto::Keyring::from(test_key())
            .seal(
                DEPLOY_KEY,
                &vectispire_crypto::Context::ssh_private_key(SSH_KEY),
            )
            .expect("seal");
        let token = vectispire_crypto::Keyring::from(test_key())
            .seal(
                HTTPS_TOKEN,
                &vectispire_crypto::Context::git_token(TOKEN_ID, "gitlab.example.org"),
            )
            .expect("seal");
        self.sql(&format!("insert into t_ssh_key (id, name, private_key, created_at) values ('{SSH_KEY}', 'deploy', '{key}', '2026-06-01 12:00:00')")).await;
        self.sql(&format!("insert into t_git_token (id, name, host, username, token, created_at) values ('{TOKEN_ID}', 'ci', 'gitlab.example.org', 'oauth2', '{token}', '2026-06-01 12:00:00')")).await;
        self.sql(&format!(
            "update t_repository set ssh_key_id = '{SSH_KEY}', https_token_id = '{TOKEN_ID}' where id = {repository}"
        ))
        .await;
    }

    async fn sql(&self, sql: &str) {
        fixtures::execute(&self.db, sql).await.expect(sql);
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

    async fn scan(&self, id: i64) -> (String, String, String) {
        let status = self
            .text(&format!("select status from t_scan where id = {id}"))
            .await;
        let error = self
            .text(&format!(
                "select coalesce(error, '') from t_scan where id = {id}"
            ))
            .await;
        let claimed = self
            .text(&format!(
                "select coalesce(claimed_by, '') from t_scan where id = {id}"
            ))
            .await;
        (status, error, claimed)
    }

    async fn admin(&self) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, "admin", None, Role::Admin, &hash, false, now())
            .await
            .expect("account");
        let (status, body) = self
            .call(
                None,
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({"username": "admin", "password": PASSWORD})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, "admin")
            .await
            .expect("the second factor proved");
        body["token"].as_str().expect("token").to_owned()
    }

    async fn call(
        &self,
        token: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

#[tokio::test]
async fn what_main_starts_claims_a_queued_scan_and_folds_it_as_an_agent_s_result() {
    let executor = Arc::new(Scripted::answering(Ok(one_vulnerability())));
    let plane = Plane::new("composition", Some((executor.clone(), settings(2, &[])))).await;
    let repository = plane
        .repository("https://git.example.org/team/api.git")
        .await;
    let scan = plane.pending(repository, None).await;

    let jobs = vectispire_server::maintenance::spawn(&plane.state);
    let names: Vec<&str> = jobs.iter().map(|job| job.name).collect();
    let finished = tokio::time::timeout(StdDuration::from_secs(30), async {
        while plane.scan(scan).await.0 != "completed" {
            tokio::time::sleep(StdDuration::from_millis(50)).await;
        }
    })
    .await;
    for job in &jobs {
        job.handle.abort();
    }
    finished.expect("the queued scan completes");
    assert!(names.contains(&"built-in-worker"), "{names:?}");
    assert!(names.contains(&"credentialed-backlog"), "{names:?}");

    let (_, error, claimed) = plane.scan(scan).await;
    assert_eq!((error.as_str(), claimed.as_str()), ("", ""));
    assert_eq!(executor.seen().len(), 1);
    // Folded as an agent's result is: the finding filed as an open issue of the repository.
    assert_eq!(
        plane
            .text(&format!(
                "select identifier from t_issue where repo_id = {repository} and state = 'open'"
            ))
            .await,
        "CVE-2024-0001"
    );

    let admin = plane.admin().await;
    let (status, body) = plane
        .call(
            Some(&admin),
            Method::GET,
            "/api/v1/admin/agents/built-in-worker",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "enabled": true,
            "runsScans": true,
            "executors": [{"kind": "docker", "available": true, "targets": ["repository", "container"], "detail": null}],
            "checkedAt": "2026-06-01T12:00:00Z"
        })
    );
}

#[tokio::test]
async fn switched_off_it_claims_nothing_and_counts_as_nobody() {
    let plane = Plane::new("off", None).await;
    let repository = plane
        .repository("https://git.example.org/team/api.git")
        .await;
    let scan = plane.pending(repository, None).await;
    assert_eq!(
        vectispire_server::worker::round(&plane.state).await,
        Dispatched::default()
    );
    assert_eq!(plane.scan(scan).await.0, "pending");
    assert!(plane.state.work.worker.taker().is_none());
}

#[tokio::test]
async fn the_worker_runs_the_whole_task_with_its_credentials_in_the_clear_and_its_rules_read_here()
{
    let executor = Arc::new(Scripted::answering(Ok(one_vulnerability())).fetching_rules());
    let plane = Plane::new("clear", Some((executor.clone(), settings(2, &[])))).await;
    let repository = plane
        .repository("https://gitlab.example.org/team/api.git")
        .await;
    plane.credentials(repository).await;
    // Java's switch left off, as a converted database may carry it: the task asks for Semgrep all the same.
    plane
        .sql("insert into t_setting (`key`, value) values ('sast_enabled', 'false')")
        .await;
    plane
        .sql(r#"insert into t_semgrep_rule_set (name, files, content_hash, rule_count, file_count, size_bytes, is_active, uploaded_at)
               values ('team rules', '[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules: []"},{"path":"rule-0002.yaml","originalName":"go/x.yaml","content":"rules: []"}]', 'abc123', 2, 2, 18, true, '2026-06-01 12:00:00')"#)
        .await;
    let scan = plane.pending(repository, None).await;

    let done = vectispire_server::worker::round(&plane.state).await;
    assert_eq!(
        done,
        Dispatched {
            claimed: 1,
            completed: 1,
            failed: 0
        }
    );
    let seen = executor.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].scan_id, scan);
    assert_eq!(seen[0].attempt, 1);
    assert_eq!(
        seen[0]
            .deployment_key
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some(DEPLOY_KEY)
    );
    assert_eq!(
        seen[0]
            .https_token
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
        Some(HTTPS_TOKEN)
    );
    assert_eq!(
        seen[0].rule_files,
        Some(2),
        "the active set, read from the tables"
    );
    assert_eq!(
        seen[0].steps,
        BTreeSet::from([Step::Dependencies, Step::Secrets, Step::Iac, Step::Sast])
    );
    assert_eq!(plane.scan(scan).await.0, "completed");
    // Nothing left this process: no credential is recorded as delegated.
    assert_eq!(
        fixtures::scalar(
            &plane.db,
            "select count(*) from t_audit_log where operation_type = 'AGENT_CREDENTIAL_SENT'"
        )
        .await
        .expect("count"),
        0
    );
}

#[tokio::test]
async fn a_daemon_that_does_not_answer_claims_nothing_and_the_screen_says_why() {
    let executor = Arc::new(Switchable::default());
    executor.down.store(true, Ordering::SeqCst);
    let plane = Plane::new("down", Some((executor.clone(), settings(3, &[])))).await;
    let repository = plane
        .repository("https://git.example.org/team/api.git")
        .await;
    let scan = plane.pending(repository, None).await;
    assert_eq!(
        plane.state.work.worker.state().checked_at,
        None,
        "nothing asked before the first round"
    );

    assert_eq!(
        vectispire_server::worker::round(&plane.state).await,
        Dispatched::default()
    );
    assert_eq!(plane.scan(scan).await.0, "pending");
    assert_eq!(
        fixtures::scalar(
            &plane.db,
            &format!("select count(*) from t_scan where id = {scan} and attempts = 0")
        )
        .await
        .expect("attempts"),
        1,
        "no attempt spent on a claim it could not run"
    );
    let said = plane.state.work.worker.state();
    assert!(!said.executors[0].available);
    assert!(
        said.executors[0]
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("did not answer a ping")),
        "{said:?}"
    );
    assert!(
        plane
            .state
            .work
            .worker
            .taker()
            .expect("runs")
            .targets
            .is_empty(),
        "the activity offers it nothing while its daemon is down"
    );

    executor.down.store(false, Ordering::SeqCst);
    assert_eq!(
        vectispire_server::worker::round(&plane.state)
            .await
            .completed,
        1,
        "back: the next round claims again"
    );
    assert_eq!(*executor.ran.lock().expect("lock"), vec![scan]);
}

#[tokio::test]
async fn its_room_is_its_limit_less_its_own_scans_whatever_the_agents_run() {
    let executor = Arc::new(Switchable::default());
    let plane = Plane::new("room", Some((executor.clone(), settings(1, &[])))).await;
    let repository = plane
        .repository("https://git.example.org/team/api.git")
        .await;
    // An agent holds two scans: none of them is the worker's.
    for _ in 0..2 {
        fixtures::claimed_scan(
            &plane.db,
            repository,
            "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0001",
            1,
            now() + Duration::minutes(10),
            now(),
        )
        .await
        .expect("held by an agent");
    }
    let first = plane.pending(repository, None).await;
    let second = plane.pending(repository, None).await;
    assert_eq!(
        vectispire_server::worker::round(&plane.state).await.claimed,
        1
    );
    assert_eq!(*executor.ran.lock().expect("lock"), vec![first]);

    // Holding one of its own, it has no room left.
    let identity = plane.state.work.worker.identity().expect("runs").to_owned();
    plane
        .sql(&format!(
            "update t_scan set status = 'scanning', claimed_by = '{identity}', claimed_at = '2026-06-01 12:00:00', lease_expires_at = '2026-06-01 12:10:00' where id = {first}"
        ))
        .await;
    assert_eq!(
        vectispire_server::worker::round(&plane.state).await,
        Dispatched::default()
    );
    assert_eq!(plane.scan(second).await.0, "pending");
}

#[tokio::test]
async fn it_serves_its_own_labels_only() {
    let executor = Arc::new(Switchable::default());
    let plane = Plane::new("labels", Some((executor.clone(), settings(4, &["dmz"])))).await;
    let repository = plane
        .repository("https://git.example.org/team/api.git")
        .await;
    let dmz = plane.pending(repository, Some("dmz")).await;
    let gpu = plane.pending(repository, Some("gpu")).await;
    let any = plane.pending(repository, None).await;
    assert_eq!(
        vectispire_server::worker::round(&plane.state).await.claimed,
        2
    );
    let mut ran = executor.ran.lock().expect("lock").clone();
    ran.sort_unstable();
    assert_eq!(ran, vec![dmz, any]);
    assert_eq!(plane.scan(gpu).await.0, "pending");

    let admin = plane.admin().await;
    let (_, body) = plane
        .call(
            Some(&admin),
            Method::GET,
            "/api/v1/admin/agents/non-routables",
            None,
        )
        .await;
    assert_eq!(
        body,
        json!([{"label": "gpu", "queued": 1}]),
        "dmz is the worker's"
    );
}

#[tokio::test]
async fn a_run_that_fails_ends_its_attempt_as_an_agent_s_report_does_scrubbed_of_its_secrets() {
    let transient = Arc::new(Scripted::answering(Err(ExecutionError::transient(
        format!(
            "Cannot connect to the Docker daemon while cloning with {DEPLOY_KEY} and {HTTPS_TOKEN}"
        ),
    ))));
    let plane = Plane::new("failure", Some((transient, settings(2, &[])))).await;
    let repository = plane
        .repository("https://gitlab.example.org/team/api.git")
        .await;
    plane.credentials(repository).await;
    let scan = plane.pending(repository, None).await;
    assert_eq!(
        vectispire_server::worker::round(&plane.state).await.failed,
        1
    );
    let (status, error, claimed) = plane.scan(scan).await;
    assert_eq!((status.as_str(), claimed.as_str()), ("pending", ""));
    assert!(
        error.starts_with("Attempt 1 of 3 could not run on the built-in worker; the scan is back in the queue, not before 2026-06-01T12:01:00Z: Cannot connect to the Docker daemon"),
        "{error}"
    );
    assert!(
        !error.contains("b3BlbnNzaC1rZXktdjE") && !error.contains(HTTPS_TOKEN),
        "{error}"
    );

    let permanent = Arc::new(Scripted::answering(Err(ExecutionError {
        kind: FailureKind::Permanent,
        reason: "The host key has changed.".into(),
    })));
    let plane = Plane::new("permanent", Some((permanent, settings(2, &[])))).await;
    let repository = plane
        .repository("https://gitlab.example.org/team/api.git")
        .await;
    let scan = plane.pending(repository, None).await;
    vectispire_server::worker::round(&plane.state).await;
    let (status, error, _) = plane.scan(scan).await;
    assert_eq!(status, "failed");
    assert_eq!(
        error,
        "Attempt 1 of 3 could not run on the built-in worker, and another attempt would meet the same refusal: The host key has changed."
    );
}

#[tokio::test]
async fn a_task_this_control_plane_will_not_build_fails_the_scan_for_good_unrun() {
    let executor = Arc::new(Switchable::default());
    let plane = Plane::new("refused", Some((executor.clone(), settings(2, &[])))).await;
    let repository = plane
        .repository("https://gitlab.example.org/team/api.git")
        .await;
    plane.credentials(repository).await;
    // Sealed under a key this control plane does not hold: no later attempt opens it.
    let elsewhere =
        vectispire_crypto::EncryptionKey::derive("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=")
            .expect("key");
    let sealed = vectispire_crypto::Keyring::from(elsewhere)
        .seal(
            DEPLOY_KEY,
            &vectispire_crypto::Context::ssh_private_key(SSH_KEY),
        )
        .expect("seal");
    plane
        .sql(&format!(
            "update t_ssh_key set private_key = '{sealed}' where id = '{SSH_KEY}'"
        ))
        .await;
    let scan = plane.pending(repository, None).await;
    vectispire_server::worker::round(&plane.state).await;
    let (status, error, _) = plane.scan(scan).await;
    assert_eq!(status, "failed");
    assert_eq!(
        error,
        "Attempt 1 of 3 could not run on the built-in worker, and another attempt would meet the same refusal: The SSH key \"deploy\" cannot be decrypted by any configured encryption key."
    );
    assert!(executor.ran.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn a_scan_taken_over_before_its_turn_in_the_round_is_not_run() {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL").expect("VECTISPIRE_TEST_DB_URL");
    let db = fixtures::migrated_database(&url, "vectispire_rust_worker_takeover")
        .await
        .expect("database");
    let repository = fixtures::repository(&db, "https://git.example.org/team/api.git", "api")
        .await
        .expect("repository");
    let pending = |minutes: i64| fixtures::PendingScan {
        repository: Some(repository),
        container: None,
        required_label: None,
        created_at: now() - Duration::minutes(minutes),
        not_before: None,
    };
    let first = fixtures::pending_scan(&db, &pending(10))
        .await
        .expect("first");
    let second = fixtures::pending_scan(&db, &pending(5))
        .await
        .expect("second");
    let executor = Arc::new(TakingOver {
        db: db.clone(),
        next: second,
        ran: std::sync::Mutex::default(),
    });
    let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![test_key()])
        .worker(BuiltInWorker::on(executor.clone(), settings(2, &[])))
        .build()
        .expect("state");

    let done = vectispire_server::worker::round(&state).await;
    assert_eq!((done.claimed, done.completed), (2, 1));
    assert_eq!(*executor.ran.lock().expect("lock"), vec![first]);
    let claimant = fixtures::texts(
        &db,
        &format!("select claimed_by from t_scan where id = {second}"),
    )
    .await
    .expect("claimant");
    assert_eq!(
        claimant,
        vec!["elsewhere/0000".to_owned()],
        "left to its new owner"
    );
}

#[tokio::test]
async fn the_credentialed_backlog_counts_the_worker_while_it_runs_and_the_log_says_it_once() {
    let plane = Plane::new("backlog_off", None).await;
    let repository = plane
        .repository("https://gitlab.example.org/team/api.git")
        .await;
    plane.credentials(repository).await;
    let scan = plane.pending(repository, None).await;
    let admin = plane.admin().await;
    let (_, body) = plane
        .call(
            Some(&admin),
            Method::GET,
            "/api/v1/admin/agents/credentialed-backlog",
            None,
        )
        .await;
    assert_eq!(body, json!({"scans": 1, "labels": [""], "keptAgents": []}));

    let mut said = vectispire_domain::agent_activity::BacklogWarning::default();
    assert_eq!(
        vectispire_server::credentialed_backlog::look(&plane.state, &mut said).await,
        Say::Warning
    );
    assert_eq!(
        vectispire_server::credentialed_backlog::look(&plane.state, &mut said).await,
        Say::Nothing
    );
    plane
        .sql(&format!("delete from t_scan where id = {scan}"))
        .await;
    assert_eq!(
        vectispire_server::credentialed_backlog::look(&plane.state, &mut said).await,
        Say::Cleared
    );

    // Running, the worker is handed every credential: nothing waits for want of an executor.
    let executor = Arc::new(Switchable::default());
    executor.down.store(true, Ordering::SeqCst);
    let plane = Plane::new("backlog_on", Some((executor, settings(1, &[])))).await;
    let repository = plane
        .repository("https://gitlab.example.org/team/api.git")
        .await;
    plane.credentials(repository).await;
    plane.pending(repository, None).await;
    let admin = plane.admin().await;
    let (_, body) = plane
        .call(
            Some(&admin),
            Method::GET,
            "/api/v1/admin/agents/credentialed-backlog",
            None,
        )
        .await;
    assert_eq!(
        body["scans"], 0,
        "an executor that is up or down is the agents screen's question: {body}"
    );
}
