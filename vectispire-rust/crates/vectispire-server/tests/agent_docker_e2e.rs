//! **A real scan, end to end**: the Rust agent, its executor composed from its configuration exactly as
//! the binary composes it (`Chosen::from_config`, Docker), claims a repository scan from the Rust server on
//! the real database `VECTISPIRE_TEST_DB_URL` names, clones the repository a local `git daemon` serves over
//! `git://`, runs syft, grype, gitleaks, checkov and semgrep with the pinned images on the real daemon, and
//! hands back a signed result the server folds into the backlog.
//!
//! `--features agent-docker-tests` (database and Docker): fails without either, never skips.

#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration as StdDuration;
use vectispire_agent::agent::{Agent, Served};
use vectispire_agent::config::AgentConfig;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_scanning::Chosen;
use vectispire_scanning::workspace::{private_directory, remove_tree};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures};

const AGENT: &str = "6f1c1a52-6a0e-4a35-9a43-0d3c2b1a0002";
const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

fn test_key() -> vectispire_crypto::EncryptionKey {
    vectispire_crypto::EncryptionKey::derive("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=")
        .expect("key")
}

/// A repository a scanner finds something in — the secret assembled here, so that this file holds none.
fn fill(into: &Path) {
    let key = format!("{}{}", "AKIA", "Z7QW3RTYUIOPLKJH");
    std::fs::create_dir_all(into.join("app")).expect("app");
    std::fs::create_dir_all(into.join("infra")).expect("infra");
    std::fs::write(
        into.join("app/config.py"),
        format!(
            "AWS_ACCESS_KEY_ID = \"{key}\"\n\n\ndef run(expression):\n    return eval(expression)\n"
        ),
    )
    .expect("config.py");
    std::fs::write(into.join("requirements.txt"), "django==1.11.0\n").expect("requirements");
    std::fs::write(
        into.join("infra/main.tf"),
        "resource \"aws_s3_bucket\" \"data\" {\n  bucket = \"shop-data\"\n  acl    = \"public-read\"\n}\n",
    )
    .expect("main.tf");
}

/// The fixture on `main` in a bare repository, served by a `git daemon` on the loopback — this test's
/// child, stopped by its own PID.
struct GitDaemon {
    url: String,
    root: PathBuf,
    daemon: std::process::Child,
}

impl GitDaemon {
    fn start() -> Self {
        let root = private_directory(&std::env::temp_dir(), "vectispire-rust-agent-test-git-")
            .expect("root");
        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("work");
        fill(&work);
        let git = |args: &[&str], at: &Path| {
            let done = Command::new("git")
                .args([
                    "-c",
                    "user.name=fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "-c",
                    "init.defaultBranch=main",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .current_dir(at)
                .output()
                .expect("git runs");
            assert!(
                done.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&done.stderr)
            );
        };
        git(&["init", "-q"], &work);
        git(&["add", "-A"], &work);
        git(&["commit", "-q", "-m", "fixture"], &work);
        git(&["clone", "-q", "--bare", "work", "repo.git"], &root);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("port")
            .port();
        let daemon = Command::new("git")
            .args([
                "daemon",
                "--export-all",
                "--reuseaddr",
                "--listen=127.0.0.1",
            ])
            .arg(format!("--port={port}"))
            .arg(format!("--base-path={}", root.display()))
            .arg(&root)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("git daemon");
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(StdDuration::from_millis(50));
        }
        Self {
            url: format!("git://127.0.0.1:{port}/repo.git"),
            root,
            daemon,
        }
    }
}

impl Drop for GitDaemon {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        remove_tree(&self.root);
    }
}

struct Plane {
    db: Database,
    url: String,
    key: String,
    repository: i64,
    scan: i64,
}

impl Plane {
    async fn new(name: &str, repository_url: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_agent_docker_{name}"))
            .await
            .expect("a fresh database");
        let clock = Clock::fixed(Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"));
        let state = AppState::builder(db.clone(), clock.clone(), vec![test_key()])
            .build()
            .expect("state");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let app = router(state.clone(), None).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

        let key_id = format!("{}k", &AGENT[..35]);
        let key = format!("zsk_{}", key_id.replace('-', "").repeat(2));
        let hash = vectispire_crypto::hash_password_with(&key, 64, 1, 1).expect("hash");
        fixtures::api_key(&db, &key_id, &key[..12], &hash, "agent", None, clock.now())
            .await
            .expect("key");
        let pinned = vectispire_crypto::attestation::public_key(SEED).expect("public key");
        fixtures::agent(
            &db,
            &fixtures::AgentFixture {
                id: AGENT,
                name: "edge-docker",
                key_id: &key_id,
                enabled: true,
                max_concurrent: Some(1),
                signing_public_key: Some(&pinned),
            },
            clock.now(),
        )
        .await
        .expect("agent");
        let repository = fixtures::repository(&db, repository_url, "shop")
            .await
            .expect("repository");
        fixtures::execute(
            &db,
            "insert into t_setting (`key`, value) values ('sast_enabled', 'true')",
        )
        .await
        .expect("sast");
        let scan = fixtures::pending_scan(
            &db,
            &fixtures::PendingScan {
                repository: Some(repository),
                container: None,
                required_label: None,
                created_at: clock.now() - Duration::minutes(5),
                not_before: None,
            },
        )
        .await
        .expect("scan");
        Self {
            db,
            url: format!("http://{address}"),
            key,
            repository,
            scan,
        }
    }

    /// The agent as the binary builds it: its configuration from the environment's names, its executor
    /// chosen from that configuration.
    async fn agent(&self) -> Agent<Chosen> {
        let vars = [
            ("VECTISPIRE_AGENT_URL", self.url.clone()),
            ("VECTISPIRE_AGENT_TOKEN", self.key.clone()),
            ("VECTISPIRE_AGENT_SIGNING_KEY", SEED.to_owned()),
            ("VECTISPIRE_AGENT_EXECUTOR", "docker".to_owned()),
        ];
        let env = |name: &str| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
                .or_else(|| std::env::var(name).ok())
        };
        let mut config = AgentConfig::from_lookup(&env, &|_| None).expect("config");
        config.timing.claim_wait = StdDuration::from_secs(1);
        config.timing.retry_delay = StdDuration::from_millis(200);
        config.timing.heartbeat = StdDuration::from_secs(5);
        let executor = Chosen::from_config(&config.executor, &env)
            .await
            .expect("the executor the binary chooses");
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
}

async fn serve_until_done(agent: &Agent<Chosen>, plane: &Plane) -> Served {
    agent
        .announce("e2e-docker", "linux", "test")
        .await
        .expect("announced");
    let (stopped, told) = tokio::sync::oneshot::channel::<()>();
    let watching = async {
        while !matches!(plane.status().await.as_str(), "completed" | "failed") {
            tokio::time::sleep(StdDuration::from_millis(200)).await;
        }
        let _ = stopped.send(());
    };
    let serving = agent.serve(async {
        let _ = told.await;
    });
    let (served, ()) = tokio::time::timeout(StdDuration::from_secs(600), async {
        tokio::join!(serving, watching)
    })
    .await
    .expect("the scan ends");
    served.expect("served")
}

#[tokio::test]
async fn the_agent_scans_a_real_repository_and_the_server_folds_what_the_scanners_found() {
    let git = GitDaemon::start();
    let plane = Plane::new("scanned", &git.url).await;
    let agent = plane.agent().await;
    let served = serve_until_done(&agent, &plane).await;

    let error = plane
        .text(&format!(
            "select coalesce(error, '') from t_scan where id = {}",
            plane.scan
        ))
        .await;
    assert_eq!(
        served,
        Served {
            completed: 1,
            failed: 0,
            abandoned: 0
        },
        "{error}"
    );
    assert_eq!(plane.status().await, "completed", "{error}");
    let found = fixtures::pairs(
        &plane.db,
        &format!(
            "select type, coalesce(identifier, '') from t_issue where repo_id = {} and state = 'open'",
            plane.repository
        ),
    )
    .await
    .expect("issues");
    let of = |kind: &str| {
        found
            .iter()
            .filter(|(t, _)| t == kind)
            .map(|(_, i)| i.as_str())
            .collect::<Vec<_>>()
    };
    assert!(of("secret").contains(&"aws-access-token"), "{found:?}");
    assert!(
        of("sast").contains(&"vectispire.python.eval-on-input"),
        "{found:?}"
    );
    assert!(
        of("vulnerability").contains(&"GHSA-hmr4-m2h5-33qx"),
        "django's advisories: {found:?}"
    );
    assert!(
        of("iac").iter().any(|id| id.starts_with("CKV")),
        "{found:?}"
    );
    // The file and the rule, which enter the fingerprint, are the clone's relative path and the tool's id.
    let paths = fixtures::pairs(
        &plane.db,
        &format!(
            "select type, coalesce(file_path, '') from t_issue where repo_id = {} and type in ('secret', 'sast')",
            plane.repository
        ),
    )
    .await
    .expect("paths");
    assert!(
        paths.iter().all(|(_, path)| path == "app/config.py"),
        "{paths:?}"
    );

    // How the scan was made, kept beside it (decision 0049): the commit the clone checked out, and each of the
    // five scanners with the digest its image resolved to, its version, its exit code and its output.
    let head = String::from_utf8(
        Command::new("git")
            .arg(format!("--git-dir={}", git.root.join("repo.git").display()))
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git")
            .stdout,
    )
    .expect("utf-8");
    assert_eq!(
        plane
            .text(&format!(
                "select concat(coalesce(scanned_commit, '-'), ' ', {}) from t_scan where id = {}",
                plane
                    .db
                    .engine()
                    .as_bigint(&plane.db.engine().flag("evidence_reported")),
                plane.scan
            ))
            .await,
        format!("{} 1", head.trim())
    );
    let runs = fixtures::texts(
        &plane.db,
        &format!(
            "select concat(tool, '|', coalesce(image_digest, '-'), '|', coalesce(tool_version, '-'), '|',
                           case when exit_code is null then '-' else concat(exit_code, '') end, '|',
                           case when raw is null then coalesce(raw_absent_reason, '?') else 'kept' end)
               from t_scan_evidence where scan_id = {} order by id",
            plane.scan
        ),
    )
    .await
    .expect("evidence");
    let tools: Vec<&str> = runs
        .iter()
        .filter_map(|run| run.split('|').next())
        .collect();
    for tool in ["syft", "grype", "gitleaks", "semgrep", "checkov"] {
        assert!(tools.contains(&tool), "{tool} recorded: {runs:#?}");
    }
    for run in &runs {
        let fields: Vec<&str> = run.trim_end().split('|').collect();
        assert!(
            fields[1].starts_with("sha256:"),
            "the image digest the runtime resolved: {run}"
        );
        assert_ne!(fields[3], "-", "an exit code: {run}");
        let expected = if fields[0] == "syft" {
            "Kept as the scan's SBOM, not stored twice."
        } else {
            "kept"
        };
        assert_eq!(fields[4], expected, "{run}");
    }
    assert!(
        runs.iter()
            .any(|run| run.starts_with("grype|") && !run.contains("|-|")),
        "grype's version: {runs:#?}"
    );
}

#[tokio::test]
async fn a_repository_the_forge_does_not_serve_fails_the_scan_for_good_with_the_clone_s_sentence() {
    let git = GitDaemon::start();
    let absent = git.url.replace("repo.git", "gone.git");
    let plane = Plane::new("not_found", &absent).await;
    let agent = plane.agent().await;
    let served = serve_until_done(&agent, &plane).await;
    assert_eq!(
        served,
        Served {
            completed: 0,
            failed: 1,
            abandoned: 0
        }
    );
    let error = plane
        .text(&format!(
            "select error from t_scan where id = {}",
            plane.scan
        ))
        .await;
    assert!(
        error.contains("another attempt would meet the same refusal")
            && error.ends_with("could not be found."),
        "{error}"
    );
}
