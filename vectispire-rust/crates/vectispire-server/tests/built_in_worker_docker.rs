//! **The built-in worker, scanning for real**: the control plane composed as `main` composes it — the worker's
//! Docker executor from the environment's settings (`worker::docker_executor`), every background task started by
//! `maintenance::spawn` — claims a repository scan queued on the real database `VECTISPIRE_TEST_DB_URL` names,
//! clones the repository a local `git daemon` serves over `git://`, runs syft, grype, gitleaks, checkov and
//! semgrep with the pinned images on the real daemon, and folds what they found as an agent's result is folded.
//! No agent anywhere.
//!
//! `--features agent-docker-tests` (database and Docker): fails without either, never skips. The scanner
//! containers are labelled and removed by the executor; the repository's directory is this test's own
//! (`vectispire-rust-agent-test-git-*`), removed after.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration as StdDuration;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_scanning::workspace::{private_directory, remove_tree};
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_server::worker::{BuiltInWorker, WorkerSettings, docker_executor};
use vectispire_storage::fixtures;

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

#[tokio::test]
async fn the_control_plane_s_own_worker_scans_a_real_repository_and_folds_what_the_scanners_found()
{
    let git = GitDaemon::start();
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
    let db = fixtures::migrated_database(&url, "vectispire_rust_worker_docker")
        .await
        .expect("a fresh database");
    let clock = Clock::fixed(Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"));
    let executor =
        docker_executor(&|name| std::env::var(name).ok()).expect("the executor main composes");
    let worker = BuiltInWorker::on(
        executor,
        WorkerSettings {
            interval: StdDuration::from_secs(1),
            ..WorkerSettings::default()
        },
    );
    let state = AppState::builder(db.clone(), clock.clone(), vec![test_key()])
        .worker(worker)
        .build()
        .expect("state");
    let repository = fixtures::repository(&db, &git.url, "shop")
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
    let text = |sql: String| {
        let db = db.clone();
        async move {
            fixtures::texts(&db, &sql)
                .await
                .expect("query")
                .into_iter()
                .next()
                .unwrap_or_default()
                .trim_end()
                .to_owned()
        }
    };

    let jobs = vectispire_server::maintenance::spawn(&state);
    let ended = tokio::time::timeout(StdDuration::from_secs(900), async {
        loop {
            let status = text(format!("select status from t_scan where id = {scan}")).await;
            if matches!(status.as_str(), "completed" | "failed") {
                return status;
            }
            tokio::time::sleep(StdDuration::from_millis(500)).await;
        }
    })
    .await;
    for job in &jobs {
        job.handle.abort();
    }
    let error = text(format!(
        "select coalesce(error, '') from t_scan where id = {scan}"
    ))
    .await;
    assert_eq!(ended.expect("the scan ends"), "completed", "{error}");
    let found = fixtures::pairs(
        &db,
        &format!(
            "select type, coalesce(identifier, '') from t_issue where repo_id = {repository} and state = 'open'"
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
    let state_now = state.work.worker.state();
    assert!(
        state_now.runs_scans && state_now.executors[0].available,
        "{state_now:?}"
    );
}

/// The names of the containers carrying `dev.vectispire.scanner=<label>`, running or not.
fn named(label: &str) -> std::collections::BTreeSet<String> {
    let listed = Command::new("docker")
        .args(["ps", "-a", "--format", "{{.Names}}", "--filter"])
        .arg(format!("label=dev.vectispire.scanner={label}"))
        .output()
        .expect("docker ps");
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// **What a previous process of this host's worker left is swept, and only that**: the worker's start lists the
/// identities its host's containers carry and removes those of an identity holding no live lease — a process
/// killed, or stopped before its removals ended — while an identity that holds one is another instance's, alive on
/// the same host and database, and keeps its running scan. Everything here carries this run's own label and host.
#[tokio::test]
async fn the_worker_sweeps_a_dead_process_s_containers_and_keeps_a_live_one_s() {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
    let db = fixtures::migrated_database(&url, "vectispire_rust_worker_sweep")
        .await
        .expect("a fresh database");
    let clock = Clock::fixed(Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"));
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let label = format!("vectispire-rust-agent-test-worker-lease-{unique}");
    let host = format!("vectispire-rust-agent-test-lease-{}", &unique[..12]);
    let (dead, live) = (format!("{host}/dead0001"), format!("{host}/live0002"));
    let (dead_name, live_name) = (
        format!("vectispire-rust-agent-test-dead-{unique}"),
        format!("vectispire-rust-agent-test-live-{unique}"),
    );
    for (name, identity) in [(&dead_name, &dead), (&live_name, &live)] {
        let created = Command::new("docker")
            .args(["create", "--name", name, "--label"])
            .arg(format!("dev.vectispire.scanner={label}"))
            .arg("--label")
            .arg(format!("dev.vectispire.worker={identity}"))
            .args([vectispire_scanning::images::OUTPUT_HOLDER, "true"])
            .output()
            .expect("docker create");
        assert!(
            created.status.success(),
            "{}",
            String::from_utf8_lossy(&created.stderr)
        );
    }
    let executor =
        docker_executor(&|name| std::env::var(name).ok()).expect("the executor main composes");
    let worker = BuiltInWorker::on_instance(
        executor,
        WorkerSettings::default(),
        &vectispire_server::state::Instance::on(Some(&host)),
    );
    let state = AppState::builder(db.clone(), clock.clone(), vec![test_key()])
        .worker(worker)
        .build()
        .expect("state");
    // The live identity holds a scan's lease.
    let repository = fixtures::repository(&db, "https://example.invalid/shop.git", "shop")
        .await
        .expect("repository");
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
    assert!(
        vectispire_storage::queue::take(
            &db,
            scan,
            &live,
            clock.now(),
            clock.now() + Duration::minutes(10)
        )
        .await
        .expect("taken")
        .is_some()
    );

    let swept = vectispire_server::worker::sweep_leftovers(&state).await;
    let left = named(&label);
    let _ = Command::new("docker")
        .args(["rm", "-f"])
        .args(&left)
        .output();
    assert_eq!(swept, 1);
    assert_eq!(
        left,
        std::collections::BTreeSet::from([live_name]),
        "the dead identity's container went, the leased one stayed"
    );
}
