//! **The Docker executor against a real daemon, with the pinned images** (`--features docker-tests`;
//! without a daemon it fails, never skips). A fixture repository is served by a local `git daemon`, cloned
//! over `git://` through every check a real URL meets, and scanned by syft, grype, gitleaks, checkov and
//! semgrep in the closed shape; their real output is read into the result the agent would send.
//!
//! The matcher's database is the host's (`<temp>/vectispire-vulnerability-db`, Java's directory): the
//! first run downloads it, some 3 GB.

#![cfg(feature = "docker-tests")]
#![expect(clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use vectispire_domain::issue::Severity;
use vectispire_domain::plugins::PluginManifest;
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::report_plugins::ReportPluginManifestExt;
use vectispire_domain::rules::StoredFile;
use vectispire_domain::task::PluginRef;
use vectispire_domain::task::{RepositoryTarget, ScanTask, Step, Target};
use vectispire_scanning::clone::{HostKeyPolicy, WithoutKey};
use vectispire_scanning::container::{ContainerRun, Containers, Limits, RunAs};
use vectispire_scanning::docker::Docker;
use vectispire_scanning::executor::{
    Assignment, Credentials, Executor, Fetched, Source, Supplies, SupplyError,
};
use vectispire_scanning::images::{OUTPUT_HOLDER, ScannerImages};
use vectispire_scanning::plugins::PluginSettings;
use vectispire_scanning::runner::{ContainerExecutor, ScanSettings};
use vectispire_scanning::vulnerability_db::VulnerabilityDatabase;
use vectispire_scanning::workspace::{private_directory, remove_tree};

/// The fixture repository, its secret assembled here so that this file holds none.
pub fn fixture_repository(into: &Path) {
    let key = format!("{}{}", "AKIA", "Z7QW3RTYUIOPLKJH");
    std::fs::create_dir_all(into.join("app")).expect("app");
    std::fs::create_dir_all(into.join("infra")).expect("infra");
    std::fs::write(
        into.join("app/config.py"),
        format!("import os\n\nAWS_ACCESS_KEY_ID = \"{key}\"\n\n\ndef run(expression):\n    return eval(expression)\n"),
    )
    .expect("config.py");
    std::fs::write(
        into.join("requirements.txt"),
        "django==1.11.0\nrequests==2.19.0\n",
    )
    .expect("requirements");
    std::fs::write(
        into.join("infra/main.tf"),
        "resource \"aws_s3_bucket\" \"data\" {\n  bucket = \"shop-data\"\n  acl    = \"public-read\"\n}\n",
    )
    .expect("main.tf");
    // The target's own configuration, which must not configure its audit: read, these silence gitleaks (its
    // fingerprint is the container's path) and semgrep — the secret and the finding would resolve.
    std::fs::write(
        into.join(".gitleaksignore"),
        "/repo/source/app/config.py:aws-access-token:3\n",
    )
    .expect("ignore");
    std::fs::write(into.join(".semgrepignore"), "app/\n").expect("semgrep ignore");
    std::fs::write(
        into.join("pyproject.toml"),
        "[project]\nname = \"shop\"\nversion = \"4.2.0\"\n",
    )
    .expect("pyproject");
}

/// A bare repository holding the fixture on `main`, and a `git daemon` serving it on a free port of the
/// loopback — this process's child, stopped by its own PID when dropped.
#[derive(Debug)]
pub struct GitDaemon {
    pub url: String,
    root: PathBuf,
    daemon: std::process::Child,
}

impl GitDaemon {
    pub fn start(fill: impl Fn(&Path)) -> Self {
        let root = private_directory(&std::env::temp_dir(), "vectispire-rust-agent-test-git-")
            .expect("root");
        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("work");
        fill(&work);
        let git = |args: &[&str], at: &Path| {
            let status = Command::new("git")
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
                status.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&status.stderr)
            );
        };
        git(&["init", "-q"], &work);
        git(&["add", "-A"], &work);
        git(&["commit", "-q", "-m", "fixture"], &work);
        git(&["clone", "-q", "--bare", "work", "repo.git"], &root);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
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
            .expect("git daemon starts");
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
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

fn settings(images: ScannerImages) -> ScanSettings {
    ScanSettings {
        database: VulnerabilityDatabase::new(&images.grype, &VulnerabilityDatabase::default_root()),
        images,
        plugins: PluginSettings::default(),
        host_keys: HostKeyPolicy::TrustEveryHost,
        without_key: WithoutKey::None,
        operator_rules: None,
        evidence_raw_cap: vectispire_domain::scan_evidence::DEFAULT_RAW_CAP_BYTES,
    }
}

fn docker() -> Docker {
    Docker::from_env(&|name| std::env::var(name).ok(), Limits::default_for_host())
        .expect("a daemon address")
}

/// No control plane: a task here names no rule set and no plugin, and a fetch would be refused —
/// the agent's own client, pointed nowhere, answered the same before the executors left its crate.
#[derive(Debug)]
struct NoControlPlane;

impl Source for NoControlPlane {
    fn rule_set<'a>(&'a self, _: &'a str) -> Fetched<'a, Vec<StoredFile>> {
        Box::pin(async { Err(SupplyError::Unavailable("no control plane".to_owned())) })
    }

    fn plugin<'a>(&'a self, _: &'a PluginRef) -> Fetched<'a, PluginManifest> {
        Box::pin(async { Err(SupplyError::Unavailable("no control plane".to_owned())) })
    }
}

fn supplies() -> Supplies {
    Supplies::from_source(Arc::new(NoControlPlane))
}

fn assignment(url: &str, steps: &[Step]) -> Assignment {
    Assignment {
        scan_id: 1,
        attempt: 1,
        task: ScanTask {
            asvs_excerpts: false,
            target: Target::Repository(RepositoryTarget {
                url: url.to_owned(),
                branch: "main".to_owned(),
                sub_path: String::new(),
                private_key: None,
                https: None,
            }),
            rules_hash: None,
            steps: steps.iter().copied().collect(),
            plugins: Vec::new(),
        },
        credentials: Credentials::default(),
    }
}

#[tokio::test]
async fn every_scanner_runs_in_the_closed_shape_and_its_findings_are_read() {
    let daemon = GitDaemon::start(fixture_repository);
    let executor = ContainerExecutor::new("docker", docker(), settings(ScannerImages::pinned()));
    assert_eq!(
        executor.probe().await.unavailable,
        None,
        "the daemon answers a ping"
    );
    let artifacts = executor
        .run(
            &assignment(
                &daemon.url,
                &[Step::Dependencies, Step::Secrets, Step::Iac, Step::Sast],
            ),
            &supplies(),
        )
        .await
        .expect("the scan ran");

    assert_eq!(artifacts.failures, Vec::new(), "no step failed");
    let sbom = artifacts.sbom.as_ref().expect("an SBOM");
    assert!(sbom.is_catalogue());
    let dependencies = artifacts.dependencies.as_ref().expect("matched");
    assert!(
        dependencies.iter().any(
            |d| d.package_name.as_deref() == Some("django") && d.severity == Severity::Critical
        ),
        "{dependencies:?}"
    );
    // The tree's own `.gitleaksignore` was taken out of the clone: the secret it hid is found.
    let secrets = artifacts.secrets.as_ref().expect("searched");
    assert_eq!(secrets.len(), 1, "{secrets:?}");
    assert_eq!(
        (
            secrets[0].rule.as_deref(),
            secrets[0].file.as_deref(),
            secrets[0].line
        ),
        (Some("aws-access-token"), Some("app/config.py"), 3)
    );
    let iac = artifacts.iac.as_ref().expect("checked");
    assert!(
        iac.iter()
            .any(|f| f.file.as_deref() == Some("infra/main.tf")),
        "{iac:?}"
    );
    let sast = artifacts.sast.as_ref().expect("analysed");
    assert_eq!(
        sast.iter()
            .map(|f| (f.rule_id.as_deref(), f.file.as_deref(), f.line, f.severity))
            .collect::<Vec<_>>(),
        vec![(
            Some("vectispire.python.eval-on-input"),
            Some("app/config.py"),
            7,
            Severity::High
        )]
    );
    assert_eq!(
        artifacts.languages,
        Some(BTreeSet::from([
            "python".to_owned(),
            "terraform".to_owned()
        ]))
    );
    assert_eq!(
        artifacts
            .project
            .as_ref()
            .map(|p| (p.kind.as_deref(), p.version.as_deref())),
        Some((Some("python"), Some("4.2.0")))
    );
    assert_eq!(
        artifacts.api_endpoints,
        Some(Vec::new()),
        "looked, found no API"
    );
    // What the agent sends: the body reads back as the control plane reads it.
    let body = artifacts.to_body();
    let read =
        vectispire_domain::scan_artifacts::ScanArtifacts::read(body.as_bytes()).expect("readable");
    assert_eq!(read.secrets, artifacts.secrets);
}

/// A tree whose author waived each finding in its source: `gitleaks:allow` beside a key, `# nosemgrep` on an
/// `eval`, `#checkov:skip=` in a bucket. Its key is assembled here, so that this file holds none.
fn waived_repository(into: &Path) {
    let key = format!("{}{}", "AKIA", "Z7QW3RTYUIOPLKJH");
    std::fs::create_dir_all(into.join("app")).expect("app");
    std::fs::create_dir_all(into.join("infra")).expect("infra");
    std::fs::write(
        into.join("app/config.py"),
        format!("AWS_ACCESS_KEY_ID = \"{key}\"  # gitleaks:allow\n\n\ndef run(expression):\n    return eval(expression)  # nosemgrep\n"),
    )
    .expect("config.py");
    std::fs::write(
        into.join("infra/main.tf"),
        "resource \"aws_s3_bucket\" \"data\" {\n  #checkov:skip=CKV_AWS_18:Access logging is collected elsewhere\n  bucket = \"shop-data\"\n}\n",
    )
    .expect("main.tf");
}

/// **The pinned scanners report what the source waives**, each finding marked, with the identity it has
/// without the comment — the gate integrity the `--ignore-gitleaks-allow`, `--disable-nosem` and
/// `skipped_checks` reading exist for.
#[tokio::test]
async fn an_in_line_suppression_is_reported_marked_by_every_scanner() {
    let daemon = GitDaemon::start(waived_repository);
    let executor = ContainerExecutor::new("docker", docker(), settings(ScannerImages::pinned()));
    let artifacts = executor
        .run(
            &assignment(&daemon.url, &[Step::Secrets, Step::Iac, Step::Sast]),
            &supplies(),
        )
        .await
        .expect("the scan ran");
    assert_eq!(artifacts.failures, Vec::new(), "no step failed");

    let secrets = artifacts.secrets.as_ref().expect("searched");
    assert_eq!(
        secrets
            .iter()
            .map(|f| (
                f.rule.as_deref(),
                f.file.as_deref(),
                f.line,
                f.suppressed_in_source.as_deref()
            ))
            .collect::<Vec<_>>(),
        vec![(
            Some("aws-access-token"),
            Some("app/config.py"),
            1,
            Some("gitleaks:allow")
        )]
    );
    let sast = artifacts.sast.as_ref().expect("analysed");
    assert_eq!(
        sast.iter()
            .map(|f| (
                f.rule_id.as_deref(),
                f.file.as_deref(),
                f.line,
                f.suppressed_in_source.as_deref()
            ))
            .collect::<Vec<_>>(),
        vec![(
            Some("vectispire.python.eval-on-input"),
            Some("app/config.py"),
            5,
            Some("nosemgrep")
        )]
    );
    let iac = artifacts.iac.as_ref().expect("checked");
    let waived: Vec<_> = iac
        .iter()
        .filter(|f| f.suppressed_in_source.is_some())
        .map(|f| {
            (
                f.check_id.as_deref(),
                f.file.as_deref(),
                f.suppressed_in_source.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        waived,
        vec![(
            Some("CKV_AWS_18"),
            Some("infra/main.tf"),
            Some("checkov:skip: Access logging is collected elsewhere")
        )]
    );
    // What the agent sends carries the marks, and reads back as the control plane reads it.
    let read =
        vectispire_domain::scan_artifacts::ScanArtifacts::read(artifacts.to_body().as_bytes())
            .expect("readable");
    assert_eq!(
        (read.secrets, read.sast, read.iac),
        (
            artifacts.secrets.clone(),
            artifacts.sast.clone(),
            artifacts.iac.clone()
        )
    );
}

#[tokio::test]
async fn a_scanner_that_cannot_run_leaves_its_field_absent_and_the_others_stand() {
    let daemon = GitDaemon::start(fixture_repository);
    let mut images = ScannerImages::pinned();
    images.gitleaks =
        "vectispire-rust-agent-test/absent@sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .to_owned();
    let executor = ContainerExecutor::new("docker", docker(), settings(images));
    let artifacts = executor
        .run(
            &assignment(&daemon.url, &[Step::Dependencies, Step::Secrets]),
            &supplies(),
        )
        .await
        .expect("the scan ran");
    assert_eq!(artifacts.secrets, None, "absent, never empty");
    assert!(artifacts.dependencies.is_some(), "the other steps stand");
    assert_eq!(artifacts.iac, None, "a step not asked for is absent");
    let failure = artifacts
        .failures
        .first()
        .expect("the step's failure is recorded");
    assert_eq!(failure.step.as_deref(), Some("secrets"));
    assert!(
        failure
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("could not be fetched"),
        "{failure:?}"
    );
}

#[tokio::test]
async fn a_clone_that_fails_reports_its_kind_and_scans_nothing() {
    let daemon = GitDaemon::start(fixture_repository);
    let executor = ContainerExecutor::new("docker", docker(), settings(ScannerImages::pinned()));
    let mut missing = assignment(&daemon.url, &[Step::Secrets]);
    if let Target::Repository(repository) = &mut missing.task.target {
        repository.branch = "no-such-branch".to_owned();
    }
    let refused = executor
        .run(&missing, &supplies())
        .await
        .expect_err("no tree");
    assert_eq!(
        refused.kind,
        vectispire_domain::failure::FailureKind::Permanent,
        "{refused:?}"
    );
    assert!(
        refused
            .reason
            .starts_with("Branch \"no-such-branch\" does not exist on git://127.0.0.1"),
        "{}",
        refused.reason
    );
    let absent = executor
        .run(
            &assignment(
                &daemon.url.replace("repo.git", "other.git"),
                &[Step::Secrets],
            ),
            &supplies(),
        )
        .await
        .expect_err("no repository");
    assert_eq!(
        absent.kind,
        vectispire_domain::failure::FailureKind::Permanent,
        "{}",
        absent.reason
    );
    assert!(
        absent.reason.ends_with("could not be found."),
        "{}",
        absent.reason
    );
}

#[tokio::test]
async fn a_deployment_key_that_does_not_parse_is_refused_before_the_network() {
    let daemon = GitDaemon::start(fixture_repository);
    let executor = ContainerExecutor::new("docker", docker(), settings(ScannerImages::pinned()));
    let mut keyed = assignment(&daemon.url, &[Step::Secrets]);
    keyed.credentials.deployment_key = Some(vectispire_kernel::secret::Secret::new(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----"
            .to_owned(),
    ));
    let refused = executor
        .run(&keyed, &supplies())
        .await
        .expect_err("refused");
    assert_eq!(
        refused.kind,
        vectispire_domain::failure::FailureKind::Permanent
    );
    assert!(
        refused
            .reason
            .starts_with("The deployment key attached to this repository could not be read"),
        "{}",
        refused.reason
    );
}

/// The label a test's containers carry, so it finds only its own.
fn running(label: &str) -> usize {
    let listed = Command::new("docker")
        .args(["ps", "-a", "-q", "--filter"])
        .arg(format!("label=dev.vectispire.scanner={label}"))
        .output()
        .expect("docker ps");
    String::from_utf8_lossy(&listed.stdout).lines().count()
}

#[tokio::test]
async fn a_run_dropped_mid_way_leaves_no_container_behind() {
    let docker = docker();
    let label = format!(
        "vectispire-rust-agent-test-drop-{}",
        uuid::Uuid::new_v4().simple()
    );
    let request = ContainerRun::of(
        OUTPUT_HOLDER,
        vec!["sleep".to_owned(), "300".to_owned()],
        Vec::new(),
        &label,
    )
    .running_as(RunAs::User("1000:1000".to_owned()));
    let dropped = tokio::time::timeout(Duration::from_secs(20), async {
        let started = docker.run(request);
        tokio::pin!(started);
        // Run until the container exists, then drop the run as a lost lease drops the scan.
        loop {
            tokio::select! {
                _ = &mut started => panic!("a five-minute sleep ended"),
                () = tokio::time::sleep(Duration::from_millis(200)) => {
                    if running(&label) == 1 {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(dropped.is_ok(), "the container was started");
    // The removal is the dropped run's spawned task; under a daemon busy with the suite's other
    // scanners it has taken over ten seconds, so the bound is a minute: what is pinned is that the
    // container goes, not how fast.
    for _ in 0..600 {
        if running(&label) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the container of a dropped run is still there");
}

/// The names of the containers carrying `dev.vectispire.scanner=<label>`, running or not.
fn named(label: &str) -> BTreeSet<String> {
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

/// A stopped container this test creates itself, labelled as `labels` say.
fn create_labelled(name: &str, labels: &[String]) {
    let mut command = Command::new("docker");
    command.args(["create", "--name", name]);
    for label in labels {
        command.args(["--label", label]);
    }
    let created = command
        .args([OUTPUT_HOLDER, "true"])
        .output()
        .expect("docker create");
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
}

#[tokio::test]
async fn a_start_sweeps_what_a_crash_of_the_same_agent_left_and_nothing_else() {
    // Every container here carries this run's own label, so nothing another test or project runs is
    // ever listed, let alone removed; the two agents' ids are this run's too.
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let label = format!("vectispire-rust-agent-test-sweep-{unique}");
    let ours = uuid::Uuid::new_v4().to_string();
    let theirs = uuid::Uuid::new_v4().to_string();

    // A run of agent `ours` left as a crash leaves it: started, then its future never dropped — no guard
    // runs, exactly as when the process is killed.
    let crashed = docker();
    crashed.adopt(&ours).await;
    let run = Box::pin(
        crashed.run(
            ContainerRun::of(
                OUTPUT_HOLDER,
                vec!["sleep".to_owned(), "300".to_owned()],
                Vec::new(),
                &label,
            )
            .running_as(RunAs::Default),
        ),
    );
    let mut run = Some(run);
    let started = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                _ = run.as_mut().expect("the run") => panic!("a five-minute sleep ended"),
                () = tokio::time::sleep(Duration::from_millis(200)) => {
                    if running(&label) == 1 {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(started.is_ok(), "the container was started");
    // The crash: nothing of the run's guard ever executes.
    #[expect(clippy::mem_forget)]
    std::mem::forget(run.take());

    // Another agent's container on the same daemon, and one no agent started (the control plane's
    // built-in worker labels none with an agent).
    let other = format!("vectispire-rust-agent-test-sweep-other-{unique}");
    let worker = format!("vectispire-rust-agent-test-sweep-worker-{unique}");
    create_labelled(
        &other,
        &[
            format!("dev.vectispire.scanner={label}"),
            format!("dev.vectispire.agent={theirs}"),
        ],
    );
    create_labelled(&worker, &[format!("dev.vectispire.scanner={label}")]);
    assert_eq!(named(&label).len(), 3, "{:?}", named(&label));

    // The same agent starts again: what it left goes, the rest stays.
    let restarted = docker();
    restarted.adopt(&ours).await;
    let left = named(&label);
    // Everything this test labelled goes, whatever the assertion finds — never anything else.
    let _ = Command::new("docker")
        .args(["rm", "-f"])
        .args(&left)
        .output();
    assert_eq!(
        left,
        BTreeSet::from([other.clone(), worker.clone()]),
        "only this agent's own container was swept"
    );
    // Nothing more to sweep, and nothing of another agent's ever.
    assert_eq!(restarted.sweep().await.expect("swept"), 0);
}

/// The built-in worker's containers carry its claim identity (`host/suffix`); a later process on the same host
/// lists the identities its host's containers still carry — never another host's, never its own — and sweeps the
/// one it was told is dead, running or not, leaving the others. Everything here is this run's own: its label and a
/// host name nobody else uses.
#[tokio::test]
async fn the_built_in_worker_s_leftovers_are_listed_by_host_and_swept_by_identity() {
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let label = format!("vectispire-rust-agent-test-worker-sweep-{unique}");
    let host = format!("vectispire-rust-agent-test-host-{}", &unique[..12]);
    let dead = format!("{host}/dead0001");
    let live = format!("{host}/live0002");

    // A run of the dead process, left as a kill leaves it: started, its guard never run.
    let crashed = docker();
    crashed.serve_built_in(&dead);
    let run = Box::pin(
        crashed.run(
            ContainerRun::of(
                OUTPUT_HOLDER,
                vec!["sleep".to_owned(), "300".to_owned()],
                Vec::new(),
                &label,
            )
            .running_as(RunAs::Default),
        ),
    );
    let mut run = Some(run);
    // A minute and more: a daemon busy with other suites has taken half a minute to create one container.
    let started = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            tokio::select! {
                _ = run.as_mut().expect("the run") => panic!("a five-minute sleep ended"),
                () = tokio::time::sleep(Duration::from_millis(200)) => {
                    if running(&label) == 1 {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(started.is_ok(), "the container was started");
    #[expect(clippy::mem_forget)]
    std::mem::forget(run.take());

    // A live process's container on the same host, and a container of a host whose name begins with this one's.
    let alive = format!("vectispire-rust-agent-test-worker-live-{unique}");
    let elsewhere = format!("vectispire-rust-agent-test-worker-elsewhere-{unique}");
    create_labelled(
        &alive,
        &[
            format!("dev.vectispire.scanner={label}"),
            format!("dev.vectispire.worker={live}"),
        ],
    );
    create_labelled(
        &elsewhere,
        &[
            format!("dev.vectispire.scanner={label}"),
            format!("dev.vectispire.worker={host}-2/dead0003"),
        ],
    );
    assert_eq!(named(&label).len(), 3, "{:?}", named(&label));

    let restarted = docker();
    let mine = format!("{host}/new00004");
    restarted.serve_built_in(&mine);
    // A container of this very process: never a leftover of its own.
    let own = format!("vectispire-rust-agent-test-worker-own-{unique}");
    create_labelled(
        &own,
        &[
            format!("dev.vectispire.scanner={label}"),
            format!("dev.vectispire.worker={mine}"),
        ],
    );
    let leftovers = restarted.built_in_leftovers(&host).await.expect("listed");
    let swept = restarted.sweep_built_in(&dead).await.expect("swept");
    // Its own identity is never swept, whatever it is told.
    let own_swept = restarted.sweep_built_in(&mine).await.expect("own");
    let left = named(&label);
    let _ = Command::new("docker")
        .args(["rm", "-f"])
        .args(&left)
        .output();
    assert_eq!(
        leftovers,
        BTreeSet::from([dead.clone(), live.clone()]),
        "this host's identities, not another's, not its own"
    );
    assert_eq!((swept, own_swept), (1, 0));
    assert_eq!(
        left,
        BTreeSet::from([alive, elsewhere, own]),
        "only the dead identity's container went"
    );
}

/// A run dropped mid-way hands its removal to a tracked task; `settle` waits for it, so a stopping process leaves
/// no container behind it — gone when `settle` returns, not some time after.
#[tokio::test]
async fn settle_waits_for_the_removal_of_a_dropped_run() {
    let docker = docker();
    let label = format!(
        "vectispire-rust-agent-test-settle-{}",
        uuid::Uuid::new_v4().simple()
    );
    let request = ContainerRun::of(
        OUTPUT_HOLDER,
        vec!["sleep".to_owned(), "300".to_owned()],
        Vec::new(),
        &label,
    )
    .running_as(RunAs::User("1000:1000".to_owned()));
    let dropped = tokio::time::timeout(Duration::from_secs(30), async {
        let started = docker.run(request);
        tokio::pin!(started);
        loop {
            tokio::select! {
                _ = &mut started => panic!("a five-minute sleep ended"),
                () = tokio::time::sleep(Duration::from_millis(200)) => {
                    if running(&label) == 1 {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(dropped.is_ok(), "the container was started");
    assert!(
        docker.settle(Duration::from_secs(60)).await,
        "the removal finished within the bound"
    );
    assert_eq!(running(&label), 0, "removed by the time settle returned");
}

#[tokio::test]
async fn a_closed_container_reaches_no_network_and_cannot_write_its_root() {
    let docker = docker();
    let label = "vectispire-rust-agent-test-shape";
    let probe = |script: &str| {
        ContainerRun::of(
            OUTPUT_HOLDER,
            vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()],
            Vec::new(),
            label,
        )
        .running_as(RunAs::User("1000:1000".to_owned()))
    };
    let shape = docker
        .run(probe(
            "ls /sys/class/net; id -u; grep NoNewPrivs /proc/self/status",
        ))
        .await
        .expect("ran");
    assert!(
        !shape.stdout.contains("eth0"),
        "no network: {}",
        shape.stdout
    );
    assert!(shape.stdout.contains("1000"), "{}", shape.stdout);
    assert!(
        shape.stdout.contains("NoNewPrivs:\t1"),
        "no new privilege: {}",
        shape.stdout
    );
    // Root is never asked for — as a request, or as the owner a directory reports — and a run naming no
    // user runs as this process's, never as the image's own (busybox's is root).
    let refused = docker
        .run(probe("true").running_as(RunAs::User("0:0".to_owned())))
        .await
        .expect_err("root refused");
    assert!(refused.message.contains("root"), "{refused}");
    let own = vectispire_scanning::container::process_user().expect("an owner");
    let default = docker
        .run(probe("id -u; id -g").running_as(RunAs::Default))
        .await
        .expect("ran");
    assert_eq!(
        default
            .stdout
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(":"),
        own,
        "the executor's own user"
    );
    // Not root: only the read-only root and the dropped capabilities would stop it anyway.
    let root = docker
        .run(
            probe("touch /root-file 2>/dev/null && echo WROTE; grep -E 'CapEff|CapBnd' /proc/self/status")
                .running_as(RunAs::Default),
        )
        .await
        .expect("ran");
    assert!(
        !root.stdout.contains("WROTE"),
        "the root is read-only: {}",
        root.stdout
    );
    assert!(
        root.stdout.contains("CapEff:\t0000000000000000"),
        "no capability: {}",
        root.stdout
    );
    assert!(
        root.stdout.contains("CapBnd:\t0000000000000000"),
        "none to gain: {}",
        root.stdout
    );
    let timed_out = docker
        .run(probe("sleep 30").with_timeout(Duration::from_secs(2)))
        .await
        .expect_err("stopped");
    assert_eq!(
        timed_out.kind,
        vectispire_scanning::container::StepFailureKind::TimedOut
    );
}

fn plugin(arguments: &[&str]) -> vectispire_domain::plugins::PluginManifest {
    let manifest = serde_json::json!({
        "id": "demo-lint",
        "name": "Demo lint",
        "image": OUTPUT_HOLDER,
        "languages": ["python"],
        "arguments": arguments,
        "schema_version": "1.0",
    });
    vectispire_domain::plugins::PluginManifest::read(&manifest.to_string()).expect("manifest")
}

const SARIF: &str = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"demo","version":"1.0"}},"results":[{"ruleId":"R1","level":"error","message":{"text":"eval of input"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/repo/source/app/config.py"},"region":{"startLine":3}}}]}]}]}"#;

#[tokio::test]
async fn a_plugin_runs_unprivileged_and_its_bounded_report_is_read_back() {
    use vectispire_scanning::plugins;
    use vectispire_scanning::workspace::Workspace;
    let docker = docker();
    let workspace = Workspace::create().expect("workspace");
    fixture_repository(&workspace.source());
    let unsigned = PluginSettings {
        registry_mirror: None,
        signature_required: false,
    };
    let manifest = plugin(&["sh", "-c", &format!("printf '%s' '{SARIF}' > {{output}}")]);
    let report = plugins::scan(
        &docker,
        &unsigned,
        &workspace,
        &workspace.source(),
        &manifest,
        false,
    )
    .await
    .expect("ran")
    .expect("a report");
    assert_eq!(
        report.signature,
        Some(vectispire_domain::scan_artifacts::Signature::NotRequired)
    );
    assert_eq!(report.tool_name.as_deref(), Some("demo"));
    assert_eq!(
        report
            .findings
            .iter()
            .map(|f| (f.rule_id.as_deref(), f.file.as_deref(), f.line))
            .collect::<Vec<_>>(),
        vec![(Some("R1"), Some("app/config.py"), Some(3))]
    );
    // A report through a link is not read.
    let linked = plugins::scan(
        &docker,
        &unsigned,
        &workspace,
        &workspace.source(),
        &plugin(&["sh", "-c", "ln -s /etc/passwd {output}"]),
        false,
    )
    .await
    .expect_err("refused");
    assert!(
        linked.message.contains("not a regular file"),
        "{}",
        linked.message
    );
    // Unsigned where a signer is required, with no waiver: refused before anything is pulled.
    let refused = plugins::scan(
        &docker,
        &PluginSettings::default(),
        &workspace,
        &workspace.source(),
        &manifest,
        false,
    )
    .await
    .expect_err("refused");
    assert_eq!(
        refused.kind,
        vectispire_scanning::container::StepFailureKind::Refused(
            vectispire_domain::scan_artifacts::Refusal::Unsigned
        )
    );
}

#[tokio::test]
async fn a_plugin_that_fills_its_output_is_not_believed() {
    use vectispire_scanning::plugins;
    use vectispire_scanning::workspace::Workspace;
    let small = Limits {
        output_bytes: 1024 * 1024,
        ..Limits::default_for_host()
    };
    let docker = Docker::from_env(&|name| std::env::var(name).ok(), small).expect("daemon");
    let workspace = Workspace::create().expect("workspace");
    fixture_repository(&workspace.source());
    let settings = PluginSettings {
        registry_mirror: None,
        signature_required: false,
    };
    let filled = plugins::scan(
        &docker,
        &settings,
        &workspace,
        &workspace.source(),
        &plugin(&["sh", "-c", "head -c 3000000 /dev/zero > {output}; exit 0"]),
        false,
    )
    .await
    .expect_err("not believed");
    assert!(
        filled.message.contains("filled its output directory")
            || filled.message.contains("larger than 1048576 bytes"),
        "{}",
        filled.message
    );
}

fn daemon_platform() -> String {
    let version = Command::new("docker")
        .args(["version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"])
        .output()
        .expect("docker version");
    String::from_utf8_lossy(&version.stdout).trim().to_owned()
}

#[tokio::test]
async fn an_image_is_exported_for_its_platform_catalogued_offline_and_matched() {
    use vectispire_domain::task::ImageReference;
    let executor = ContainerExecutor::new("docker", docker(), settings(ScannerImages::pinned()));
    let (name, digest) = OUTPUT_HOLDER.split_once('@').expect("pinned by digest");
    let image = Assignment {
        scan_id: 2,
        attempt: 1,
        task: ScanTask::image(
            ImageReference {
                registry: None,
                image_name: name.to_owned(),
                tag: digest.to_owned(),
            },
            // The daemon's own platform: a daemon on the classic image store refuses a second platform of a
            // digest it already holds ("cannot overwrite digest"), the Docker CLI as much as this agent.
            Some(daemon_platform()),
        ),
        credentials: Credentials::default(),
    };
    let artifacts = executor
        .run(&image, &supplies())
        .await
        .expect("the scan ran");
    assert_eq!(artifacts.failures, Vec::new(), "no step failed");
    let sbom = artifacts.sbom.as_ref().expect("an SBOM");
    assert!(sbom.is_catalogue());
    assert!(
        sbom.document().to_string().contains("busybox"),
        "the image's own packages were catalogued"
    );
    assert!(
        artifacts.dependencies.is_some(),
        "matched, whatever it found"
    );
    // One step only: no tree, so nothing else was looked at — absent, never empty.
    assert_eq!(
        (
            artifacts.secrets.clone(),
            artifacts.iac.clone(),
            artifacts.sast.clone()
        ),
        (None, None, None)
    );
}

// ------------------------------------------------------------------------------------ report plugins

/// distroless static, debian 12, by index digest — Java's `ReportPluginRendererIntegrationTest`'s: signed
/// keyless by Google's distroless identity, its entrypoint a busybox shell, so a renderer is a script handed as
/// the manifest's arguments, `$1` the export and `$2` the output.
const SIGNED: &str = "gcr.io/distroless/static-debian12@sha256:d5563cc7f2f44313f332e91138cc8c6a158899afeeeab2fce3b0f9ccdb3cf9ee";
const REPORT_PLUGIN: &str = "vectispire-rust-agent-test-probe";
const REPORT_CEILING: i64 = 1024 * 1024;
const REPORT_EXPORT: &[u8] =
    b"{\"schema\":\"vectispire-project-export\",\"schema_version\":\"1.0\"}";

/// The probes a well-behaved renderer passes, each failing on its own code: the network (7), a write into the
/// input (8), anything but the export beside it (9). Then the export's digest is the document.
const RENDERER: &str = "if wget -q -T 5 -O /dev/null http://1.1.1.1/ 2>/dev/null; then echo 'network reached' >&2; exit 7; fi
if touch \"$(dirname \"$1\")/written\" 2>/dev/null; then echo 'input writable' >&2; exit 8; fi
if [ \"$(ls -A \"$(dirname \"$1\")\")\" != 'export.json' ]; then ls -A \"$(dirname \"$1\")\" >&2; exit 9; fi
sha256sum \"$1\" | cut -d ' ' -f 1 > \"$2\"";

fn report_plugin(
    script: &str,
    output: &str,
    media_type: &str,
    timeout_seconds: i32,
    identity: &str,
) -> vectispire_domain::report_plugins::ReportPluginManifest {
    let manifest: vectispire_domain::report_plugins::ReportPluginManifest =
        serde_json::from_value(serde_json::json!({
            "id": REPORT_PLUGIN,
            "name": "Probe",
            "image": SIGNED,
            "export_schema": 1,
            "arguments": ["-c", script, "probe", "{input}", "{output}"],
            "output": output,
            "media_type": media_type,
            "max_output_bytes": REPORT_CEILING,
            "timeout_seconds": timeout_seconds,
            "signature": {"identity": identity, "issuer": "https://accounts.google.com"},
        }))
        .expect("manifest");
    manifest.validated().expect("valid");
    manifest
}

const DISTROLESS: &str = "keyless@distroless.iam.gserviceaccount.com";

fn report_containers_left() -> usize {
    running(&format!("report plugin {REPORT_PLUGIN}"))
}

#[tokio::test]
async fn a_report_plugin_is_verified_then_run_closed_with_the_export_alone() {
    use vectispire_domain::report_runs::{Outcome, RunReason};
    use vectispire_scanning::report::render;
    let docker = docker();

    let produced = render(
        &docker,
        None,
        &report_plugin(RENDERER, "probe.txt", "text/plain", 60, DISTROLESS),
        REPORT_EXPORT,
    )
    .await;
    let Outcome::Produced(output) = produced else {
        panic!("{produced:?}");
    };
    assert_eq!(
        String::from_utf8_lossy(&output).trim(),
        vectispire_kernel::digest::sha256_hex(REPORT_EXPORT),
        "the plugin read the export it was given, byte for byte — no network, the input read-only and alone"
    );

    let bounded = render(
        &docker,
        None,
        &report_plugin(
            &format!("head -c {} /dev/zero > \"$2\"; exit 0", 2 * REPORT_CEILING),
            "probe.txt",
            "text/plain",
            60,
            DISTROLESS,
        ),
        REPORT_EXPORT,
    )
    .await;
    assert!(
        matches!(&bounded, Outcome::Failed { reason: RunReason::OutputFull, detail, .. } if detail.contains(&REPORT_CEILING.to_string())),
        "{bounded:?}"
    );

    let inodes = render(
        &docker,
        None,
        &report_plugin(
            "cd \"$(dirname \"$2\")\" && seq 1 20 | xargs touch 2>/dev/null; echo done > \"$2\"; exit 0",
            "probe.txt",
            "text/plain",
            60,
            DISTROLESS,
        ),
        REPORT_EXPORT,
    )
    .await;
    assert!(
        matches!(
            inodes,
            Outcome::Failed {
                reason: RunReason::OutputFull,
                ..
            }
        ),
        "{inodes:?}"
    );

    let exited = render(
        &docker,
        None,
        &report_plugin(
            "echo partial > \"$2\"; echo 'template missing' >&2; exit 3",
            "probe.txt",
            "text/plain",
            60,
            DISTROLESS,
        ),
        REPORT_EXPORT,
    )
    .await;
    assert!(
        matches!(&exited, Outcome::Failed { reason: RunReason::ExitCode, detail, export_handed_over: true } if detail.contains("exited with 3") && detail.contains("template missing")),
        "{exited:?}"
    );

    let started = std::time::Instant::now();
    let timed_out = render(
        &docker,
        None,
        &report_plugin(
            "sleep 120; echo late > \"$2\"",
            "probe.txt",
            "text/plain",
            10,
            DISTROLESS,
        ),
        REPORT_EXPORT,
    )
    .await;
    assert!(
        matches!(
            timed_out,
            Outcome::Failed {
                reason: RunReason::Timeout,
                export_handed_over: true,
                ..
            }
        ),
        "{timed_out:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(100),
        "stopped at its ten seconds"
    );

    // Another signer: refused before anything starts, the export never handed over.
    let impostor = render(
        &docker,
        None,
        &report_plugin(
            RENDERER,
            "probe.txt",
            "text/plain",
            60,
            "https://github.com/acme/reports/.github/workflows/release.yml@refs/tags/v1",
        ),
        REPORT_EXPORT,
    )
    .await;
    assert!(
        matches!(&impostor, Outcome::Refused { reason: RunReason::SignatureUnverified, detail } if detail.contains("was not run")),
        "{impostor:?}"
    );
    assert!(!impostor.export_handed_over());
    assert_eq!(
        report_containers_left(),
        0,
        "neither the plugin nor its holder survives"
    );
}

/// The rest of a produced run, on the file a real container wrote (decision 0035 §3): checked against its
/// declared type, signed and packaged with its provenance as the control plane does, then verified by the
/// pinned cosign — the commands the guide gives a recipient — from the package's own entries. A byte changed
/// in the file and the attestation is refused.
#[tokio::test]
async fn a_produced_report_s_package_verifies_with_cosign() {
    use vectispire_domain::report_package::{self as p, Provenance};
    use vectispire_domain::report_runs::Outcome;
    use vectispire_kernel::digest::sha256_hex;
    use vectispire_kernel::instant::Instant;
    use vectispire_scanning::images::COSIGN;
    use vectispire_scanning::report::render;
    let docker = docker();
    let manifest = report_plugin(
        "printf 'export_sha256\\n%s\\n' \"$(sha256sum \"$1\" | cut -d ' ' -f 1)\" > \"$2\"",
        "probe.csv",
        "text/csv",
        60,
        DISTROLESS,
    );
    let Outcome::Produced(output) = render(&docker, None, &manifest, REPORT_EXPORT).await else {
        panic!("not produced");
    };
    assert_eq!(
        output,
        format!("export_sha256\n{}\n", sha256_hex(REPORT_EXPORT)).into_bytes()
    );
    assert_eq!(
        vectispire_domain::report_output::check(
            vectispire_domain::report_plugins::ReportMediaType::Csv,
            &output,
            REPORT_CEILING
        ),
        vectispire_domain::report_output::Verdict::Accepted
    );

    let key = vectispire_crypto::cosign::SigningKey::generate().expect("key");
    let now = Instant::now().truncated_to_micros();
    let provenance = Provenance::of(p::Predicate {
        run: p::Run {
            id: 7,
            requested_at: now,
            started_at: Some(now),
            exported_at: Some(now),
            finished_at: now,
        },
        project: p::Project {
            id: 12,
            name: "Checkout".to_owned(),
        },
        requester: p::Requester {
            account_id: 3,
            display_name: Some("Ada Lovelace".to_owned()),
        },
        plugin: p::Plugin {
            id: REPORT_PLUGIN.to_owned(),
            manifest_digest: manifest.digest(),
            image: SIGNED.to_owned(),
            image_digest: manifest.image_digest().to_owned(),
            signer: p::Signer {
                identity: Some(DISTROLESS.to_owned()),
                issuer: Some("https://accounts.google.com".to_owned()),
                public_key_sha256: None,
            },
        },
        export: p::Export {
            schema: "vectispire-project-export".to_owned(),
            schema_version: "1.0".to_owned(),
            id: "export-1".to_owned(),
            sha256: sha256_hex(REPORT_EXPORT),
            size: i64::try_from(REPORT_EXPORT.len()).expect("size"),
        },
        output: p::Output {
            name: "probe.csv".to_owned(),
            media_type: "text/csv".to_owned(),
            sha256: sha256_hex(&output),
            size: i64::try_from(output.len()).expect("size"),
        },
        producer: p::Producer {
            product_version: Some("test".to_owned()),
            signing_key_id: key.key_id(),
        },
        claim: p::CLAIM,
    });
    let statement = provenance.statement().expect("statement");
    let envelope = key.wrap_and_sign_dsse(p::PAYLOAD_TYPE, &statement);
    let packed = p::package("probe.csv", &output, &provenance, &envelope).expect("package");

    let unpacked = private_directory(&std::env::temp_dir(), "vectispire-rust-agent-test-package-")
        .expect("directory");
    let entries =
        vectispire_domain::checklists::document_zip::entries(&packed.content).expect("zip");
    assert_eq!(
        entries
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["probe.csv", "provenance.json"],
        "the file is never signed raw by the key VEX and CSAF are signed with"
    );
    for (name, bytes) in &entries {
        std::fs::write(unpacked.join(name), bytes).expect("entry");
    }
    std::fs::write(
        unpacked.join("vectispire-signing-key.pub"),
        key.public().to_pem(),
    )
    .expect("key");
    std::fs::write(
        unpacked.join("tampered.csv"),
        [output.clone(), b"1\n".to_vec()].concat(),
    )
    .expect("tampered");
    let cosign = |file: &str| {
        let docker = &docker;
        let unpacked = unpacked.clone();
        let file = file.to_owned();
        async move {
            docker
                .run(
                    ContainerRun::of(
                        COSIGN,
                        vec![
                            "verify-blob-attestation".to_owned(),
                            "--key=/package/vectispire-signing-key.pub".to_owned(),
                            "--insecure-ignore-tlog=true".to_owned(),
                            format!("--type={}", p::PREDICATE_TYPE),
                            "--signature=/package/provenance.json".to_owned(),
                            format!("/package/{file}"),
                        ],
                        vec![vectispire_scanning::container::Mount::read_only(
                            &unpacked, "/package",
                        )],
                        "vectispire-rust-agent-test-package",
                    )
                    .running_as_owner_of(&unpacked),
                )
                .await
                .expect("cosign ran")
        }
    };
    let verified = cosign("probe.csv").await;
    let tampered = cosign("tampered.csv").await;
    remove_tree(&unpacked);
    assert_eq!(verified.exit_code, 0, "{}", verified.stderr);
    assert_ne!(tampered.exit_code, 0, "the statement names another file");
}

// ------------------------------------------------------------------------- the scanners and the fingerprint

/// The scanner images of **Java 1.0 final** (`ScannerImages.java:62-66` at `d0d24f642`), kept here for
/// one purpose: what they emit is what every stored issue was fingerprinted from. gitleaks' is the one
/// [`ScannerImages::pinned`] still carries.
fn java_images() -> ScannerImages {
    ScannerImages {
        syft: "anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026"
            .to_owned(),
        grype: "anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db"
            .to_owned(),
        gitleaks:
            "zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
                .to_owned(),
        checkov:
            "bridgecrew/checkov@sha256:12a62da01af22654883aee3b9da18ba4297f123f5122663bf65235db37934144"
                .to_owned(),
        semgrep:
            "semgrep/semgrep@sha256:bdf7013b2c3634a487671158da77c554f531742326b543a9464d2adf6c433ac8"
                .to_owned(),
    }
}

/// alpine 3.18.0 by index digest: an image whose packages carry the qualifiers a purl is spelled with
/// (`?arch=…&distro=alpine-3.18.0`), which a repository's packages do not.
const WITNESS_IMAGE: &str =
    "alpine@sha256:02bb6f428431fbc2809c5d1b41eab5a68350194fb508869a33cb1af4444c9b11";

/// The witness repository: one package per ecosystem a purl is spelled differently for — a scoped npm
/// name among them, whose `@` is percent-encoded or not at the cataloguer's choice — and a secret, an
/// `eval` and a misconfiguration both at the root and under a sub-directory. **Frozen**: a change here
/// changes the reference, and the reference is only ever written with Java's images.
fn witness_repository(into: &Path) {
    let key = format!("{}{}", "AKIA", "Z7QW3RTYUIOPLKJH");
    let write = |path: &str, content: &str| {
        let file = into.join(path);
        std::fs::create_dir_all(file.parent().expect("a parent")).expect("directory");
        std::fs::write(file, content).expect("witness file");
    };
    write(
        "app/config.py",
        &format!(
            "import os\n\nAWS_ACCESS_KEY_ID = \"{key}\"\n\n\ndef run(expression):\n    return eval(expression)\n"
        ),
    );
    write(
        "services/api/src/handler.py",
        &format!(
            "AWS_ACCESS_KEY_ID = \"{key}\"\n\n\ndef handle(event):\n    return eval(event[\"body\"])\n"
        ),
    );
    write(
        "requirements.txt",
        "django==1.11.0\nrequests==2.19.0\nPyYAML==5.3\n",
    );
    write(
        "web/package-lock.json",
        r#"{
  "name": "shop-web",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "shop-web", "version": "1.0.0", "dependencies": { "@babel/traverse": "7.20.0", "lodash": "4.17.15" } },
    "node_modules/@babel/traverse": {
      "version": "7.20.0",
      "resolved": "https://registry.npmjs.org/@babel/traverse/-/traverse-7.20.0.tgz",
      "integrity": "sha512-5+cAXQNARgjRUK0JWu2UBwja4JLSO/rBMPJzpsKb+oBF5xlUuCfljQepS4XypBQoiigL0VQjTZy6WiONtUdScQ=="
    },
    "node_modules/lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
      "integrity": "sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A=="
    }
  }
}
"#,
    );
    write(
        "java/pom.xml",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId>
  <artifactId>shop-batch</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.9.8</version>
    </dependency>
  </dependencies>
</project>
"#,
    );
    write(
        "go/go.mod",
        "module example.org/shop\n\ngo 1.20\n\nrequire (\n\tgolang.org/x/text v0.3.0\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n",
    );
    write(
        "Gemfile.lock",
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 2.0.1)\n",
    );
    write(
        "infra/main.tf",
        "resource \"aws_s3_bucket\" \"data\" {\n  bucket = \"shop-data\"\n  acl    = \"public-read\"\n}\n",
    );
    write(
        "services/api/Dockerfile",
        "FROM alpine:3.18.0\nADD https://example.org/tool.tgz /opt/\nCMD [\"/bin/sh\"]\n",
    );
    write(
        "deploy/k8s/deployment.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: shop\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: shop\n  template:\n    metadata:\n      labels:\n        app: shop\n    spec:\n      containers:\n        - name: shop\n          image: shop:latest\n          securityContext:\n            privileged: true\n",
    );
    write(
        "pyproject.toml",
        "[project]\nname = \"shop\"\nversion = \"4.2.0\"\n",
    );
}

/// One line per distinct identity: what is hashed, readable, then the hash. A package's line is its
/// purl when it has one, as the fingerprint takes it.
fn identity_lines(
    target: vectispire_domain::target::ScanTarget,
    artifacts: &vectispire_domain::scan_artifacts::ScanArtifacts,
) -> BTreeSet<String> {
    let observed = vectispire_domain::ingest::observe(1, target, artifacts, None);
    observed
        .observation
        .findings
        .iter()
        .map(|finding| {
            let fingerprint = vectispire_domain::backlog::fingerprint_of(target, finding)
                .expect("no tool-scoped finding here");
            let package = finding
                .purl
                .as_deref()
                .filter(|purl| !purl.is_empty())
                .or(finding.package_name.as_deref())
                .unwrap_or("-");
            format!(
                "{}\t{}\t{}\t{}\t{}",
                finding.kind.wire_name(),
                finding.identifier.as_deref().unwrap_or("-"),
                package,
                finding.file_path.as_deref().unwrap_or("-"),
                fingerprint.as_str()
            )
        })
        .collect()
}

/// The catalogue's packages as the licence and end-of-life findings name them: `type`, `name`, `purl`.
/// The purl's `arch` is the scanning host's — the reference is written on one machine and read on
/// another — so it is replaced by `*`; the qualifier's presence and place are still compared.
fn component_lines(
    artifacts: &vectispire_domain::scan_artifacts::ScanArtifacts,
) -> BTreeSet<String> {
    let sbom = artifacts.sbom.as_ref().expect("an SBOM");
    let document: serde_json::Value =
        serde_json::from_str(&sbom.column()).expect("the SBOM is JSON");
    let text = |artifact: &serde_json::Value, key: &str| {
        artifact
            .get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-")
            .to_owned()
    };
    document
        .get("artifacts")
        .and_then(serde_json::Value::as_array)
        .expect("a catalogue")
        .iter()
        .map(|artifact| {
            format!(
                "component\t{}\t{}\t{}",
                text(artifact, "type"),
                text(artifact, "name"),
                host_free(&text(artifact, "purl"))
            )
        })
        .collect()
}

/// `arch=aarch64` → `arch=*`.
fn host_free(purl: &str) -> String {
    let Some(start) = purl.find("arch=") else {
        return purl.to_owned();
    };
    let value = start + "arch=".len();
    let end = purl[value..].find('&').map_or(purl.len(), |at| value + at);
    format!("{}*{}", &purl[..value], &purl[end..])
}

/// The witness repository and the witness image, scanned with `images`: the repository's artifacts, then
/// the image's.
async fn scan_witnesses(
    images: ScannerImages,
) -> (
    vectispire_domain::scan_artifacts::ScanArtifacts,
    vectispire_domain::scan_artifacts::ScanArtifacts,
) {
    use vectispire_domain::task::ImageReference;
    let daemon = GitDaemon::start(witness_repository);
    let executor = ContainerExecutor::new("docker", docker(), settings(images));
    let repository = executor
        .run(
            &assignment(
                &daemon.url,
                &[Step::Dependencies, Step::Secrets, Step::Iac, Step::Sast],
            ),
            &supplies(),
        )
        .await
        .expect("the repository scan ran");
    assert_eq!(repository.failures, Vec::new(), "no step failed");
    let (name, digest) = WITNESS_IMAGE.split_once('@').expect("pinned by digest");
    let image = executor
        .run(
            &Assignment {
                scan_id: 2,
                attempt: 1,
                task: ScanTask::image(
                    ImageReference {
                        registry: None,
                        image_name: name.to_owned(),
                        tag: digest.to_owned(),
                    },
                    Some(daemon_platform()),
                ),
                credentials: Credentials::default(),
            },
            &supplies(),
        )
        .await
        .expect("the image scan ran");
    assert_eq!(image.failures, Vec::new(), "no step failed");
    (repository, image)
}

/// What does not depend on the day: the packages as the cataloguer spells them, and every finding but a
/// vulnerability — the matcher's database is today's, and tomorrow's knows more.
fn stable_lines(
    repository: &vectispire_domain::scan_artifacts::ScanArtifacts,
    image: &vectispire_domain::scan_artifacts::ScanArtifacts,
) -> String {
    use vectispire_domain::target::ScanTarget;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};
    let mut out = String::new();
    let mut section = |title: &str, lines: BTreeSet<String>| {
        out.push_str("== ");
        out.push_str(title);
        out.push('\n');
        for line in lines
            .iter()
            .filter(|line| !line.starts_with("vulnerability\t"))
        {
            out.push_str(line);
            out.push('\n');
        }
    };
    section("repository components", component_lines(repository));
    section(
        "repository findings",
        identity_lines(ScanTarget::Repository(RepositoryId(1)), repository),
    );
    section("image components", component_lines(image));
    section(
        "image findings",
        identity_lines(ScanTarget::Container(ContainerId(1)), image),
    );
    out
}

fn vulnerability_lines(
    repository: &vectispire_domain::scan_artifacts::ScanArtifacts,
    image: &vectispire_domain::scan_artifacts::ScanArtifacts,
) -> BTreeSet<String> {
    use vectispire_domain::target::ScanTarget;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};
    identity_lines(ScanTarget::Repository(RepositoryId(1)), repository)
        .into_iter()
        .chain(identity_lines(ScanTarget::Container(ContainerId(1)), image))
        .filter(|line| line.starts_with("vulnerability\t"))
        .collect()
}

fn fingerprint_reference() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fingerprints.java-images.txt")
}

/// **A scanner image is a data contract.** What syft, grype, gitleaks, checkov and semgrep write — a purl
/// with its qualifiers, a vulnerability's id, a rule's id, a path — is hashed as written into every
/// issue's fingerprint. The code reading it is held to Java's by `scanners_regression.rs`, on output
/// recorded once; nothing held the *tools* to what they wrote under Java 1.0, and a pin moved to a version
/// that spells one value differently resolves every issue it touches and files it again, triage lost,
/// with no error anywhere.
///
/// Two halves, since a vulnerability depends on the day's database and nothing else does:
/// - **the packages and every other finding** are compared with `fixtures/fingerprints.java-images.txt`,
///   written by this test from Java's images (`VECTISPIRE_WRITE_FINGERPRINT_REFERENCE=1`, and only then);
/// - **the vulnerabilities** are matched twice, by Java's images and by the pinned ones, against the same
///   day's database, and must fingerprint alike.
///
/// A difference names each line that left and each that arrived. Moving a pin past one is a decision —
/// keep the old image, or convert the stored fingerprints (`java_import::CONVERSIONS`) — never a
/// regenerated file.
#[tokio::test]
async fn the_pinned_scanners_fingerprint_as_java_s_did() {
    let (java_repository, java_image) = scan_witnesses(java_images()).await;
    let reference = fingerprint_reference();
    if std::env::var("VECTISPIRE_WRITE_FINGERPRINT_REFERENCE").as_deref() == Ok("1") {
        std::fs::write(&reference, stable_lines(&java_repository, &java_image))
            .expect("the reference is written");
    }
    let expected =
        std::fs::read_to_string(&reference).expect("the reference written from Java's images");
    assert_eq!(
        stable_lines(&java_repository, &java_image),
        expected,
        "Java's own images no longer give the reference: the witness changed, or an image did under its digest"
    );

    let (repository, image) = scan_witnesses(ScannerImages::pinned()).await;
    let now = stable_lines(&repository, &image);
    let (was, is): (BTreeSet<&str>, BTreeSet<&str>) =
        (expected.lines().collect(), now.lines().collect());
    assert!(
        was == is,
        "the pinned scanners no longer write what Java's wrote.\nonly under Java's images:\n{}\nonly under the pinned images:\n{}",
        was.difference(&is).copied().collect::<Vec<_>>().join("\n"),
        is.difference(&was).copied().collect::<Vec<_>>().join("\n"),
    );

    let (before, after) = (
        vulnerability_lines(&java_repository, &java_image),
        vulnerability_lines(&repository, &image),
    );
    assert!(
        !before.is_empty(),
        "the witnesses hold known vulnerabilities"
    );
    assert!(
        before == after,
        "the pinned matcher no longer names the vulnerabilities as Java's did.\nonly under Java's images:\n{}\nonly under the pinned images:\n{}",
        before
            .difference(&after)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n"),
        after
            .difference(&before)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n"),
    );
}
