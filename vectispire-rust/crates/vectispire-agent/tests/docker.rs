//! **The Docker executor against a real daemon, with the pinned images** (`--features docker-tests`;
//! without a daemon it fails, never skips). A fixture repository is served by a local `git daemon`, cloned
//! over `git://` through every check a real URL meets, and scanned by syft, grype, gitleaks, checkov and
//! semgrep in the closed shape; their real output is read into the result the agent would send.
//!
//! The matcher's database is the host's (`<temp>/vectispire-vulnerability-db`, Java's directory): the
//! first run downloads it, some 3 GB.

#![cfg(feature = "docker-tests")]
#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use vectispire_agent::config::AgentConfig;
use vectispire_agent::executor::{Assignment, Credentials, Executor, Supplies};
use vectispire_agent::protocol::Client;
use vectispire_agent::scanning::clone::{HostKeyPolicy, WithoutKey};
use vectispire_agent::scanning::container::{ContainerRun, Containers, Limits, RunAs};
use vectispire_agent::scanning::docker::Docker;
use vectispire_agent::scanning::images::{OUTPUT_HOLDER, ScannerImages};
use vectispire_agent::scanning::plugins::PluginSettings;
use vectispire_agent::scanning::runner::{ContainerExecutor, ScanSettings};
use vectispire_agent::scanning::vulnerability_db::VulnerabilityDatabase;
use vectispire_agent::scanning::workspace::{private_directory, remove_tree};
use vectispire_domain::issue::Severity;
use vectispire_domain::task::{RepositoryTarget, ScanTask, Step, Target};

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
    }
}

fn docker() -> Docker {
    Docker::from_env(&|name| std::env::var(name).ok(), Limits::default_for_host())
        .expect("a daemon address")
}

fn supplies() -> Supplies {
    let vars = [
        ("VECTISPIRE_AGENT_URL", "http://127.0.0.1:9"),
        ("VECTISPIRE_AGENT_TOKEN", "unused"),
    ];
    let config = AgentConfig::from_lookup(
        &|n| {
            vars.iter()
                .find(|(k, _)| *k == n)
                .map(|(_, v)| (*v).to_owned())
        },
        &|_| None,
    )
    .expect("config");
    Supplies::new(Arc::new(Client::new(&config).expect("client")))
}

fn assignment(url: &str, steps: &[Step]) -> Assignment {
    Assignment {
        scan_id: 1,
        attempt: 1,
        task: ScanTask {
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
        vectispire_domain::failure::FailureKind::Permanent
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
    keyed.credentials.deployment_key = Some(vectispire_agent::secret::Secret::new(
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
    for _ in 0..100 {
        if running(&label) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the container of a dropped run is still there");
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
    // As root, which owns `/`: only the read-only root and the dropped capabilities stop it.
    let root = docker
        .run(
            probe("touch /root-file 2>/dev/null && echo WROTE; grep -E 'CapEff|CapBnd' /proc/self/status")
                .running_as(RunAs::Root),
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
        vectispire_agent::scanning::container::StepFailureKind::TimedOut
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
    use vectispire_agent::scanning::plugins;
    use vectispire_agent::scanning::workspace::Workspace;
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
        vectispire_agent::scanning::container::StepFailureKind::Refused(
            vectispire_domain::scan_artifacts::Refusal::Unsigned
        )
    );
}

#[tokio::test]
async fn a_plugin_that_fills_its_output_is_not_believed() {
    use vectispire_agent::scanning::plugins;
    use vectispire_agent::scanning::workspace::Workspace;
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
