//! **The Kubernetes executor against a real cluster** (`--features k8s-tests`, run by
//! `scripts/test-kubernetes.sh`): k3s in a privileged container, the scans' namespace under Pod Security
//! `restricted`, and every call made **as the agent's service account holding the chart's own Role** — so a
//! verb the chart drops, a field Pod Security refuses or an exchange a mock would only echo fails here. Java's
//! `kubernetesTest` (`KubernetesApiTest`, `KubernetesExecutorTest`, `ExecutorChoiceClusterTest`), carried.
//!
//! Without the cluster it fails, never skips: the variables the script sets are required.
//!
//! The tests share one cluster and run in parallel. The few that change what every pod meets — the
//! namespace's label, its network policies, an admission policy, a node's label — take [`STATE`] for
//! writing; every other takes it for reading.

#![cfg(feature = "k8s-tests")]
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use serde_json::{Map, Value, json};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use vectispire_scanning::container::{
    BoundedOutput, ContainerResult, ContainerRun, Containers, Mount, OutputFile, RunAs,
    StepFailure, StepFailureKind,
};
use vectispire_scanning::kubernetes::api::{KubernetesApi, Sink};
use vectispire_scanning::kubernetes::{
    HELPER_IMAGE, KubernetesExecutor, KubernetesSettings, MatcherCache, pods,
};
use vectispire_scanning::workspace::{Workspace, private_directory, remove_tree};

/// What every pod meets: read by a test that only runs pods, written by one that changes the namespace.
static STATE: RwLock<()> = RwLock::const_new(());

const TIMEOUT: Duration = Duration::from_secs(120);

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("{name} is not set: run scripts/test-kubernetes.sh, which starts the k3s cluster this suite needs")
    })
}

/// The cluster as the script left it.
struct Cluster {
    namespace: String,
    container: String,
    host: String,
    port: u16,
    directory: PathBuf,
}

fn cluster() -> Cluster {
    let address = required("VECTISPIRE_TEST_K8S_API");
    let (host, port) = address.rsplit_once(':').expect("host:port");
    Cluster {
        namespace: required("VECTISPIRE_TEST_K8S_NAMESPACE"),
        container: required("VECTISPIRE_TEST_K8S_CONTAINER"),
        host: host.to_owned(),
        port: port.parse().expect("a port"),
        directory: PathBuf::from(required("VECTISPIRE_TEST_K8S_DIR")),
    }
}

impl Cluster {
    /// The API as the agent's service account sees it — never as the administrator.
    fn api(&self) -> KubernetesApi {
        self.api_with(self.directory.join("token"))
    }

    fn api_with(&self, token: PathBuf) -> KubernetesApi {
        KubernetesApi::new(&self.host, self.port, &self.directory.join("ca.crt"), token)
            .expect("the API server's authority")
    }

    /// As the administrator, for what a test arranges and the agent may not do.
    fn kubectl(&self, arguments: &[&str]) -> String {
        self.kubectl_with(arguments, None)
            .unwrap_or_else(|failed| panic!("kubectl {arguments:?}: {failed}"))
    }

    fn kubectl_with(&self, arguments: &[&str], input: Option<&str>) -> Result<String, String> {
        use std::io::Write;
        let mut child = Command::new("docker")
            .args(["exec", "-i", &self.container, "kubectl"])
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("docker runs");
        if let Some(input) = input {
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(input.as_bytes())
                .expect("written");
        } else {
            drop(child.stdin.take());
        }
        let output = child.wait_with_output().expect("kubectl ends");
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    }

    fn apply(&self, manifest: &str) {
        self.kubectl_with(&["apply", "-f", "-"], Some(manifest))
            .unwrap_or_else(|failed| panic!("kubectl apply: {failed}"));
    }

    /// The `kubernetes` Service's address, as a pod reaches the API server.
    fn api_service(&self) -> String {
        self.kubectl(&[
            "get",
            "service",
            "kubernetes",
            "-n",
            "default",
            "-o",
            "jsonpath={.spec.clusterIP}",
        ])
        .trim()
        .to_owned()
    }

    /// Where that address is translated to: what a policy evaluated after translation sees.
    fn api_endpoint(&self) -> String {
        self.kubectl(&[
            "get",
            "endpoints",
            "kubernetes",
            "-n",
            "default",
            "-o",
            "jsonpath={.subsets[0].addresses[0].ip}",
        ])
        .trim()
        .to_owned()
    }

    async fn names(&self, selector: &str) -> Vec<String> {
        self.api()
            .pods(&self.namespace, selector)
            .await
            .expect("listed")
            .iter()
            .map(|pod| pod.path("metadata").path("name").text())
            .collect()
    }

    async fn await_gone(&self, selector: &str, what: &str) {
        let deadline = Instant::now() + TIMEOUT;
        while !self.names(selector).await.is_empty() {
            assert!(
                Instant::now() < deadline,
                "{what}: pods {selector} left behind"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

/// The settings a test executor runs with — Java's: 256 MiB, a 1 MiB output ceiling, two minutes a run,
/// three to start.
fn settings(cluster: &Cluster, agent: &str, memory_mib: u64) -> KubernetesSettings {
    let mut settings = KubernetesSettings::new(
        &cluster.namespace,
        agent,
        HELPER_IMAGE,
        Some("1000:1000".to_owned()),
        Duration::from_secs(180),
        memory_mib,
        500,
        Map::new(),
        None,
        false,
        None,
        None,
    )
    .expect("settings");
    settings.limits.output_bytes = 1024 * 1024;
    settings.limits.timeout = TIMEOUT;
    settings
}

fn executor(cluster: &Cluster) -> KubernetesExecutor {
    KubernetesExecutor::with(cluster.api(), settings(cluster, "test-agent", 256))
}

/// A shell "scanner": the image has no entrypoint, so the declared one is empty and the command whole.
fn shell(script: &str, mounts: Vec<Mount>) -> ContainerRun {
    ContainerRun::of(
        HELPER_IMAGE,
        vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()],
        mounts,
        "shell test",
    )
    .with_entrypoint(&[])
}

/// Runs it and expects a failure; says what came back when it did not — "expected an error" tells nothing.
async fn failed(executor: &KubernetesExecutor, run: ContainerRun) -> StepFailure {
    match executor.run(run).await {
        Err(failure) => failure,
        Ok(result) => panic!(
            "the run returned, exit {}, standard output {:?}, errors {:?}",
            result.exit_code,
            result.stdout.trim(),
            result.stderr.trim()
        ),
    }
}

async fn ran(executor: &KubernetesExecutor, run: ContainerRun) -> ContainerResult {
    executor
        .run(run)
        .await
        .unwrap_or_else(|failure| panic!("the run failed: {failure}"))
}

fn directory(prefix: &str) -> PathBuf {
    private_directory(
        &std::env::temp_dir(),
        &format!("vectispire-rust-agent-test-{prefix}-"),
    )
    .expect("a directory")
}

/// A pod in the closed shape, created as the agent: the namespace admits nothing wider.
fn sleeper(name: &str, labels: Value, volumes: bool) -> Value {
    let mut container = json!({
        "name": "box", "image": HELPER_IMAGE, "command": ["sh", "-c", "sleep 600"],
        "securityContext": {"runAsNonRoot": true, "runAsUser": 1000, "runAsGroup": 1000,
            "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
            "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}},
    });
    let mut spec = json!({"restartPolicy": "Never", "automountServiceAccountToken": false,
        "terminationGracePeriodSeconds": 0});
    if volumes {
        container["volumeMounts"] = json!([{"name": "work", "mountPath": "/work"}]);
        spec["volumes"] = json!([{"name": "work", "emptyDir": {}}]);
    }
    spec["containers"] = json!([container]);
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": labels}, "spec": spec})
}

fn unique(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    )
}

// ── The client, against a real API server ───────────────────────────────────────────────────────────

/// A running pod the client's tests exec into, deleted when dropped.
struct Target {
    api: KubernetesApi,
    namespace: String,
    name: String,
}

impl Target {
    async fn start(cluster: &Cluster) -> Self {
        let api = cluster.api();
        let name = unique("client-target");
        api.create_pod(
            &cluster.namespace,
            &sleeper(&name, json!({"vectispire.dev/run": name}), true),
        )
        .await
        .expect("created as the agent");
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let pod = api
                .pod(&cluster.namespace, &name)
                .await
                .expect("read")
                .expect("there");
            if pod.path("status").path("phase").text() == "Running" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the target pod never ran: {pod:?}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Self {
            api,
            namespace: cluster.namespace.clone(),
            name,
        }
    }

    async fn exec(
        &self,
        command: &[&str],
        stdin: Option<Vec<u8>>,
        ceiling: u64,
    ) -> Result<vectispire_scanning::kubernetes::api::ExecResult, String> {
        let input = stdin.map(|bytes| {
            let (sender, receiver) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                for chunk in bytes.chunks(100 * 1024) {
                    if sender.send(Ok(chunk.to_vec())).await.is_err() {
                        return;
                    }
                }
            });
            receiver
        });
        let command: Vec<String> = command.iter().map(|&part| part.to_owned()).collect();
        self.api
            .exec(
                &self.namespace,
                &self.name,
                "box",
                &command,
                input,
                Sink::Memory,
                ceiling,
                TIMEOUT,
            )
            .await
            .map_err(|failed| format!("{} (status {})", failed.message, failed.status))
    }
}

impl Drop for Target {
    /// On a thread and a runtime of its own, joined: a task spawned on the test's runtime is cancelled
    /// when the test returns, and the pod outlived the suite.
    fn drop(&mut self) {
        let (api, namespace, name) = (self.api.clone(), self.namespace.clone(), self.name.clone());
        let _ = std::thread::spawn(move || {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                runtime.block_on(async {
                    let _ = api.delete_pod(&namespace, &name).await;
                });
            }
        })
        .join();
    }
}

#[tokio::test]
async fn a_tree_goes_in_over_standard_input_and_comes_back_over_standard_output() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let target = Target::start(&cluster).await;
    // Larger than one chunk and one WebSocket frame, so both directions are fragmented.
    let content: Vec<u8> = (0..300 * 1024).map(|i| b'a' + (i % 26) as u8).collect();
    let tree = directory("tree");
    std::fs::create_dir_all(tree.join("tree")).expect("dir");
    std::fs::write(tree.join("tree/file.txt"), &content).expect("file");
    let mut archive = Vec::new();
    vectispire_scanning::kubernetes::archives::write(&tree, &mut archive).expect("tar");
    remove_tree(&tree);

    let extracted = target
        .exec(&["tar", "-x", "-C", "/work"], Some(archive), 1024)
        .await
        .expect("extracted");
    assert_eq!(extracted.exit_code, 0, "{}", extracted.stderr);
    let read = target
        .exec(&["cat", "/work/tree/file.txt"], None, content.len() as u64)
        .await
        .expect("read");
    assert!(!read.over_ceiling);
    assert_eq!(read.exit_code, 0);
    assert!(read.stdout == content, "the file came back changed");
}

#[tokio::test]
async fn an_exit_code_is_the_command_s_own_and_a_ceiling_is_said_rather_than_cut() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let target = Target::start(&cluster).await;
    let result = target
        .exec(&["sh", "-c", "echo oops >&2; exit 3"], None, 16)
        .await
        .expect("ran");
    assert_eq!((result.exit_code, result.stderr.as_str()), (3, "oops\n"));

    let over = target
        .exec(&["sh", "-c", "head -c 100000 /dev/zero"], None, 1000)
        .await
        .expect("ran");
    assert!(over.over_ceiling);
    assert!(over.stdout.len() <= 1001, "{}", over.stdout.len());

    // A command that cannot start is a failure, never an exit code.
    let missing = target.exec(&["no-such-binary"], None, 16).await;
    assert!(missing.is_err(), "{missing:?}");
}

#[tokio::test]
async fn a_missing_pod_is_refused_at_the_handshake_with_its_status() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let refused = cluster
        .api()
        .exec(
            &cluster.namespace,
            "absent",
            "box",
            &["true".to_owned()],
            None,
            Sink::Memory,
            16,
            TIMEOUT,
        )
        .await
        .expect_err("no such pod");
    assert_eq!(refused.status, 404, "{}", refused.message);
    // The API server's own sentence, not the transport's.
    assert!(
        refused.message.contains("pods \"absent\" not found"),
        "{}",
        refused.message
    );
}

#[tokio::test]
async fn pods_are_listed_by_label_deleted_alone_and_by_label() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let api = cluster.api();
    let run = unique("crash-leftover");
    for name in ["left-1", "left-2"] {
        api.create_pod(
            &cluster.namespace,
            &sleeper(
                &format!("{run}-{name}"),
                json!({"vectispire.dev/run": run}),
                false,
            ),
        )
        .await
        .expect("created");
    }
    let mut listed = cluster.names(&format!("vectispire.dev/run={run}")).await;
    listed.sort();
    assert_eq!(
        listed,
        vec![format!("{run}-left-1"), format!("{run}-left-2")]
    );
    assert!(
        cluster
            .names("vectispire.dev/run=nothing-has-this")
            .await
            .is_empty()
    );
    assert_eq!(api.pod(&cluster.namespace, "absent").await, Ok(None));
    // Not an error: the outcome wanted already holds.
    api.delete_pod(&cluster.namespace, "absent")
        .await
        .expect("an absent pod is deleted");

    api.delete_pods(&cluster.namespace, &format!("vectispire.dev/run={run}"))
        .await
        .expect("deleted by label");
    cluster
        .await_gone(&format!("vectispire.dev/run={run}"), "deletecollection")
        .await;

    let single = unique("single");
    api.create_pod(
        &cluster.namespace,
        &sleeper(&single, json!({"vectispire.dev/run": single}), false),
    )
    .await
    .expect("created");
    api.delete_pod(&cluster.namespace, &single)
        .await
        .expect("deleted");
    cluster
        .await_gone(&format!("vectispire.dev/run={single}"), "delete")
        .await;
}

#[tokio::test]
async fn the_role_reaches_no_other_namespace_and_the_namespace_refuses_a_privileged_pod() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let api = cluster.api();
    let elsewhere = api
        .pods("default", "a=b")
        .await
        .expect_err("not its namespace");
    assert_eq!(elsewhere.status, 403, "{}", elsewhere.message);

    let root = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "root"},
        "spec": {"containers": [{"name": "c", "image": HELPER_IMAGE, "securityContext": {"privileged": true}}]}});
    let refused = api
        .create_pod(&cluster.namespace, &root)
        .await
        .expect_err("Pod Security");
    assert!(
        refused.message.contains("restricted"),
        "{}",
        refused.message
    );
}

// ── The executor, as the agent's service account ────────────────────────────────────────────────────

#[tokio::test]
async fn standard_output_is_captured_whole_and_apart_from_the_errors() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let result = ran(
        &executor(&cluster),
        shell(
            "head -c 300000 /dev/zero | tr '\\0' a; echo warned >&2; exit 3",
            Vec::new(),
        ),
    )
    .await;
    assert_eq!(result.stdout.len(), 300_000);
    assert!(result.stdout.bytes().all(|b| b == b'a'));
    assert_eq!(result.stderr, "warned\n");
    assert_eq!(result.exit_code, 3);
}

#[tokio::test]
async fn a_read_only_mount_is_seen_and_cannot_be_written() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let tree = directory("ro");
    std::fs::create_dir_all(tree.join("source")).expect("dir");
    std::fs::write(tree.join("source/main.py"), "print('hello')\n").expect("file");
    let result = ran(
        &executor(&cluster),
        shell(
            "cat /repo/source/main.py && ! touch /repo/planted 2>/dev/null",
            vec![Mount::read_only(&tree, "/repo")],
        ),
    )
    .await;
    remove_tree(&tree);
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
    assert_eq!(result.stdout, "print('hello')\n");
}

#[tokio::test]
async fn a_registry_login_reaches_the_tool_as_its_docker_config_redacted_and_gone_after() {
    use base64::Engine as _;
    let _state = STATE.read().await;
    let cluster = cluster();
    // Invented: a robot's pull credentials for one registry, and another registry's beside them.
    let auth = base64::engine::general_purpose::STANDARD.encode("robot:s3cret-pull");
    let held = directory("registry");
    std::fs::write(
        held.join("config.json"),
        format!(
            "{{\"auths\": {{\"registry.acme.internal\": {{\"auth\": \"{auth}\"}}, \"other.acme.internal\": {{\"auth\": \"b3RoZXI6b3RoZXI=\"}}}}}}"
        ),
    )
    .expect("config");
    let mut with_secret = settings(&cluster, "test-agent", 256);
    with_secret.registry_credentials = Some(held.clone());
    let executor = KubernetesExecutor::with(cluster.api(), with_secret);
    let workspace = directory("workspace");
    let plugin = format!(
        "registry.acme.internal/security/plugin@sha256:{}",
        "d".repeat(64)
    );

    let result = ran(
        &executor,
        shell("cat \"$DOCKER_CONFIG/config.json\"", Vec::new())
            .with_registry_login_for(&plugin, workspace.clone()),
    )
    .await;
    // Read by the tool's own user, in its pod: the entry for the plugin's registry, and no other.
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
    assert!(
        result.stdout.contains("registry.acme.internal") && result.stdout.contains("[redacted]"),
        "{}",
        result.stdout
    );
    assert!(
        !result.stdout.contains(&auth) && !result.stdout.contains("other.acme.internal"),
        "{}",
        result.stdout
    );
    assert_eq!(
        std::fs::read_dir(&workspace).expect("listed").count(),
        0,
        "the login directory outlives the run"
    );
    assert!(executor.registry_access_for(&plugin).credentials_held);
    let elsewhere = format!("ghcr.io/acme/plugin@sha256:{}", "e".repeat(64));
    assert!(!executor.registry_access_for(&elsewhere).credentials_held);

    // A registry the secret does not name: no login handed, the tool reads anonymously.
    let anonymous = ran(
        &executor,
        shell("test -z \"$DOCKER_CONFIG\"", Vec::new())
            .with_registry_login_for(&elsewhere, workspace.clone()),
    )
    .await;
    assert_eq!(anonymous.exit_code, 0, "{}", anonymous.stderr);
    remove_tree(&held);
    remove_tree(&workspace);
}

#[tokio::test]
async fn what_the_scanner_writes_into_a_writable_mount_comes_back_and_only_that() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let tree = directory("written");
    std::fs::write(tree.join("kept.txt"), "kept").expect("file");
    let result = ran(
        &executor(&cluster),
        shell(
            "echo '[]' > /repo/report.json && mkdir -p /repo/deep && echo x > /repo/deep/x.txt && ln -s /etc/passwd /repo/link.json",
            vec![Mount::writable(&tree, "/repo")],
        ),
    )
    .await;
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
    assert_eq!(
        std::fs::read_to_string(tree.join("report.json")).expect("written back"),
        "[]\n"
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("deep/x.txt")).expect("written back"),
        "x\n"
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("kept.txt")).expect("kept"),
        "kept"
    );
    // A link is not a file it wrote: not brought back, so a report written as one is absent, never followed.
    assert!(std::fs::symlink_metadata(tree.join("link.json")).is_err());
    remove_tree(&tree);
}

#[tokio::test]
async fn a_writable_mount_brings_back_what_it_declares_past_the_output_ceiling() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let executor = executor(&cluster);
    // The matcher's download is a writable mount of some 3 GB against a 256 MiB output ceiling; here 3 MiB
    // against this executor's 1 MiB. Undeclared, the same write is refused.
    let declared = directory("declared");
    let result = ran(
        &executor,
        shell(
            "head -c 3145728 /dev/zero > /db/database",
            vec![Mount::writable_up_to(&declared, "/db", 8 * 1024 * 1024)],
        ),
    )
    .await;
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
    assert_eq!(
        std::fs::metadata(declared.join("database"))
            .expect("back")
            .len(),
        3 * 1024 * 1024
    );
    remove_tree(&declared);

    let undeclared = directory("undeclared");
    let refused = failed(
        &executor,
        shell(
            "head -c 3145728 /dev/zero > /db/database",
            vec![Mount::writable(&undeclared, "/db")],
        ),
    )
    .await;
    assert!(
        refused
            .message
            .contains("more than 1048576 bytes into its workspace"),
        "{refused}"
    );
    remove_tree(&undeclared);
}

#[tokio::test]
async fn a_written_name_with_a_line_break_is_refused_not_listed() {
    let _state = STATE.read().await;
    let cluster = cluster();
    // One name per line: a name with a break in it could make the holder archive a path the scanner chose.
    let tree = directory("newline");
    let refused = failed(
        &executor(&cluster),
        shell(
            "touch \"/repo/x$(printf '\\ny')\"",
            vec![Mount::writable(&tree, "/repo")],
        ),
    )
    .await;
    remove_tree(&tree);
    assert!(refused.message.contains("line break"), "{refused}");
}

#[tokio::test]
async fn an_output_that_cannot_be_read_back_is_a_failure_not_an_empty_report() {
    let _state = STATE.read().await;
    let cluster = cluster();
    // The scanner removes the file its output goes to: an absent report, never "".
    let refused = failed(
        &executor(&cluster),
        shell(&format!("rm {}; echo '[]'", pods::STDOUT), Vec::new()),
    )
    .await;
    assert!(
        refused.message.contains("could not be read back"),
        "{refused}"
    );
}

#[tokio::test]
async fn output_past_the_ceiling_is_a_failure_not_a_truncation() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let refused = failed(
        &executor(&cluster),
        shell("head -c 2000000 /dev/zero", Vec::new()),
    )
    .await;
    assert!(
        refused.message.contains("more than 1048576 bytes"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_bounded_output_is_read_back_and_measured() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let executor = executor(&cluster);
    let bounded =
        BoundedOutput::new("/output", 64 * 1024, HELPER_IMAGE, "report.json", 64).expect("bounded");
    let as_owner = |script: &str| {
        shell(script, Vec::new())
            .running_as(RunAs::User("1000:1000".to_owned()))
            .with_bounded_output(bounded.clone())
    };
    let written = ran(
        &executor,
        as_owner("echo '{\"ok\":true}' > /output/report.json"),
    )
    .await
    .output
    .expect("collected");
    assert_eq!(written.file, OutputFile::Read(b"{\"ok\":true}\n".to_vec()));
    assert!(!written.full());

    let missing = ran(&executor, as_owner("true"))
        .await
        .output
        .expect("collected");
    assert_eq!(missing.file, OutputFile::Missing);

    // The kernel's ENOSPC, as on Docker's tmpfs: the directory reports itself full.
    let full = ran(
        &executor,
        as_owner("head -c 200000 /dev/zero > /output/filler; true"),
    )
    .await
    .output
    .expect("collected");
    assert!(full.full(), "{full:?}");
}

#[tokio::test]
async fn a_scanner_past_its_timeout_is_stopped() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let refused = failed(
        &executor(&cluster),
        shell("sleep 120", Vec::new()).with_timeout(Duration::from_secs(5)),
    )
    .await;
    assert_eq!(refused.kind, StepFailureKind::TimedOut, "{refused}");
}

#[tokio::test]
async fn a_scanner_out_of_memory_is_a_failure() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let small = KubernetesExecutor::with(cluster.api(), settings(&cluster, "test-agent", 48));
    // Either sentence: whether the runtime reports `OOMKilled` or only the kill's 137 is containerd's race
    // (containerd#12260), not ours — the next test holds the second case, which this one cannot choose.
    let refused = failed(
        &small,
        shell(
            "a=$(head -c 200000000 /dev/zero | tr '\\0' a); echo ${#a}",
            Vec::new(),
        ),
    )
    .await;
    assert!(
        refused
            .message
            .contains("out of memory (its limit is 48 MiB)"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_scanner_killed_without_a_reason_is_a_failure() {
    let _state = STATE.read().await;
    let cluster = cluster();
    // A child takes the SIGKILL — the scanner's shell is its container's init and ignores one from inside —
    // and the shell passes its 137 on. `$!`, never `$$`: Kubernetes reads `$$` in a command as an escaped `$`.
    let refused = failed(
        &executor(&cluster),
        shell("sleep 60 & kill -9 $!; wait $!; exit $?", Vec::new()),
    )
    .await;
    assert!(
        refused.message.contains("was killed (exit 137, SIGKILL)"),
        "{refused}"
    );
}

#[tokio::test]
async fn an_image_that_cannot_be_pulled_is_a_failure_at_once() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let absent = ContainerRun::of(
        &format!("busybox@sha256:{}", "0".repeat(64)),
        vec!["true".to_owned()],
        Vec::new(),
        "absent image",
    )
    .with_entrypoint(&[]);
    let started = Instant::now();
    let refused = failed(&executor(&cluster), absent).await;
    assert!(refused.message.contains("could not start"), "{refused}");
    assert!(
        started.elapsed() < Duration::from_secs(90),
        "a pull that cannot succeed waited {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn an_undeclared_entrypoint_keeps_the_image_s_and_its_output_is_a_diagnostic() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let result = ran(
        &executor(&cluster),
        ContainerRun::of(
            HELPER_IMAGE,
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "echo to-the-log".to_owned(),
            ],
            Vec::new(),
            "plugin test",
        ),
    )
    .await;
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, "");
    assert!(result.stderr.contains("to-the-log"), "{}", result.stderr);
}

#[tokio::test]
async fn root_is_never_asked() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let refused = failed(
        &executor(&cluster),
        shell("true", Vec::new()).running_as(RunAs::User("0:0".to_owned())),
    )
    .await;
    assert!(refused.message.contains("root"), "{refused}");
}

#[tokio::test]
async fn no_pod_outlives_its_run() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let agent = unique("outlives");
    let executor = KubernetesExecutor::with(cluster.api(), settings(&cluster, &agent, 256));
    ran(&executor, shell("true", Vec::new())).await;
    cluster
        .await_gone(&format!("{}={agent}", pods::LABEL_AGENT), "a finished run")
        .await;
}

#[tokio::test]
async fn a_run_dropped_mid_way_leaves_no_pod_behind() {
    let _state = STATE.read().await;
    let cluster = cluster();
    let agent = unique("dropped");
    let selector = format!("{}={agent}", pods::LABEL_AGENT);
    let executor = KubernetesExecutor::with(cluster.api(), settings(&cluster, &agent, 256));
    let dropped = tokio::time::timeout(TIMEOUT, async {
        let started = executor.run(shell("sleep 300", Vec::new()));
        tokio::pin!(started);
        // Run until the scanner is running, then drop the run as a lost lease drops the scan.
        loop {
            tokio::select! {
                outcome = &mut started => panic!("a five-minute sleep ended: {outcome:?}"),
                () = tokio::time::sleep(Duration::from_millis(500)) => {
                    let running = cluster.api().pods(&cluster.namespace, &selector).await.expect("listed");
                    if running.iter().any(|pod| pod.path("status").path("phase").text() == "Running") {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(dropped.is_ok(), "the scanner never ran");
    cluster.await_gone(&selector, "a dropped run").await;
}

#[tokio::test]
async fn matcher_generations_are_seeded_once_and_served_from_the_cache_volume() {
    let _state = STATE.read().await;
    let cluster = cluster();
    // The claim in the scans' namespace, as the chart renders it: ReadWriteOnce, k3s's local-path.
    let claim = unique("matcher-cache");
    cluster.apply(&format!(
        "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {{name: {claim}, namespace: {}}}\nspec: {{accessModes: [ReadWriteOnce], resources: {{requests: {{storage: 1Gi}}}}}}\n",
        cluster.namespace
    ));
    let root = directory("db");
    let generations = root.join("generations");
    std::fs::create_dir_all(&generations).expect("generations");
    // On the agent's node, as the chart sets it: a ReadWriteOnce volume attaches to one node.
    let node = cluster
        .kubectl(&["get", "nodes", "-o", "jsonpath={.items[0].metadata.name}"])
        .trim()
        .to_owned();
    let mut cached = settings(&cluster, "test-agent", 256);
    cached.cache = Some(MatcherCache {
        claim: claim.clone(),
        generations: generations.clone(),
        node: Some(node),
    });
    let cached = KubernetesExecutor::with(cluster.api(), cached);

    let first = generations.join("1761400000000-aaaaaaaa");
    std::fs::create_dir_all(&first).expect("first");
    std::fs::write(first.join("vulnerability.db"), "first").expect("db");
    let read = ran(
        &cached,
        shell(
            "cat /cache/vulnerability.db",
            vec![Mount::read_only(&first, "/cache")],
        ),
    )
    .await;
    assert_eq!(read.stdout, "first", "{}", read.stderr);

    // A generation never changes once published, so it is not copied again: what the pod reads is the volume's.
    std::fs::write(first.join("vulnerability.db"), "changed on the agent").expect("changed");
    let again = ran(
        &cached,
        shell(
            "cat /cache/vulnerability.db; touch /cache/x 2>/dev/null && echo WROTE",
            vec![Mount::read_only(&first, "/cache")],
        ),
    )
    .await;
    assert_eq!(again.stdout, "first", "served from the volume, read-only");

    // The agent moves to a new generation and retires the old one: the volume follows.
    let second = generations.join("1761500000000-bbbbbbbb");
    std::fs::create_dir_all(&second).expect("second");
    std::fs::write(second.join("vulnerability.db"), "second").expect("db");
    remove_tree(&first);
    let moved = ran(
        &cached,
        shell(
            "cat /cache/vulnerability.db",
            vec![Mount::read_only(&second, "/cache")],
        ),
    )
    .await;
    assert_eq!(moved.stdout, "second");

    let listing = volume_listing(&cluster, &claim).await;
    assert!(
        listing.contains("1761500000000-bbbbbbbb\n")
            && listing.contains("1761500000000-bbbbbbbb.complete")
            && !listing.contains("1761400000000-aaaaaaaa"),
        "{listing}"
    );
    cluster.kubectl(&[
        "delete",
        "pvc",
        &claim,
        "-n",
        &cluster.namespace,
        "--wait=false",
    ]);
    remove_tree(&root);
}

/// The cache volume's generations, listed by a pod of the test's own: what a scan pod cannot see.
async fn volume_listing(cluster: &Cluster, claim: &str) -> String {
    let lister = unique("cache-lister");
    cluster.apply(&format!(
        r#"apiVersion: v1
kind: Pod
metadata: {{name: {lister}, namespace: {namespace}}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  volumes: [{{name: c, persistentVolumeClaim: {{claimName: {claim}}}}}]
  containers:
  - name: ls
    image: {HELPER_IMAGE}
    command: [sh, -c, "ls -a /c/generations; sleep 300"]
    volumeMounts: [{{name: c, mountPath: /c, readOnly: true}}]
    securityContext: {{runAsNonRoot: true, runAsUser: 1000, allowPrivilegeEscalation: false,
      capabilities: {{drop: [ALL]}}, seccompProfile: {{type: RuntimeDefault}}}}
"#,
        namespace = cluster.namespace
    ));
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(listed) = cluster.kubectl_with(&["logs", &lister, "-n", &cluster.namespace], None)
            && !listed.trim().is_empty()
        {
            cluster.kubectl(&[
                "delete",
                "pod",
                &lister,
                "-n",
                &cluster.namespace,
                "--grace-period=0",
                "--wait=false",
            ]);
            return listed;
        }
        assert!(Instant::now() < deadline, "the lister never ran");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test]
async fn gitleaks_finds_what_is_planted_as_a_scan_runs_it() {
    let _state = STATE.read().await;
    let cluster = cluster();
    // Assembled here, so that no file of this repository carries a token gitleaks would flag.
    let key = format!("{}{}", "AKIA", "Z7QW3RTYUIOPLKJH");
    let workspace = Workspace::create().expect("workspace");
    std::fs::create_dir_all(workspace.source()).expect("source");
    std::fs::write(
        workspace.source().join("settings.ini"),
        format!("aws_access_key_id = {key}\n"),
    )
    .expect("planted");
    vectispire_scanning::rules::place_bundled(&workspace).expect("rules");
    let found = vectispire_scanning::secrets::scan(
        &executor(&cluster),
        &vectispire_scanning::images::ScannerImages::pinned().gitleaks,
        &workspace,
        "",
    )
    .await
    .unwrap_or_else(|failure| panic!("gitleaks failed: {failure}"))
    .expect("its report read back");
    remove_tree(workspace.root());
    assert_eq!(
        found
            .iter()
            .map(|finding| finding.file.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("settings.ini")],
        "{found:?}"
    );
}

// ── The start, as the agent makes it ────────────────────────────────────────────────────────────────

fn starting(cluster: &Cluster, require_isolation: bool) -> KubernetesSettings {
    let mut settings = settings(cluster, "vs-agent", 128);
    settings.require_isolation = require_isolation;
    settings.probe_target = Some(format!("{}:443", cluster.api_service()));
    settings
}

/// The chart's two policies for the scans' namespace, as `scans-networkpolicy.yaml` renders them.
fn chart_policies(cluster: &Cluster, online_except: &str) {
    cluster.apply(&format!(
        r"apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: scans-offline, namespace: {namespace}}}
spec:
  podSelector: {{}}
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: scans-online, namespace: {namespace}}}
spec:
  podSelector: {{matchLabels: {{vectispire.dev/network: egress}}}}
  policyTypes: [Egress]
  egress:
  - ports: [{{port: 53, protocol: UDP}}, {{port: 53, protocol: TCP}}]
  - to: [{{ipBlock: {{cidr: 0.0.0.0/0, except: [{online_except}]}}}}]
",
        namespace = cluster.namespace
    ));
}

/// Removes the namespace's policies whatever the test's outcome.
struct WithoutPolicies<'a>(&'a Cluster);

impl Drop for WithoutPolicies<'_> {
    fn drop(&mut self) {
        let _ = self.0.kubectl_with(
            &["delete", "networkpolicy", "--all", "-n", &self.0.namespace],
            None,
        );
    }
}

#[tokio::test]
async fn a_scans_namespace_that_would_admit_a_privileged_pod_stops_the_start() {
    let _state = STATE.write().await;
    let cluster = cluster();
    // A namespace created outside the chart, without the label: the Role's ceiling is gone.
    cluster.kubectl(&[
        "label",
        "namespace",
        &cluster.namespace,
        "pod-security.kubernetes.io/enforce-",
    ]);
    let refused = KubernetesExecutor::start_on(cluster.api(), starting(&cluster, false)).await;
    cluster.kubectl(&[
        "label",
        "namespace",
        &cluster.namespace,
        "pod-security.kubernetes.io/enforce=restricted",
        "--overwrite",
    ]);
    let refused = refused.expect_err("refused");
    assert!(
        refused.to_string().contains("would admit a privileged pod"),
        "{refused}"
    );
}

#[tokio::test]
async fn without_policies_the_start_is_refused() {
    let _state = STATE.write().await;
    let cluster = cluster();
    let _clean = WithoutPolicies(&cluster);
    let refused = KubernetesExecutor::start_on(cluster.api(), starting(&cluster, true))
        .await
        .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("offline scan pod reached the API server")
            && refused.to_string().contains("does not start"),
        "{refused}"
    );
}

#[tokio::test]
async fn with_the_chart_s_policies_it_starts_and_its_scanners_run_once_their_pod_is_cut_off() {
    let _state = STATE.write().await;
    let cluster = cluster();
    let _clean = WithoutPolicies(&cluster);
    chart_policies(
        &cluster,
        &format!(
            "169.254.0.0/16, {}/32, {}/32",
            cluster.api_service(),
            cluster.api_endpoint()
        ),
    );
    let executor = KubernetesExecutor::start_on(cluster.api(), starting(&cluster, true))
        .await
        .unwrap_or_else(|refused| panic!("the start was refused: {refused}"));
    assert_eq!(executor.why_unavailable().await, None);
    // Through the gate, offline and online: each pod is refused the API server before its scanner starts.
    let run = shell("echo scanned", Vec::new());
    assert_eq!(ran(&executor, run.clone()).await.stdout, "scanned\n");
    assert_eq!(ran(&executor, run.with_network()).await.stdout, "scanned\n");
}

#[tokio::test]
async fn a_scan_pod_that_still_reaches_the_api_server_never_starts_its_scanner() {
    let _state = STATE.write().await;
    let cluster = cluster();
    let _clean = WithoutPolicies(&cluster);
    // The executor as a start that passed would build it; the policies gone since, or never covering this pod.
    let target = format!("{}:443", cluster.api_service());
    let mut ungated = settings(&cluster, "vs-agent", 128);
    ungated.cut_off_from = Some(target.clone());
    let executor = KubernetesExecutor::with(cluster.api(), ungated);
    let refused = failed(
        &executor,
        shell("echo scanned > /tmp/started; echo scanned", Vec::new()),
    )
    .await;
    assert!(
        refused
            .message
            .contains(&format!("was not cut off from {target}"))
            && refused.message.contains("the scanner was not started"),
        "{refused}"
    );
}

#[tokio::test]
async fn an_online_policy_that_lets_scan_pods_reach_the_api_server_is_refused() {
    let _state = STATE.write().await;
    let cluster = cluster();
    let _clean = WithoutPolicies(&cluster);
    // An online rule whose exclusions miss the API server.
    chart_policies(&cluster, "169.254.0.0/16");
    let refused = KubernetesExecutor::start_on(cluster.api(), starting(&cluster, true))
        .await
        .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("online scan pod reached the API server"),
        "{refused}"
    );
}

#[tokio::test]
async fn the_start_sweeps_this_agent_s_leftovers_and_no_one_else_s() {
    let _state = STATE.write().await;
    let cluster = cluster();
    let api = cluster.api();
    let mine = unique("sweep-mine");
    let theirs = unique("sweep-theirs");
    for (name, agent) in [("left-by-crash", &mine), ("another-agents", &theirs)] {
        api.create_pod(
            &cluster.namespace,
            &sleeper(&unique(name), json!({ pods::LABEL_AGENT: agent }), false),
        )
        .await
        .expect("created");
    }
    // Isolation not required: the operator's acknowledged choice, and the sweep alone is under test here.
    let mut swept = starting(&cluster, false);
    swept.agent.clone_from(&mine);
    let executor = KubernetesExecutor::start_on(cluster.api(), swept)
        .await
        .unwrap_or_else(|refused| panic!("the start was refused: {refused}"));
    assert_eq!(executor.why_unavailable().await, None);
    cluster
        .await_gone(
            &format!("{}={mine}", pods::LABEL_AGENT),
            "this agent's leftovers",
        )
        .await;
    assert_eq!(
        cluster
            .names(&format!("{}={theirs}", pods::LABEL_AGENT))
            .await
            .len(),
        1
    );
    api.delete_pods(
        &cluster.namespace,
        &format!("{}={theirs}", pods::LABEL_AGENT),
    )
    .await
    .expect("cleaned");
}

/// The chart's `scans-admission-policy.yaml`, as it renders for a pool selected by `vectispire.dev/agents=true`.
fn admission_policy(namespace: &str) -> String {
    format!(
        r#"apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {{name: test-scan-pods, labels: {{vectispire.dev/test: k8s}}}}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules: [{{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}}]
  validations:
  - expression: "!has(object.spec.nodeName) || object.spec.nodeName == ''"
    message: "A scan pod is placed by the scheduler: it never names its node."
  - expression: "has(object.spec.automountServiceAccountToken) && object.spec.automountServiceAccountToken == false"
    message: "A scan pod mounts no service account token."
  - expression: "has(object.spec.nodeSelector) && \"vectispire.dev/agents\" in object.spec.nodeSelector && object.spec.nodeSelector[\"vectispire.dev/agents\"] == \"true\""
    message: "A scan pod runs on the agents' pool: nodeSelector vectispire.dev/agents=true."
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {{name: test-scan-pods, labels: {{vectispire.dev/test: k8s}}}}
spec:
  policyName: test-scan-pods
  validationActions: [Deny]
  matchResources: {{namespaceSelector: {{matchLabels: {{kubernetes.io/metadata.name: {namespace}}}}}}}
"#
    )
}

/// The API server's refusal of `pod`, waited for while the policy it is applied from takes effect.
async fn refusal(cluster: &Cluster, pod: &Value) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Err(refused) = cluster
            .api()
            .create_pod_dry_run(&cluster.namespace, pod)
            .await
        {
            return refused.message;
        }
        assert!(Instant::now() < deadline, "the policy never refused {pod}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn the_admission_policy_keeps_scan_pods_on_their_pool_and_the_agent_still_starts_under_it() {
    let _state = STATE.write().await;
    let cluster = cluster();
    let node = cluster
        .kubectl(&["get", "nodes", "-o", "jsonpath={.items[0].metadata.name}"])
        .trim()
        .to_owned();
    cluster.kubectl(&[
        "label",
        "node",
        &node,
        "vectispire.dev/agents=true",
        "--overwrite",
    ]);
    cluster.apply(&admission_policy(&cluster.namespace));
    let outcome = async {
        assert!(
            refusal(&cluster, &sleeper("no-selector", json!({}), false))
                .await
                .contains("agents' pool")
        );
        let mut named = sleeper("named", json!({}), false);
        named["spec"]["nodeSelector"] = json!({"vectispire.dev/agents": "true"});
        named["spec"]["nodeName"] = json!(node);
        assert!(
            refusal(&cluster, &named)
                .await
                .contains("never names its node")
        );
        let mut token = sleeper("token", json!({}), false);
        token["spec"]["nodeSelector"] = json!({"vectispire.dev/agents": "true"});
        token["spec"]
            .as_object_mut()
            .expect("spec")
            .remove("automountServiceAccountToken");
        assert!(
            refusal(&cluster, &token)
                .await
                .contains("no service account token")
        );

        // The agent's own start: its Pod Security dry run is refused by Pod Security alone, and a scan pod
        // with the pool's placement runs.
        let mut placed = starting(&cluster, false);
        placed.placement =
            serde_json::from_value(json!({"nodeSelector": {"vectispire.dev/agents": "true"}}))
                .expect("placement");
        let executor = KubernetesExecutor::start_on(cluster.api(), placed)
            .await
            .unwrap_or_else(|refused| panic!("the start was refused: {refused}"));
        assert_eq!(executor.why_unavailable().await, None);
        assert_eq!(
            ran(&executor, shell("echo scanned", Vec::new()))
                .await
                .stdout,
            "scanned\n"
        );
    };
    let result = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
    // Whatever the outcome: the policy gone and **no longer enforced** — deleted is not yet unenforced, and
    // the next test's pods carry no pool selector.
    let _ = cluster.kubectl_with(
        &[
            "delete",
            "validatingadmissionpolicybinding,validatingadmissionpolicy",
            "-l",
            "vectispire.dev/test=k8s",
            "--ignore-not-found",
        ],
        None,
    );
    cluster.kubectl(&["label", "node", &node, "vectispire.dev/agents-"]);
    let deadline = Instant::now() + Duration::from_secs(60);
    while cluster
        .api()
        .create_pod_dry_run(&cluster.namespace, &sleeper("unpinned", json!({}), false))
        .await
        .is_err()
    {
        assert!(Instant::now() < deadline, "the policy is still enforced");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if let Err(panicked) = result {
        std::panic::resume_unwind(panicked);
    }
}

#[tokio::test]
async fn an_account_without_the_role_is_unavailable_with_the_api_server_s_answer() {
    let _state = STATE.read().await;
    let cluster = cluster();
    // The namespace's default account: it exists, its token is valid, and no Role grants it anything.
    let token = cluster
        .directory
        .join(format!("{}.token", unique("default")));
    std::fs::write(
        &token,
        cluster.kubectl(&[
            "create",
            "token",
            "default",
            "-n",
            &cluster.namespace,
            "--duration=10m",
        ]),
    )
    .expect("token");
    let executor = KubernetesExecutor::with(
        cluster.api_with(token.clone()),
        settings(&cluster, "test-agent", 256),
    );
    let why = executor.why_unavailable().await;
    let _ = std::fs::remove_file(&token);
    let why = why.expect("unavailable");
    assert!(
        why.contains(&format!("did not list pods in {}", cluster.namespace)) && why.contains("403"),
        "{why}"
    );
    assert!(!executor.exports_images());
}

// ── The choice at start: in a pod, or the Docker daemon ─────────────────────────────────────────────

fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

#[tokio::test]
async fn the_kubernetes_executor_starts_only_in_a_pod_and_docker_is_the_default() {
    use vectispire_scanning::Chosen;
    use vectispire_scanning::config::ExecutorConfig;
    use vectispire_scanning::executor::Executor as _;
    let _state = STATE.read().await;
    let cluster = cluster();
    let kubernetes = [
        ("VECTISPIRE_AGENT_EXECUTOR", "kubernetes"),
        ("VECTISPIRE_SCANS_NAMESPACE", cluster.namespace.as_str()),
        ("VECTISPIRE_KUBERNETES_SCAN_USER", "1000:1000"),
    ];
    let config = ExecutorConfig::from_lookup(&lookup(&kubernetes)).expect("configured");
    // Outside a pod: no service host, nothing to send the token to.
    let outside = Chosen::from_config(&config, &lookup(&kubernetes))
        .await
        .expect_err("not in a pod");
    assert!(outside.to_string().contains("runs in a pod"), "{outside}");
    // A service host this cluster's DNS does not vouch for: the token is not sent there. From this host the
    // cluster's own name does not resolve at all, which is refused the same way.
    let mut planted = kubernetes.to_vec();
    planted.extend([
        ("KUBERNETES_SERVICE_HOST", cluster.host.as_str()),
        ("KUBERNETES_SERVICE_PORT", "6443"),
    ]);
    let refused = Chosen::from_config(&config, &lookup(&planted))
        .await
        .expect_err("not the cluster's API server");
    assert!(
        refused.to_string().contains("kubernetes.default.svc")
            && refused.to_string().contains("does not start"),
        "{refused}"
    );

    let docker = ExecutorConfig::from_lookup(&lookup(&[])).expect("the default");
    let chosen = Chosen::from_config(&docker, &lookup(&[]))
        .await
        .expect("docker chosen");
    assert_eq!(chosen.kind(), "docker");
}

// ── A repository scanned in pods, as the binary composes the executor ───────────────────────────────

/// A bare repository holding `fill`'s tree on `main`, served by `git daemon` on a free port of the loopback —
/// this process's child, stopped by its own PID when dropped. The clone runs where the agent runs; only the
/// scanners run in pods.
struct GitDaemon {
    url: String,
    root: PathBuf,
    daemon: std::process::Child,
}

impl GitDaemon {
    fn start(fill: impl Fn(&std::path::Path)) -> Self {
        let root = directory("git");
        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("work");
        fill(&work);
        let git = |args: &[&str], at: &std::path::Path| {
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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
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

#[tokio::test]
async fn a_repository_is_scanned_in_pods_as_the_runner_composes_it() {
    use std::sync::Arc;
    use vectispire_domain::plugins::PluginManifest;
    use vectispire_domain::rules::StoredFile;
    use vectispire_domain::task::PluginRef;
    use vectispire_scanning::executor::{
        Assignment, Credentials, Executor as _, Fetched, Source, Supplies, SupplyError,
    };

    /// No control plane: the task names no rule set and no plugin, and a fetch would be refused — the
    /// agent's own client, pointed nowhere, answered the same before the executors left its crate.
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

    use vectispire_domain::task::{RepositoryTarget, ScanTask, Step, Target};
    use vectispire_scanning::clone::{HostKeyPolicy, WithoutKey};
    use vectispire_scanning::images::ScannerImages;
    use vectispire_scanning::plugins::PluginSettings;
    use vectispire_scanning::runner::{ContainerExecutor, ScanSettings};
    use vectispire_scanning::vulnerability_db::VulnerabilityDatabase;

    let _state = STATE.read().await;
    let cluster = cluster();
    // One thing for each scanner, its secret assembled here so that this file holds none; the tree's own
    // `.gitleaksignore` must not hide it.
    let daemon = GitDaemon::start(|into| {
        let key = format!("{}{}", "AKIA", "Z7QW3RTYUIOPLKJH");
        std::fs::create_dir_all(into.join("app")).expect("app");
        std::fs::create_dir_all(into.join("infra")).expect("infra");
        std::fs::write(
            into.join("app/config.py"),
            format!("import os\n\nAWS_ACCESS_KEY_ID = \"{key}\"\n\n\ndef run(expression):\n    return eval(expression)\n"),
        )
        .expect("config.py");
        std::fs::write(
            into.join("infra/main.tf"),
            "resource \"aws_s3_bucket\" \"data\" {\n  bucket = \"shop-data\"\n  acl    = \"public-read\"\n}\n",
        )
        .expect("main.tf");
        std::fs::write(
            into.join(".gitleaksignore"),
            "/repo/source/app/config.py:aws-access-token:3\n",
        )
        .expect("ignore");
    });
    let images = ScannerImages::pinned();
    let agent = unique("scan");
    let mut scan_pods = settings(&cluster, &agent, 2048);
    // A real scanner's report and the pulls of its image: the limits the agent's configuration defaults to.
    scan_pods.limits.output_bytes = 256 * 1024 * 1024;
    scan_pods.limits.timeout = Duration::from_secs(600);
    scan_pods.start_timeout = Duration::from_secs(600);
    let executor = ContainerExecutor::new(
        "kubernetes",
        KubernetesExecutor::with(cluster.api(), scan_pods),
        ScanSettings {
            database: VulnerabilityDatabase::new(
                &images.grype,
                &VulnerabilityDatabase::default_root(),
            ),
            images,
            plugins: PluginSettings::default(),
            host_keys: HostKeyPolicy::TrustEveryHost,
            without_key: WithoutKey::None,
            operator_rules: None,
            evidence_raw_cap: vectispire_domain::scan_evidence::DEFAULT_RAW_CAP_BYTES,
        },
    );
    assert_eq!(executor.probe().await.unavailable, None);
    let supplies = Supplies::from_source(Arc::new(NoControlPlane));
    let assignment = Assignment {
        scan_id: 1,
        attempt: 1,
        task: ScanTask {
            asvs_excerpts: false,
            target: Target::Repository(RepositoryTarget {
                url: daemon.url.clone(),
                branch: "main".to_owned(),
                sub_path: String::new(),
                private_key: None,
                https: None,
            }),
            rules_hash: None,
            steps: [Step::Secrets, Step::Iac, Step::Sast].into_iter().collect(),
            plugins: Vec::new(),
        },
        credentials: Credentials::default(),
    };
    let artifacts = executor
        .run(&assignment, &supplies)
        .await
        .unwrap_or_else(|failed| panic!("the scan did not run: {failed}"));

    assert_eq!(artifacts.failures, Vec::new(), "no step failed");
    let secrets = artifacts.secrets.as_ref().expect("searched");
    assert_eq!(
        secrets
            .iter()
            .map(|s| (s.rule.as_deref(), s.file.as_deref(), s.line))
            .collect::<Vec<_>>(),
        vec![(Some("aws-access-token"), Some("app/config.py"), 3)]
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
            .map(|f| (f.rule_id.as_deref(), f.file.as_deref(), f.line))
            .collect::<Vec<_>>(),
        vec![(
            Some("vectispire.python.eval-on-input"),
            Some("app/config.py"),
            7
        )]
    );
    cluster
        .await_gone(&format!("{}={agent}", pods::LABEL_AGENT), "the scan")
        .await;
}
