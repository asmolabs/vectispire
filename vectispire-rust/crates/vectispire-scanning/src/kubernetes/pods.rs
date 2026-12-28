//! The pod one run becomes (decision 0045), and what its status says went wrong — Java's `ScanPods`,
//! **the manifest member for member and in Java's order**, proven against the JVM
//! (`parity/ScanPods.java` → `tests/kubernetes_parity.rs`).
//!
//! **Three containers.** `receive`, an init container, installs a static busybox for the wrapper and
//! waits for the workspace, so the scanner never starts on a half-copied tree. `scanner` is the request,
//! in the closed shape. `holder` outlives it so its output can be read over `exec`.
//!
//! **Standard output goes to a file, never to the log**: the kubelet rotates logs, and a report cut by a
//! rotation and read leniently is the absent-versus-empty defect (0007). So the scanner runs through the
//! busybox shell, `exec "$@" >stdout 2>stderr`, which needs the program named — the declared entrypoint.

use super::KubernetesSettings;
use crate::container::{
    Access, ContainerRun, Limits, Mount, Network, REGISTRY_LOGIN_MOUNT, SCANNER_ENVIRONMENT,
    SCRATCH_HOME, SCRATCH_MEGABYTES, STDERR_BYTES,
};
use serde_json::{Map, Value, json};
use std::time::Duration;
use vectispire_domain::json_tree::JsonNode;

pub const RECEIVE: &str = "receive";
pub const SCANNER: &str = "scanner";
pub const HOLDER: &str = "holder";
/// The workspace, each mount a subdirectory `m<i>` of it.
pub const WORK: &str = "/work";
/// Written by the agent once every mount is copied in: the scanner starts after it.
pub const RECEIVED: &str = "/work/.received";
const TOOLS: &str = "/vectispire";
const BUSYBOX: &str = "/vectispire/busybox";
pub const STDOUT: &str = "/vectispire/out/stdout";
pub const STDERR: &str = "/vectispire/out/stderr";
pub const LABEL_AGENT: &str = "vectispire.dev/agent";
const LABEL_NETWORK: &str = "vectispire.dev/network";
const LABEL_SCANNER: &str = "vectispire.dev/scanner";
/// The value a NetworkPolicy denies all traffic to; `egress` is the one allowed out (0045 §5).
const OFFLINE: &str = "none";
const ONLINE: &str = "egress";
/// Where the receiving container sees the cache volume, read-write, to seed it.
pub const CACHE: &str = "/matcher-cache";
/// The cache volume's directory of generations.
pub const GENERATIONS: &str = "generations";
/// The exit code of a process ended by `SIGKILL`.
pub const KILLED: i32 = 128 + 9;

/// Waiting reasons that will not resolve themselves: the run fails now rather than at its timeout.
const CANNOT_START: [&str; 7] = [
    "ErrImagePull",
    "ImagePullBackOff",
    "InvalidImageName",
    "ErrImageNeverPull",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
];

/// How long the pod outlives what the agent waits for, if the agent dies with it: a backstop.
const BACKSTOP: Duration = Duration::from_secs(10 * 60);

/// Where one mount's content comes from in the pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSource {
    /// A generation of the matcher's database, mounted from the cache volume rather than copied.
    pub cached: bool,
    /// For a copied mount, the name its content has under its subdirectory — empty for a directory;
    /// for a cached one, the generation's name.
    pub name: String,
}

/// How much a writable mount may hold, and so what its copy back accepts.
#[must_use]
pub fn ceiling(mount: &Mount, limits: &Limits) -> u64 {
    match mount.access {
        Access::Writable { bytes: Some(bytes) } if bytes > 0 => bytes,
        Access::Writable { .. } | Access::ReadOnly => limits.output_bytes,
    }
}

/// What the scanner may write into the work volume: each writable mount's ceiling, and the output
/// ceiling at least.
fn writable(request: &ContainerRun, limits: &Limits) -> u64 {
    let total: u64 = request
        .mounts
        .iter()
        .filter(|mount| mount.access != Access::ReadOnly)
        .map(|mount| ceiling(mount, limits))
        .sum();
    limits.output_bytes.max(total)
}

/// The pod's manifest.
#[expect(clippy::too_many_arguments)]
#[must_use]
pub fn pod(
    name: &str,
    request: &ContainerRun,
    settings: &KubernetesSettings,
    uid: i64,
    gid: i64,
    mounts: &[MountSource],
    work_bytes: u64,
    timeout: Duration,
    transfers: Duration,
) -> Value {
    let lifetime = settings.start_timeout + transfers + timeout + BACKSTOP;
    let cached = mounts.iter().any(|mount| mount.cached);
    let limits = &settings.limits;

    let mut pod_security = json!({
        "runAsNonRoot": true,
        "runAsUser": uid,
        "runAsGroup": gid,
        "seccompProfile": {"type": "RuntimeDefault"},
    });
    let mut spec = Map::new();
    spec.insert("restartPolicy".into(), "Never".into());
    // The scan pod reaches nothing of the API: the agent's token stays in the agent's pod.
    spec.insert("automountServiceAccountToken".into(), false.into());
    spec.insert("enableServiceLinks".into(), false.into());
    spec.insert("activeDeadlineSeconds".into(), lifetime.as_secs().into());
    spec.insert("terminationGracePeriodSeconds".into(), 0.into());
    spec.insert("securityContext".into(), Value::Null);
    for (field, value) in &settings.placement {
        spec.insert(field.clone(), value.clone());
    }
    if cached {
        // Writable by the scan user whatever the volume's driver created it as, relabelled only when
        // its root does not match already.
        pod_security["fsGroup"] = gid.into();
        pod_security["fsGroupChangePolicy"] = "OnRootMismatch".into();
        if let Some(node) = settings
            .cache
            .as_ref()
            .and_then(|cache| cache.node.as_deref())
            .filter(|node| !node.trim().is_empty())
        {
            on_node(&mut spec, node);
        }
    }
    spec.insert("securityContext".into(), pod_security);

    let mut volumes = vec![
        json!({"name": "work", "emptyDir": {"sizeLimit": (work_bytes + writable(request, limits) + 256 * 1024 * 1024).to_string()}}),
        // The busybox, the standard output up to its ceiling and the error stream: past it the pod is
        // evicted, a failure, never a truncation.
        json!({"name": "tools", "emptyDir": {"sizeLimit": (limits.output_bytes + STDERR_BYTES + 64 * 1024 * 1024).to_string()}}),
        memory("tmp", &format!("{SCRATCH_MEGABYTES}Mi")),
        memory("home", &format!("{SCRATCH_MEGABYTES}Mi")),
    ];
    if let Some(output) = &request.output {
        // Memory-backed with a size: the kernel answers ENOSPC past it.
        volumes.push(memory("output", &output.bytes.to_string()));
    }
    if cached && let Some(cache) = &settings.cache {
        volumes.push(
            json!({"name": "matcher-cache", "persistentVolumeClaim": {"claimName": cache.claim}}),
        );
    }
    spec.insert("volumes".into(), Value::Array(volumes));

    // **The scanner's memory, not a helper's**: it writes every mount to disk, and the kernel charges the
    // page cache of those writes to it.
    let receive_memory = (limits.memory_bytes / (1024 * 1024)).max(64);
    let mut receive = container(RECEIVE, &settings.helper_image, uid, gid, receive_memory);
    command(
        &mut receive,
        &[
            "sh",
            "-c",
            &format!(
                "mkdir -p {TOOLS}/out && cp /bin/busybox {BUSYBOX} && until [ -f {RECEIVED} ]; do sleep 0.2; done"
            ),
        ],
    );
    mount(&mut receive, "work", WORK, false, None);
    mount(&mut receive, "tools", TOOLS, false, None);
    if cached {
        mount(&mut receive, "matcher-cache", CACHE, false, None);
    }
    spec.insert("initContainers".into(), json!([receive]));

    let mut scanner = Map::new();
    scanner.insert("name".into(), SCANNER.into());
    scanner.insert("image".into(), request.image.clone().into());
    scanner.insert("imagePullPolicy".into(), "IfNotPresent".into());
    let mut scanner = Value::Object(scanner);
    match &request.entrypoint {
        Some(entrypoint) => {
            let mut wrapped: Vec<String> = [BUSYBOX, "sh", "-c"]
                .iter()
                .map(|&part| part.to_owned())
                .collect();
            wrapped.push(format!("exec \"$@\" >{STDOUT} 2>{STDERR}"));
            wrapped.push("scanner".to_owned());
            wrapped.extend(entrypoint.iter().cloned());
            wrapped.extend(request.command.iter().cloned());
            scanner["command"] = json!(wrapped);
        }
        None => scanner["args"] = json!(request.command),
    }
    let mut env: Vec<Value> = SCANNER_ENVIRONMENT
        .iter()
        .filter_map(|variable| variable.split_once('='))
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect();
    if request
        .mounts
        .iter()
        .any(|mount| mount.target == REGISTRY_LOGIN_MOUNT)
    {
        env.push(json!({"name": "DOCKER_CONFIG", "value": REGISTRY_LOGIN_MOUNT}));
    }
    scanner["env"] = Value::Array(env);
    let memory_limit = limits.memory_bytes.to_string();
    let cpu = format!("{}m", (limits.nano_cpus / 1_000_000).max(1));
    // Requests equal to limits: what the scanner is promised is what it may take.
    scanner["resources"] = json!({
        "limits": {"memory": memory_limit, "cpu": cpu},
        "requests": {"memory": memory_limit, "cpu": cpu},
    });
    scanner["securityContext"] = closed_shape(uid, gid);
    for (index, (requested, source)) in request.mounts.iter().zip(mounts).enumerate() {
        if source.cached {
            let sub = format!("{GENERATIONS}/{}", source.name);
            mount(
                &mut scanner,
                "matcher-cache",
                &requested.target,
                true,
                Some(&sub),
            );
        } else {
            let sub = if source.name.is_empty() {
                format!("m{index}")
            } else {
                format!("m{index}/{}", source.name)
            };
            mount(
                &mut scanner,
                "work",
                &requested.target,
                requested.access == Access::ReadOnly,
                Some(&sub),
            );
        }
    }
    mount(&mut scanner, "tools", TOOLS, false, None);
    mount(&mut scanner, "tmp", "/tmp", false, None);
    mount(&mut scanner, "home", SCRATCH_HOME, false, None);
    if let Some(output) = &request.output {
        mount(&mut scanner, "output", &output.target, false, None);
    }

    let mut holder = container(HOLDER, &settings.helper_image, uid, gid, 32);
    command(&mut holder, &["sleep", &lifetime.as_secs().to_string()]);
    mount(&mut holder, "work", WORK, true, None);
    mount(&mut holder, "tools", TOOLS, true, None);
    if let Some(output) = &request.output {
        mount(&mut holder, "output", &output.target, true, None);
    }
    spec.insert("containers".into(), json!([scanner, holder]));

    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "labels": {
                "app.kubernetes.io/managed-by": "vectispire-agent",
                LABEL_AGENT: settings.agent,
                LABEL_NETWORK: if request.network == Network::Bridge { ONLINE } else { OFFLINE },
                LABEL_SCANNER: label_value(&request.label),
            },
        },
        "spec": Value::Object(spec),
    })
}

/// Requires `node`, the agent's, for a pod mounting the cache volume — a ReadWriteOnce volume attaches to
/// one node. Added to each of the operator's required terms, which are ORed.
fn on_node(spec: &mut Map<String, Value>, node: &str) {
    let affinity = spec.entry("affinity").or_insert_with(|| json!({}));
    let Some(affinity) = affinity.as_object_mut() else {
        return;
    };
    let node_affinity = affinity.entry("nodeAffinity").or_insert_with(|| json!({}));
    let Some(node_affinity) = node_affinity.as_object_mut() else {
        return;
    };
    let selector = node_affinity
        .entry("requiredDuringSchedulingIgnoredDuringExecution")
        .or_insert_with(|| json!({}));
    let Some(selector) = selector.as_object_mut() else {
        return;
    };
    let terms = selector
        .entry("nodeSelectorTerms")
        .or_insert_with(|| json!([]));
    let Some(terms) = terms.as_array_mut() else {
        return;
    };
    if terms.is_empty() {
        terms.push(json!({}));
    }
    for term in terms {
        if let Some(term) = term.as_object_mut() {
            let fields = term.entry("matchFields").or_insert_with(|| json!([]));
            if let Some(fields) = fields.as_array_mut() {
                fields.push(json!({"key": "metadata.name", "operator": "In", "values": [node]}));
            }
        }
    }
}

fn container(name: &str, image: &str, uid: i64, gid: i64, memory_mib: i64) -> Value {
    json!({
        "name": name,
        "image": image,
        "imagePullPolicy": "IfNotPresent",
        "resources": {
            "limits": {"memory": format!("{memory_mib}Mi"), "cpu": "100m"},
            "requests": {"memory": format!("{memory_mib}Mi"), "cpu": "100m"},
        },
        "securityContext": closed_shape(uid, gid),
    })
}

/// The closed shape's properties that Kubernetes expresses per container (0045 §2).
fn closed_shape(uid: i64, gid: i64) -> Value {
    json!({
        "runAsNonRoot": true,
        "runAsUser": uid,
        "runAsGroup": gid,
        "allowPrivilegeEscalation": false,
        "readOnlyRootFilesystem": true,
        "privileged": false,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    })
}

fn command(container: &mut Value, parts: &[&str]) {
    container["command"] = json!(parts);
}

fn mount(container: &mut Value, volume: &str, path: &str, read_only: bool, sub_path: Option<&str>) {
    let mut entry = json!({"name": volume, "mountPath": path, "readOnly": read_only});
    if let Some(sub) = sub_path {
        entry["subPath"] = sub.into();
    }
    match container
        .get_mut("volumeMounts")
        .and_then(Value::as_array_mut)
    {
        Some(mounts) => mounts.push(entry),
        None => container["volumeMounts"] = json!([entry]),
    }
}

fn memory(name: &str, size: &str) -> Value {
    json!({"name": name, "emptyDir": {"medium": "Memory", "sizeLimit": size}})
}

/// A label value: 63 characters of `[a-z0-9-._]`, starting and ending with an alphanumeric.
#[must_use]
pub fn label_value(text: &str) -> String {
    let lower = text.to_lowercase();
    let mut value = String::new();
    let mut in_run = false;
    for c in lower.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
            value.push(c);
            in_run = false;
        } else if !in_run {
            value.push('-');
            in_run = true;
        }
    }
    let value = value.trim_start_matches(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()));
    let cut: String = value.chars().take(63).collect();
    let value = cut.trim_end_matches(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()));
    if value.is_empty() {
        "scan".to_owned()
    } else {
        value.to_owned()
    }
}

/// What makes the pod's run hopeless while it is still going — an image that cannot be pulled, a
/// container that cannot be created, a pod failed or evicted; `None` while it may still succeed.
#[must_use]
pub fn failure(pod: &JsonNode) -> Option<String> {
    let status = pod.path("status");
    if status.path("phase").text() == "Failed" {
        return Some(format!(
            "the pod failed ({}): {}",
            text_or(status.path("reason"), "no reason"),
            text_or(status.path("message"), "no message")
        ));
    }
    for kind in ["initContainerStatuses", "containerStatuses"] {
        let JsonNode::Array(containers) = status.path(kind) else {
            continue;
        };
        for container in containers {
            let waiting = container.path("state").path("waiting");
            let reason = waiting.path("reason").text_or_empty();
            if CANNOT_START.contains(&reason.as_str()) {
                return Some(format!(
                    "its {} container could not start ({reason}): {}",
                    container.path("name").text(),
                    text_or(waiting.path("message"), "no message")
                ));
            }
            let terminated = container.path("state").path("terminated");
            if kind == "initContainerStatuses"
                && !matches!(terminated, JsonNode::Missing)
                && terminated.path("exitCode").as_int(0) != 0
            {
                return Some(format!(
                    "its {} container exited {}: {}",
                    container.path("name").text(),
                    terminated.path("exitCode").as_int(0),
                    terminated.path("reason").text_or_empty()
                ));
            }
        }
    }
    None
}

fn text_or(node: &JsonNode, default: &str) -> String {
    node.text_or_none().unwrap_or_else(|| default.to_owned())
}

/// Why the pod is not scheduled yet, for a timeout's message: the scheduler's own words.
#[must_use]
pub fn pending(pod: &JsonNode) -> String {
    if let JsonNode::Array(conditions) = pod.path("status").path("conditions") {
        for condition in conditions {
            if condition.path("type").text() == "PodScheduled"
                && condition.path("status").text() == "False"
            {
                let reason = condition.path("reason").text();
                return format!(
                    "not scheduled: {}",
                    text_or(condition.path("message"), &reason)
                );
            }
        }
    }
    format!(
        "phase {}",
        text_or(pod.path("status").path("phase"), "unknown")
    )
}

/// Is the receiving init container running, ready for the workspace?
#[must_use]
pub fn receiving(pod: &JsonNode) -> bool {
    matches!(pod.path("status").path("initContainerStatuses"), JsonNode::Array(containers)
        if containers.iter().any(|c| c.path("name").text() == RECEIVE && c.path("state").has("running")))
}

/// The scanner's end, once it has ended: its exit code and the reason the runtime gives.
#[must_use]
pub fn scanner_terminated(pod: &JsonNode) -> Option<JsonNode> {
    let JsonNode::Array(containers) = pod.path("status").path("containerStatuses") else {
        return None;
    };
    containers
        .iter()
        .find(|c| c.path("name").text() == SCANNER && c.path("state").has("terminated"))
        .map(|c| c.path("state").path("terminated").clone())
}

/// The image the runtime started the scanner from, as the pod's status names it (`imageID`) — what a tag
/// or a mirror resolved to on the node (decision 0049 §1). `None` when the status names none.
#[must_use]
pub fn scanner_image_id(pod: &JsonNode) -> Option<String> {
    let JsonNode::Array(containers) = pod.path("status").path("containerStatuses") else {
        return None;
    };
    containers
        .iter()
        .find(|c| c.path("name").text() == SCANNER)
        .and_then(|c| c.path("imageID").text_or_none())
        .filter(|id| !id.trim().is_empty())
}

/// Was the scanner killed rather than left to exit? `OOMKilled` when the runtime says so — and exit 137
/// too: the runtime does not always say so (containerd#12260), and nothing in the pod sends `SIGKILL` but
/// the kernel at the memory limit or the kubelet stopping a pod failing anyway.
#[must_use]
pub fn killed(terminated: &JsonNode) -> bool {
    terminated.path("reason").text() == "OOMKilled"
        || terminated.path("exitCode").as_int(0) == KILLED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_value_is_what_kubernetes_accepts() {
        assert_eq!(label_value("syft (directory SBOM)"), "syft-directory-sbom");
        assert_eq!(label_value("plugin Ünï--x"), "plugin-n---x");
        assert_eq!(label_value("***"), "scan");
        assert_eq!(label_value(&"a".repeat(70)).len(), 63);
    }

    #[test]
    fn a_hopeless_pod_is_told_from_one_still_starting() {
        let pod = |text: &str| JsonNode::read(text).expect("json");
        assert_eq!(
            failure(&pod(
                r#"{"status":{"containerStatuses":[{"name":"scanner","state":{"waiting":{"reason":"ImagePullBackOff","message":"no"}}}]}}"#
            )),
            Some("its scanner container could not start (ImagePullBackOff): no".to_owned())
        );
        assert_eq!(
            failure(&pod(
                r#"{"status":{"phase":"Pending","containerStatuses":[{"name":"scanner","state":{"waiting":{"reason":"ContainerCreating"}}}]}}"#
            )),
            None
        );
        assert!(killed(&pod(r#"{"reason":"Error","exitCode":137}"#)));
        assert!(!killed(&pod(r#"{"reason":"Completed","exitCode":0}"#)));
        assert!(receiving(&pod(
            r#"{"status":{"initContainerStatuses":[{"name":"receive","state":{"running":{}}}]}}"#
        )));
    }
}
