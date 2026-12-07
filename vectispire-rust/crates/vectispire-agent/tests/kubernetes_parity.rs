//! **The pod each run becomes is Java's, member for member and in order** — the manifest the agent sends
//! to the API server (decision 0045). The expected documents are the JVM's: `tests/fixtures/scan-pods.jvm.txt`
//! is written by `parity/ScanPods.java`, which runs Java's own `ScanPods.pod`, compiled from its sources, on
//! the same four runs.
//!
//! No cluster runs here: this proves the manifest, not the executor's exchange with an API server. CI's
//! `kubernetes` job runs the Java executor against k3s.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;
use vectispire_agent::scanning::container::{
    BoundedOutput, ContainerRun, Limits, Mount, OUTPUT_INODES, RunAs,
};
use vectispire_agent::scanning::kubernetes::pods::{MountSource, pod};
use vectispire_agent::scanning::kubernetes::{HELPER_IMAGE, KubernetesSettings, MatcherCache};

fn jvm(case: &str) -> String {
    let golden = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scan-pods.jvm.txt"),
    )
    .expect("golden");
    let mut lines = golden.lines();
    while let Some(header) = lines.next() {
        let value = lines.next().expect("a value");
        if header == format!("== {case}") {
            return value.to_owned();
        }
    }
    panic!("the JVM has no case {case}")
}

const LIMITS: Limits = Limits {
    memory_bytes: 2048 * 1024 * 1024,
    pids: 512,
    timeout: Duration::from_secs(15 * 60),
    nano_cpus: 2000 * 1_000_000,
    output_bytes: Limits::DEFAULT_OUTPUT_BYTES,
};

fn settings(
    agent: &str,
    namespace: &str,
    start: Duration,
    placement: &str,
    cache: Option<MatcherCache>,
) -> KubernetesSettings {
    let serde_json::Value::Object(placement) = serde_json::from_str(placement).expect("json")
    else {
        panic!("an object")
    };
    KubernetesSettings {
        namespace: namespace.to_owned(),
        agent: vectispire_agent::scanning::kubernetes::pods::label_value(agent),
        helper_image: HELPER_IMAGE.to_owned(),
        default_user: "1000:1000".to_owned(),
        start_timeout: start,
        limits: LIMITS,
        placement,
        cache,
        require_isolation: true,
        probe_target: None,
        cut_off_from: None,
        registry_credentials: None,
    }
}

fn copied(name: &str) -> MountSource {
    MountSource {
        cached: false,
        name: name.to_owned(),
    }
}

fn cached(name: &str) -> MountSource {
    MountSource {
        cached: true,
        name: name.to_owned(),
    }
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|&p| p.to_owned()).collect()
}

#[test]
fn a_scanner_s_pod_is_java_s() {
    let settings = settings(
        "Edge Agent #1",
        "vs-scans",
        Duration::from_secs(300),
        r#"{"nodeSelector":{"vectispire.dev/agents":"true"},"tolerations":[{"key":"dedicated","operator":"Exists"}]}"#,
        None,
    );
    let syft = ContainerRun::of(
        "anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026",
        args(&["dir:/repo/source/services/api", "-o", "json"]),
        vec![Mount::read_only("/tmp/vectispire-scan-1", "/repo")],
        "syft (directory SBOM)",
    )
    .running_as(RunAs::User("1000:1000".to_owned()))
    .with_entrypoint(&["/syft"]);
    let manifest = pod(
        "vs-syft-directory-sbom-0a1b2c3d4e",
        &syft,
        &settings,
        1000,
        1000,
        &[copied("")],
        12_345,
        Duration::from_secs(900),
        Duration::from_secs(10),
    );
    assert_eq!(serde_json::to_string(&manifest).expect("json"), jvm("syft"));
}

#[test]
fn the_matcher_s_pod_mounts_its_cached_generation_on_the_agent_s_node() {
    let settings = settings(
        "edge",
        "vs-scans",
        Duration::from_secs(300),
        r#"{"affinity":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"pool","operator":"In","values":["scan"]}]},{}]}}}}"#,
        Some(MatcherCache {
            claim: "matcher-cache".to_owned(),
            generations: PathBuf::from("/var/lib/vectispire/db/generations"),
            node: Some("node-7".to_owned()),
        }),
    );
    let grype = ContainerRun::of(
        "anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db",
        args(&["db", "update"]),
        vec![
            Mount::read_only("/tmp/vectispire-scan-2", "/repo"),
            Mount::read_only(
                "/var/lib/vectispire/db/generations/1764000000000-0a1b2c3d",
                "/cache",
            ),
            Mount::writable_up_to(
                "/var/lib/vectispire/db/staging-x",
                "/staging",
                12 * 1024 * 1024 * 1024,
            ),
        ],
        "grype (vulnerability database)",
    )
    .with_network()
    .running_as(RunAs::User("1001:1002".to_owned()))
    .with_entrypoint(&["/grype"]);
    let manifest = pod(
        "vs-grype-0a1b2c3d4e",
        &grype,
        &settings,
        1001,
        1002,
        &[copied(""), cached("1764000000000-0a1b2c3d"), copied("")],
        0,
        Duration::from_secs(900),
        Duration::from_secs(1536),
    );
    assert_eq!(
        serde_json::to_string(&manifest).expect("json"),
        jvm("grype")
    );
}

#[test]
fn a_plugin_s_pod_holds_its_bounded_output_and_its_registry_login() {
    let settings = settings("a", "scans", Duration::from_secs(90), "{}", None);
    let plugin = ContainerRun::of(
        "registry.example/acme/scan@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e",
        args(&["--src", "/repo/source", "--out", "/repo/output/results.sarif"]),
        vec![
            Mount::writable("/tmp/vectispire-scan-3/source", "/repo/source"),
            Mount::read_only("/tmp/vectispire-scan-3/plugins/x-signer/registry-login1", "/trust/registry"),
        ],
        "plugin licences",
    )
    .running_as(RunAs::User("1000:1000".to_owned()))
    .with_bounded_output(
        BoundedOutput::new(
            "/repo/output",
            1_048_576,
            "busybox@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e",
            "results.sarif",
            OUTPUT_INODES,
        )
        .expect("bounded"),
    )
    .with_timeout(Duration::from_secs(120));
    let manifest = pod(
        "vs-plugin-licences-0a1b2c3d4e",
        &plugin,
        &settings,
        1000,
        1000,
        &[copied(""), copied("")],
        777,
        Duration::from_secs(120),
        Duration::ZERO,
    );
    assert_eq!(
        serde_json::to_string(&manifest).expect("json"),
        jvm("plugin")
    );
}

#[test]
fn a_cache_with_no_node_adds_no_affinity() {
    let settings = settings(
        "a",
        "scans",
        Duration::from_secs(300),
        "{}",
        Some(MatcherCache {
            claim: "cache".to_owned(),
            generations: PathBuf::from("/db/generations"),
            node: Some(String::new()),
        }),
    );
    let matched = ContainerRun::of(
        "anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db",
        args(&["sbom:/repo/sbom.json", "-o", "json"]),
        vec![Mount::read_only(
            "/db/generations/1764000000001-ffffffff",
            "/cache",
        )],
        "grype (SBOM analysis)",
    )
    .running_as(RunAs::User("1000:1000".to_owned()))
    .with_entrypoint(&["/grype"]);
    let manifest = pod(
        "vs-grype-sbom-analysis-0a1b2c3d4e",
        &matched,
        &settings,
        1000,
        1000,
        &[cached("1764000000001-ffffffff")],
        0,
        Duration::from_secs(900),
        Duration::ZERO,
    );
    assert_eq!(
        serde_json::to_string(&manifest).expect("json"),
        jvm("nodeless")
    );
}
