//! **An in-line suppression in the scanned source is reported, never obeyed.** A `# nosemgrep`, a
//! `#checkov:skip=…` or a `gitleaks:allow` dropped the finding, the scan read "ran, found nothing", the open
//! issue resolved (decision 0007) and the gate passed — on a commit, with no triage and no name. Each
//! finding now comes back marked, and with the identity it has without the comment: an issue that exists
//! keeps its fingerprint, its triage with it.
//!
//! The fixtures under `tests/fixtures/suppressions/` are **the pinned images' real output** (`images.rs`),
//! run on 2026-12-08 with the agent's own arguments on a tree holding each form:
//!
//! - `semgrep.json` and `semgrep.sarif`: semgrep 1.171.0, `--disable-nosem --sarif-output=…`, on
//!   `app/run.py` (`eval` on lines 2, 5 `# nosemgrep`, 8 `# nosem: <another rule id>`), `app/above.py`
//!   (`# nosemgrep: <the rule id>` on the line above), `app/upper.py` (`# NOSEMGREP`) and
//!   `odd dir/my file%é.py` (`# nosemgrep`, a path SARIF could have encoded).
//! - `checkov.json`: checkov 3.3.9 on `infra/main.tf` (`#checkov:skip=CKV_AWS_18:<reason>` and
//!   `#checkov:skip=CKV2_AWS_6` in a bucket), `infra/Dockerfile` (`# checkov:skip=CKV_DOCKER_2: <reason>`)
//!   and `infra/pod.yaml` (the annotation `checkov.io/skip1: CKV_K8S_20=<reason>`);
//!   `checkov-without-comments.json` on the same tree with each waiver replaced by a line that waives nothing.
//!
//! gitleaks' form is proven on the real binary by `tests/docker.rs` (`--features docker-tests`): a fixture
//! of its report would hold a key, and the repository's own secret scan reads this tree.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use vectispire_agent::scanning::{iac, sast, secrets};
use vectispire_domain::json_tree::JsonNode;
use vectispire_domain::scan_artifacts::{IacFinding, SastFinding};

fn fixture(name: &str) -> JsonNode {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/suppressions")
        .join(name);
    JsonNode::read(&std::fs::read_to_string(path).expect("fixture")).expect("json")
}

/// What enters the issue's fingerprint, and the line, which places it.
fn sast_identity(f: &SastFinding) -> (Option<&str>, Option<&str>, i32) {
    (f.rule_id.as_deref(), f.file.as_deref(), f.line)
}

#[test]
fn semgrep_reports_every_nosemgrep_finding_marked_from_its_sarif_copy() {
    let payload = fixture("semgrep.json");
    let suppressed = sast::Suppressed::of_sarif(&fixture("semgrep.sarif")).expect("sarif");
    let marked = sast::findings_marked(&payload, "", &suppressed).expect("read");
    let mut found: Vec<(&str, i32, Option<&str>)> = marked
        .iter()
        .map(|f| {
            (
                f.file.as_deref().expect("file"),
                f.line,
                f.suppressed_in_source.as_deref(),
            )
        })
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        vec![
            // On the line above: the snippet does not hold it.
            ("app/above.py", 3, Some("nosemgrep")),
            ("app/run.py", 2, None),
            ("app/run.py", 5, Some("nosemgrep")),
            // A comment naming another rule suppresses nothing, and marks nothing.
            ("app/run.py", 8, None),
            ("app/upper.py", 2, Some("NOSEMGREP")),
            ("odd dir/my file%é.py", 2, Some("nosemgrep")),
        ]
    );
    // The mark is the only difference: the identity is the unmarked reading's.
    let unmarked = sast::findings(&payload, "").expect("read");
    assert_eq!(
        marked.iter().map(sast_identity).collect::<Vec<_>>(),
        unmarked.iter().map(sast_identity).collect::<Vec<_>>()
    );
    assert!(unmarked.iter().all(|f| f.suppressed_in_source.is_none()));
}

#[test]
fn a_sarif_copy_of_another_shape_is_refused_rather_than_read_as_no_suppression() {
    for document in [
        "{}",
        r#"{"runs":{}}"#,
        r#"{"runs":[{}]}"#,
        r#"{"runs":[{"results":3}]}"#,
    ] {
        let failed = sast::Suppressed::of_sarif(&JsonNode::read(document).expect("json"))
            .expect_err(document);
        assert!(failed.message.contains("SARIF copy"), "{}", failed.message);
    }
    // A result without an in-source suppression marks nothing; an external one is not the source's.
    let none = sast::Suppressed::of_sarif(
        &JsonNode::read(
            r#"{"runs":[{"results":[{"ruleId":"r","suppressions":[{"kind":"external"}],"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/repo/source/a.py"},"region":{"startLine":1,"startColumn":1}}}]}]}]}"#,
        )
        .expect("json"),
    )
    .expect("read");
    assert_eq!(none, sast::Suppressed::default());
}

/// What enters the issue's fingerprint, and the line.
fn iac_identity(f: &IacFinding) -> (String, String, i32, String) {
    (
        f.check_id.clone().expect("id"),
        f.file.clone().expect("file"),
        f.line,
        f.resource.clone().unwrap_or_default(),
    )
}

#[test]
fn checkov_reports_every_skipped_check_marked_with_the_identity_of_its_failure() {
    let found = iac::findings(&fixture("checkov.json"), "").expect("read");
    let mut skipped: Vec<(String, String, String)> = found
        .iter()
        .filter_map(|f| {
            f.suppressed_in_source.clone().map(|mark| {
                (
                    f.check_id.clone().expect("id"),
                    f.file.clone().expect("file"),
                    mark,
                )
            })
        })
        .collect();
    skipped.sort();
    assert_eq!(
        skipped,
        vec![
            (
                "CKV2_AWS_6".into(),
                "infra/main.tf".into(),
                "checkov:skip".into()
            ),
            (
                "CKV_AWS_18".into(),
                "infra/main.tf".into(),
                "checkov:skip: Access logging is collected elsewhere".into()
            ),
            (
                "CKV_DOCKER_2".into(),
                "infra/Dockerfile".into(),
                "checkov:skip: no healthcheck in batch jobs".into()
            ),
            (
                "CKV_K8S_20".into(),
                "infra/pod.yaml".into(),
                "checkov:skip: privilege escalation is needed by the init step".into()
            ),
        ]
    );
    // Without the comments, the same tree fails exactly these checks — same id, same file, same line, same
    // resource: the issue a skip would have resolved is the issue the marked finding keeps open.
    let mut marked: Vec<_> = found.iter().map(iac_identity).collect();
    let mut failed: Vec<_> = iac::findings(&fixture("checkov-without-comments.json"), "")
        .expect("read")
        .iter()
        .map(iac_identity)
        .collect();
    marked.sort();
    failed.sort();
    assert_eq!(marked, failed);
}

#[test]
fn a_skipped_list_of_another_shape_is_refused_and_an_absent_one_is_none() {
    let read = |text: &str| iac::findings(&JsonNode::read(text).expect("json"), "");
    assert_eq!(
        read(r#"{"results":{"failed_checks":[],"skipped_checks":3}}"#),
        None
    );
    assert_eq!(
        read(r#"{"results":{"failed_checks":[],"skipped_checks":[1]}}"#),
        None
    );
    assert_eq!(read(r#"{"results":{"failed_checks":[]}}"#), Some(vec![]));
    assert_eq!(
        read(r#"{"results":{"failed_checks":[],"skipped_checks":null}}"#),
        Some(vec![])
    );
}

/// A clone of its own under the system's temporary directory.
struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        Self(
            vectispire_agent::scanning::workspace::private_directory(
                &std::env::temp_dir(),
                "vectispire-rust-agent-test-allow-",
            )
            .expect("clone"),
        )
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        vectispire_agent::scanning::workspace::remove_tree(&self.0);
    }
}

#[test]
fn gitleaks_allow_is_read_on_the_finding_s_own_lines_inside_the_clone() {
    let clone = Tree::new();
    std::fs::create_dir_all(clone.0.join("app")).expect("app");
    std::fs::write(
        clone.0.join("app/config.py"),
        "plain = 1\nwaived = 2  # gitleaks:allow\nkey = \"\"\"\nmulti\n\"\"\"  # gitleaks:allow\n",
    )
    .expect("file");
    let allowed = |file: &str, from, to| secrets::allowed_in_source(&clone.0, file, from, to);
    assert!(!allowed("/repo/source/app/config.py", 1, 1));
    assert!(allowed("/repo/source/app/config.py", 2, 2));
    // A secret spanning lines: gitleaks reads the signature on any of them.
    assert!(allowed("/repo/source/app/config.py", 3, 5));
    assert!(!allowed("/repo/source/app/config.py", 3, 4));
    // Lines that do not exist, or no line at all.
    assert!(!allowed("/repo/source/app/config.py", 9, 9));
    assert!(!allowed("/repo/source/app/config.py", 0, 0));
    assert!(!allowed("/repo/source/app/config.py", 3, 2));
    // Never outside the clone, never through a link.
    std::fs::write(clone.0.join("outside.txt"), "x # gitleaks:allow\n").expect("outside");
    assert!(!allowed("/repo/source/app/../outside.txt", 1, 1));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(clone.0.join("outside.txt"), clone.0.join("app/link.py"))
            .expect("file link");
        assert!(!allowed("/repo/source/app/link.py", 1, 1));
        std::os::unix::fs::symlink(clone.0.join("app"), clone.0.join("through")).expect("dir link");
        assert!(!allowed("/repo/source/through/config.py", 2, 2));
    }
    // The mark is the signature, never the line: the line holds the secret.
    let report = r#"[{"RuleID":"r","File":"/repo/source/app/config.py","StartLine":2,"EndLine":2},{"RuleID":"r","File":"/repo/source/app/config.py","StartLine":1,"EndLine":1}]"#;
    let found = secrets::read_marked(report, |file, from, to| {
        allowed(file, from, to).then(|| secrets::ALLOW_SIGNATURE.to_owned())
    })
    .expect("read");
    assert_eq!(
        found[0].suppressed_in_source.as_deref(),
        Some("gitleaks:allow")
    );
    assert_eq!(found[1].suppressed_in_source, None);
    let mut unmarked = secrets::read(report).expect("read");
    unmarked[0].suppressed_in_source = found[0].suppressed_in_source.clone();
    assert_eq!(unmarked, found, "the mark is the only difference");
}
