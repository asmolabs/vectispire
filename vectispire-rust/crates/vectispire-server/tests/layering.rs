//! The layering of the control plane, read from its source: **a route does not reach the storage** (A-3).
//!
//! A handler is extract → service → map (`ARCHITECTURE.md`, "the application layer"): it parses its path and
//! body, calls one function of `src/services/` (or of a module's own application layer — `checklists::service`,
//! `forges`), and turns the outcome into a response. A rule written in a handler is a security decision that
//! can be exercised only through a request against a database: the four-eyes rule of a standing triage rule,
//! its expiry and the approver's independence were handler lines until they moved to
//! `vectispire_domain::triage_rules::gestures`, where they are unit-tested, and to `triage_rules_service`.
//!
//! No database: this suite reads files.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The route files that still name `vectispire_storage`, as they did before the rule: each is a module whose
/// reads and writes have not moved to a service yet. **This list only shrinks.** A file moved leaves it (a
/// stale line fails, so the list cannot keep an excuse nobody needs); a file is never added — a new route
/// calls a service.
const NOT_YET_MOVED: &[&str] = &[
    "assessment/advisor.rs",
    "assessment/asvs.rs",
    "assessment/badges.rs",
    "assessment/compliance.rs",
    "assessment/exploration.rs",
    "assessment/gate.rs",
    "assessment/history.rs",
    "assessment/owasp.rs",
    "assessment/posture.rs",
    "assessment/report_plugins.rs",
    "assessment/siem.rs",
    "assessment/threat_intel.rs",
    "assessment/triage.rs",
    "assessment/verdicts.rs",
    "delivery/audit_dossier.rs",
    "delivery/evidence_bundle.rs",
    "delivery/integrations.rs",
    "delivery/issue_reports.rs",
    "delivery/issue_tickets.rs",
    "delivery/notification_center.rs",
    "delivery/project_documents.rs",
    "delivery/project_reports.rs",
    "delivery/scan_coverage.rs",
    "delivery/tickets.rs",
    "findings/api_inventory.rs",
    "findings/attestations.rs",
    "findings/containers.rs",
    "findings/credentials.rs",
    "findings/exports.rs",
    "findings/issues.rs",
    "findings/licenses.rs",
    "findings/projects.rs",
    "findings/repositories.rs",
    "findings/sarif_sources.rs",
    "findings/scan_trigger.rs",
    "findings/scans.rs",
    "findings/solutions.rs",
    "findings/target_admin.rs",
    "platform/account_requests.rs",
    "platform/adoption.rs",
    "platform/agent.rs",
    "platform/agent_activity.rs",
    "platform/agent_plugins.rs",
    "platform/agents_admin.rs",
    "platform/api_keys.rs",
    "platform/audit.rs",
    "platform/auth.rs",
    "platform/health.rs",
    "platform/my_work.rs",
    "platform/plugins.rs",
    "platform/rule_sets.rs",
    "platform/sessions.rs",
    "platform/settings.rs",
    "platform/teams.rs",
    "platform/transparency.rs",
];

fn route_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src/routes") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            route_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Whether `source` names the storage crate in its code: a comment may speak of it (`//` to the end of the
/// line — no route file holds the crate's name in a string after one).
fn names_the_storage(source: &str) -> bool {
    source
        .lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .any(|code| code.contains("vectispire_storage"))
}

#[test]
fn no_route_reaches_the_storage_but_those_not_yet_moved() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes");
    let mut files = Vec::new();
    route_files(&root, &mut files);
    assert!(files.len() > 60, "{} route files read", files.len());
    let reaching: BTreeSet<String> = files
        .iter()
        .filter(|path| names_the_storage(&std::fs::read_to_string(path).expect("a route file")))
        .map(|path| {
            path.strip_prefix(&root)
                .expect("under src/routes")
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    let excused: BTreeSet<String> = NOT_YET_MOVED.iter().map(|f| (*f).to_owned()).collect();
    assert_eq!(excused.len(), NOT_YET_MOVED.len(), "a file listed twice");

    let new: Vec<_> = reaching.difference(&excused).collect();
    assert!(
        new.is_empty(),
        "a route file names vectispire_storage: move its reads and writes to a service in src/services/ \
         (the decision itself to the domain, with its unit tests) — NOT_YET_MOVED takes no new file: {new:?}"
    );
    let stale: Vec<_> = excused.difference(&reaching).collect();
    assert!(
        stale.is_empty(),
        "NOT_YET_MOVED lists a file that no longer reaches the storage — remove it, the list only shrinks: \
         {stale:?}"
    );
}

/// The modules moved first, by name: listing one again is refused even with the list edited to match.
#[test]
fn the_rules_and_the_exceptions_stay_out_of_the_storage() {
    for moved in ["assessment/triage_rules.rs", "assessment/exceptions.rs"] {
        assert!(!NOT_YET_MOVED.contains(&moved), "{moved}");
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/routes")
            .join(moved);
        let source = std::fs::read_to_string(&path).expect("a route file");
        assert!(!names_the_storage(&source), "{moved}");
    }
}

#[test]
fn a_comment_may_name_the_storage_and_code_may_not() {
    assert!(!names_the_storage(
        "//! applied by `vectispire_storage::triage_rules::apply_in`\nuse crate::auth::Scoped;\n"
    ));
    assert!(!names_the_storage("let x = 1; // vectispire_storage\n"));
    assert!(names_the_storage("use vectispire_storage::issues;\n"));
    assert!(names_the_storage(
        "    State(db): State<vectispire_storage::Database>,\n"
    ));
}
