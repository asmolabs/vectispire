//! The layering of the control plane, read from its source: **a route does not reach the storage** (A-3).
//!
//! A handler is extract → service → map (`ARCHITECTURE.md`, "the application layer"): it parses its path and
//! body, calls one function of `src/services/` (or of a module's own application layer — `checklists::service`,
//! `forges`), and turns the outcome into a response. A rule written in a handler is a security decision that
//! can be exercised only through a request against a database: the four-eyes rule of a standing triage rule,
//! its expiry and the approver's independence were handler lines until they moved to
//! `vectispire_domain::triage_rules::gestures`, where they are unit-tested, and to `triage_rules_service`.
//!
//! The rule had an excuse list, `NOT_YET_MOVED`, of the 55 route files that named the storage when it was
//! written; it only shrank, and went empty with the agent protocol (`platform/agent.rs`), the last to move
//! once S-14 had rewritten its result upload. There is no list now: a new exception is a change to this test.
//!
//! No database: this suite reads files.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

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
fn no_route_reaches_the_storage() {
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
    assert!(
        reaching.is_empty(),
        "a route file names vectispire_storage: move its reads and writes to a service in src/services/ \
         (the decision itself to the domain, with its unit tests) — there is no list of exceptions: {reaching:?}"
    );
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
