//! **Each area of the domain depends only on the areas below it** — what Spring Modulith's `verify()` held
//! between the Java modules, held here by the build graph. The domain is four crates, one per layer of its
//! module DAG:
//!
//! | area | may depend on |
//! |---|---|
//! | `vectispire-domain-platform` | the kernel and the contracts |
//! | `vectispire-domain-findings` | the above, and platform |
//! | `vectispire-domain-assessment` | the above, and findings |
//! | `vectispire-domain-delivery` | the above, and assessment |
//!
//! A dependency upwards would not compile once the lower crate is built by the upper (a cycle), but a dependency
//! between two areas that a new edge would make legal — or a workspace crate taking an area directly, so that a
//! module could no longer move between areas without breaking it — compiles fine. Both are refused here, read from
//! `cargo metadata`, dev-dependencies included: a test may lean on a lower area's fixtures
//! (`test-support`), never on a higher area.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

/// The areas, lowest first; each may depend on those before it and on [`BELOW`].
const AREAS: [&str; 4] = [
    "vectispire-domain-platform",
    "vectispire-domain-findings",
    "vectispire-domain-assessment",
    "vectispire-domain-delivery",
];

/// The workspace crates below every area.
const BELOW: [&str; 2] = ["vectispire-kernel", "vectispire-contracts"];

#[test]
fn each_area_depends_only_on_the_areas_below_it() {
    let graph = workspace_graph();
    for (rank, area) in AREAS.iter().enumerate() {
        let allowed: BTreeSet<&str> = BELOW.iter().chain(&AREAS[..rank]).copied().collect();
        let deps = graph
            .get(*area)
            .unwrap_or_else(|| panic!("{area} is a workspace member"));
        let refused: Vec<&String> = deps
            .iter()
            .filter(|dep| !allowed.contains(dep.as_str()))
            .collect();
        assert!(
            refused.is_empty(),
            "{area} depends on {refused:?}; it may depend on {allowed:?} — move the shared type down, \
             never the area up"
        );
    }
    // The reader read something: delivery reaches the three areas below it.
    assert!(
        AREAS[..3]
            .iter()
            .all(|area| graph[AREAS[3]].contains(*area)),
        "{:?}",
        graph[AREAS[3]]
    );
}

#[test]
fn only_the_domain_takes_an_area_directly() {
    let graph = workspace_graph();
    for (member, deps) in &graph {
        if member == "vectispire-domain" || AREAS.contains(&member.as_str()) {
            continue;
        }
        let direct: Vec<&String> = deps
            .iter()
            .filter(|dep| AREAS.contains(&dep.as_str()))
            .collect();
        assert!(
            direct.is_empty(),
            "{member} depends on {direct:?}: take the module from `vectispire_domain`, whose paths do not move \
             when a module changes area"
        );
    }
    assert!(
        AREAS
            .iter()
            .all(|area| graph["vectispire-domain"].contains(*area)),
        "vectispire-domain re-exports the four areas"
    );
}

/// Every workspace member, with the workspace members it depends on — normal, build and dev edges alike.
fn workspace_graph() -> BTreeMap<String, BTreeSet<String>> {
    let workspace = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--manifest-path",
            workspace,
            "--format-version",
            "1",
            "--no-deps",
        ])
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON");
    let packages = metadata["packages"].as_array().expect("packages");
    let members: BTreeSet<String> = packages
        .iter()
        .filter_map(|package| package["name"].as_str().map(str::to_owned))
        .collect();
    packages
        .iter()
        .map(|package| {
            let name = package["name"].as_str().expect("a name").to_owned();
            let deps = package["dependencies"]
                .as_array()
                .expect("dependencies")
                .iter()
                .filter_map(|dep| dep["name"].as_str())
                .filter(|dep| members.contains(*dep))
                .map(str::to_owned)
                .collect();
            (name, deps)
        })
        .collect()
}
