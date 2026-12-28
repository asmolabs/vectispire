//! **The contracts add nothing to the kernel's graph.** The browser builds this crate and the kernel and no other
//! business crate, so whatever enters here ships to every visitor and slows every build of the interface; the
//! domain's readers (XML, zip, X.509, regular expressions, Unicode normalisation) are what this crate exists to
//! keep out of the wasm. Read from the build graph, every feature on, every target: every crate the contracts'
//! graph holds must already be in the kernel's, which `vectispire-kernel/tests/light.rs` holds to an allow-list
//! — a new dependency here is a decision made there first, with its reason.

#![expect(clippy::expect_used)]

use std::collections::BTreeSet;
use std::process::Command;

/// What the domain needs and the contracts must not bring, named so that a failure says which.
const BANNED: [&str; 16] = [
    "vectispire-domain",
    "vectispire-domain-platform",
    "vectispire-domain-findings",
    "vectispire-domain-assessment",
    "vectispire-domain-delivery",
    "vectispire-crypto",
    "vectispire-storage",
    "x509-cert",
    "quick-xml",
    "miniz_oxide",
    "crc32fast",
    "regex",
    "unicode-normalization",
    "tokio",
    "reqwest",
    "sqlx",
];

#[test]
fn the_contracts_bring_nothing_the_kernel_does_not() {
    let kernel = names(&graph_of("vectispire-kernel"));
    let contracts = names(&graph_of("vectispire-contracts"));
    assert!(
        contracts.contains("serde") && kernel.contains("serde"),
        "both graphs were read: {contracts:?}"
    );
    let banned: Vec<&String> = contracts
        .iter()
        .filter(|name| BANNED.contains(&name.as_str()))
        .collect();
    assert!(
        banned.is_empty(),
        "in vectispire-contracts' graph: {banned:?}"
    );
    let added: Vec<&String> = contracts
        .iter()
        .filter(|name| *name != "vectispire-contracts" && !kernel.contains(*name))
        .collect();
    assert!(
        added.is_empty(),
        "vectispire-contracts' graph holds crates the kernel's does not: {added:?} — the browser compiles this crate; \
         a dependency belongs in the domain, or in the kernel's allow-list with its reason"
    );
}

fn names(tree: &str) -> BTreeSet<String> {
    tree.lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// `cargo tree` of one workspace member — normal and build edges, every feature on, every target platform.
fn graph_of(package: &str) -> String {
    let workspace = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--manifest-path",
            workspace,
            "--package",
            package,
            "--all-features",
            "--target",
            "all",
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}
