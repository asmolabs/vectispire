//! The browser bundle (`wasm32-unknown-unknown`, `--features web`) builds `vectispire-contracts` and
//! `vectispire-kernel`, never `vectispire-domain` or `sqlx`. (`vectispire-domain` is in `dev-dependencies`
//! for host-side screen tests only; `--edges normal,build` excludes dev-dependencies.)

#![allow(clippy::expect_used)]

use std::process::Command;

#[test]
fn the_wasm_graph_never_includes_the_domain_or_sqlx() {
    let workspace = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--manifest-path",
            workspace,
            "-p",
            "vectispire-ui",
            "--target",
            "wasm32-unknown-unknown",
            "--edges",
            "normal,build",
            "--features",
            "web",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .expect("cargo tree");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("utf-8 cargo tree output");
    let names: Vec<&str> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        names.first() == Some(&"vectispire-ui"),
        "unexpected cargo tree root: {tree}"
    );
    let banned = [
        "vectispire-domain",
        "vectispire-domain-platform",
        "vectispire-domain-findings",
        "vectispire-domain-assessment",
        "vectispire-domain-delivery",
        "vectispire-storage",
        "sqlx",
    ];
    let found: Vec<&str> = names
        .iter()
        .skip(1)
        .copied()
        .filter(|name| banned.contains(name))
        .collect();
    assert!(
        found.is_empty(),
        "vectispire-ui wasm graph must not include domain or storage crates: {found:?}"
    );
}
