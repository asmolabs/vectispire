//! **The kernel stays light**: every crate builds on it — crypto, the agent, the browser's wasm — so a heavy
//! dependency here is a heavy dependency everywhere, and a workspace crate here is a cycle in waiting. Read from
//! the build graph, every feature on, every target; `deny.toml` refuses a direct dependency on the domain, this
//! refuses one through any path.

#![allow(clippy::expect_used)]

use std::process::Command;

/// What the domain needs and the kernel must not bring: its readers (XML, zip, a certificate), its patterns, a
/// workspace crate above it, a runtime, the network.
const BANNED: [&str; 12] = [
    "vectispire-domain",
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
fn the_kernel_depends_on_nothing_heavy() {
    for package in ["vectispire-kernel", "vectispire-crypto"] {
        let tree = graph_of(package);
        let names: Vec<&str> = tree
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert!(
            names.first() == Some(&package) && names.contains(&"serde"),
            "{package}'s tree was read: {tree}"
        );
        let banned: &[&str] = if package == "vectispire-kernel" {
            &BANNED
        } else {
            // Crypto has its own needs (Unicode normalisation for a password, say); what it must not reach is
            // the domain, and what only the domain brings.
            &BANNED[..7]
        };
        let found: Vec<&str> = names
            .iter()
            .skip(1)
            .copied()
            .filter(|name| banned.contains(name))
            .collect();
        assert!(
            found.is_empty(),
            "in {package}'s dependency graph: {found:?}"
        );
    }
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
