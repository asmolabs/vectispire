//! **The verifier an auditor is handed links no database driver, no HTTP stack and no runtime**, read from the
//! build graph — normal and build edges, every feature on, every target. A verifier that could reach a database
//! or the network would ask the auditor to trust more than the files and a key; one that grew into the server's
//! graph would also stop being small enough to read.

#![expect(clippy::expect_used)]

use std::process::Command;

/// A part of a crate's name that has no business in an offline verifier.
const BANNED: [&str; 15] = [
    "vectispire-storage",
    "vectispire-server",
    "vectispire-scanning",
    "vectispire-agent",
    "sqlx",
    "mysql",
    "postgres",
    "pq-sys",
    "sqlite",
    "tokio",
    "hyper",
    "reqwest",
    "axum",
    "rustls",
    "dioxus",
];

fn graph() -> Vec<String> {
    let workspace = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--manifest-path",
            workspace,
            "--package",
            "vectispire-verify",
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
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect()
}

#[test]
fn the_verifier_reaches_neither_a_database_nor_the_network() {
    let names = graph();
    assert_eq!(names.first().map(String::as_str), Some("vectispire-verify"));
    assert!(names.iter().any(|n| n == "vectispire-crypto"), "{names:?}");
    let found: Vec<&String> = names
        .iter()
        .filter(|name| BANNED.iter().any(|banned| name.contains(banned)))
        .collect();
    assert!(found.is_empty(), "in vectispire-verify's graph: {found:?}");
}
