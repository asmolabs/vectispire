//! **The agent cannot reach the database**, read from the build graph: no path from this crate to
//! `vectispire-storage`, `sqlx` or a MySQL driver. An agent holding a database connection would
//! also need `ENCRYPTION_KEY`, which opens every stored deployment key (decision 0003).

use std::process::Command;

#[test]
fn no_database_crate_is_in_the_agents_graph() {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--manifest-path",
            manifest,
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
    let tree = String::from_utf8_lossy(&output.stdout);
    for banned in ["vectispire-storage", "sqlx", "mysql"] {
        assert!(
            !tree.lines().any(|line| line
                .split_whitespace()
                .next()
                .is_some_and(|name| name.contains(banned))),
            "{banned} is in the agent's dependency graph"
        );
    }
    assert!(
        tree.contains("vectispire-domain"),
        "the tree was read: {tree}"
    );
}
