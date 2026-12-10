//! **The agent cannot reach the database**, read from the build graph: no path from this crate to
//! `vectispire-storage`, `sqlx`, or a driver of either engine the control plane runs on — MySQL's or
//! PostgreSQL's (`postgres`, `tokio-postgres`, `postgres-protocol`, libpq's `pq-sys`) — nor of one it does
//! not (SQLite, an ORM). An agent holding a database connection would also need `ENCRYPTION_KEY`, which
//! opens every stored deployment key (decision 0003).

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
    let names: Vec<&str> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let found = banned_in(&names);
    assert!(
        found.is_empty(),
        "in the agent's dependency graph: {found:?}"
    );
    assert!(
        tree.contains("vectispire-domain"),
        "the tree was read: {tree}"
    );
}

/// A part of a crate's name that only a database client carries.
const BANNED: [&str; 9] = [
    "vectispire-storage",
    "sqlx",
    "mysql",
    "postgres",
    "pq-sys",
    "libpq",
    "sqlite",
    "diesel",
    "sea-orm",
];

fn banned_in<'a>(names: &[&'a str]) -> Vec<&'a str> {
    names
        .iter()
        .copied()
        .filter(|name| BANNED.iter().any(|banned| name.contains(banned)))
        .collect()
}

#[test]
fn every_engine_s_driver_is_recognised() {
    // The names each engine's clients publish under: what the graph would show if one came in.
    let drivers = [
        "sqlx-postgres",
        "tokio-postgres",
        "postgres",
        "postgres-protocol",
        "postgres-types",
        "pq-sys",
        "sqlx-mysql",
        "mysql_async",
        "mysql_common",
        "libsqlite3-sys",
        "diesel",
        "sea-orm",
        "vectispire-storage",
    ];
    assert_eq!(banned_in(&drivers), drivers);
    assert!(banned_in(&["tokio", "reqwest", "vectispire-domain", "hyper"]).is_empty());
}
