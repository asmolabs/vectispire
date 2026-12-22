//! **The agent cannot reach the database**, read from the build graph: no path from this crate, nor from
//! `vectispire-scanning` — the executors and scanners it links, which the control plane links too — to
//! `vectispire-storage`, `sqlx`, or a driver of either engine the control plane runs on — MySQL's or
//! PostgreSQL's (`postgres`, `tokio-postgres`, `postgres-protocol`, libpq's `pq-sys`) — nor of one it does
//! not (SQLite, an ORM). An agent holding a database connection would also need `ENCRYPTION_KEY`, which
//! opens every stored deployment key (decision 0003).
//!
//! Both graphs are read, each with every feature on: the agent's contains the scanning library's today, but
//! the library is the half the control plane shares, the one a convenience would reach into storage from —
//! and an agent that stopped linking it must not take the check on the library with it.

#![expect(clippy::expect_used)]

use std::process::Command;

/// The crates that run on a scanning host, with the agent's credentials and none of the control plane's.
const ISOLATED: [&str; 2] = ["vectispire-agent", "vectispire-scanning"];

#[test]
fn no_database_crate_is_in_the_agents_graph() {
    for package in ISOLATED {
        let tree = graph_of(package);
        let names: Vec<&str> = tree
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        let found = banned_in(&names);
        assert!(
            found.is_empty(),
            "in {package}'s dependency graph: {found:?}"
        );
        assert!(
            names.first() == Some(&package) && names.contains(&"vectispire-domain"),
            "{package}'s tree was read: {tree}"
        );
    }
}

/// `cargo tree` of one workspace member — normal and build edges (what is linked into the binary or runs
/// while building it), every feature on, every target platform.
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
