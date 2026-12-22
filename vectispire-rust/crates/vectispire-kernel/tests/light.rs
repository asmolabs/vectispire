//! **The kernel stays light**: every crate builds on it — crypto, the agent, the browser's wasm — so a heavy
//! dependency here is a heavy dependency everywhere, and a workspace crate here is a cycle in waiting. Read from
//! the build graph, every feature on, every target; `deny.toml` refuses a direct dependency on the domain, this
//! refuses one through any path.
//!
//! **The kernel's graph is an allow-list**, crypto's a deny-list. A deny-list names what was feared on the day it
//! was written: `hyper`, `futures`, `chrono` or a proc-macro framework reached through a new feature of `uuid`
//! passed it. Every crate the kernel's graph may hold is named in [`KERNEL_GRAPH`]; a new one — a direct
//! dependency, or a transitive one an update brought — fails here, and is let in by a line with its reason.

#![expect(clippy::expect_used)]

use std::process::Command;

/// What the domain needs and the kernel must not bring: its readers (XML, zip, a certificate), its patterns, a
/// workspace crate above it, a runtime, the network.
const BANNED: [&str; 14] = [
    "vectispire-domain",
    "vectispire-crypto",
    "vectispire-storage",
    "vectispire-contracts",
    "x509-cert",
    "quick-xml",
    "miniz_oxide",
    "crc32fast",
    "regex",
    "unicode-normalization",
    "tokio",
    "reqwest",
    "hyper",
    "sqlx",
];

/// Every crate the kernel's graph may hold (normal and build edges, every feature, every target), grouped by
/// what brings it. Not a minimum: a crate that leaves the graph may leave the list.
const KERNEL_GRAPH: [&str; 48] = [
    "vectispire-kernel",
    // serde, and `serde_json` for `jackson_json` and `Secret`'s tests' wire form.
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "itoa",
    "memchr",
    "zmij",
    "indexmap",
    "equivalent",
    "hashbrown",
    "foldhash",
    // The derives (serde's, thiserror's, zeroize's): build-time only.
    "proc-macro2",
    "quote",
    "syn",
    "unicode-ident",
    "thiserror",
    "thiserror-impl",
    // `instant`: `time`, the one calendar.
    "time",
    "time-core",
    "time-macros",
    "deranged",
    "num-conv",
    "powerfmt",
    // `digest`: SHA-256 and HMAC, hex.
    "sha2",
    "hmac",
    "digest",
    "block-buffer",
    "crypto-common",
    "hybrid-array",
    "typenum",
    "const-oid",
    "cpufeatures",
    "cfg-if",
    "libc",
    "ctutils",
    "cmov",
    "hex",
    // `Secret`: wiped on drop, compared in constant time.
    "zeroize",
    "zeroize_derive",
    "subtle",
    // `ids`.
    "uuid",
    // The `schema` feature only: the wire types' JSON Schemas for the control plane's published contract
    // (`vectispire_server::openapi`). Optional, enabled by the server alone — the agent and the browser never
    // compile it.
    "schemars",
    "schemars_derive",
    "serde_derive_internals",
    "dyn-clone",
    "ref-cast",
    "ref-cast-impl",
];

#[test]
fn the_kernel_graph_holds_only_what_is_listed() {
    let tree = graph_of("vectispire-kernel");
    let unlisted: Vec<&str> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !KERNEL_GRAPH.contains(name))
        .collect();
    assert!(
        unlisted.is_empty(),
        "the kernel's dependency graph holds crates KERNEL_GRAPH does not list: {unlisted:?} — every crate \
         builds on the kernel; list one only with the reason it must be there"
    );
}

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
        let found: Vec<&str> = names
            .iter()
            .skip(1)
            .copied()
            .filter(|name| {
                if package == "vectispire-kernel" {
                    BANNED.contains(name)
                } else {
                    // Crypto has its own needs (Unicode normalisation for a password); what it must not
                    // reach is the domain, the contracts, or any runtime/network/database/regex crate.
                    *name != "unicode-normalization" && BANNED.contains(name)
                }
            })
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
