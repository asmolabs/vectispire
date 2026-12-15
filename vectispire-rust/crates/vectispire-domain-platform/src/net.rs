//! Address classification, decided on the bytes and never on the text — Java's `IpAddresses` and
//! `LinkLocalHosts.isLinkLocalLiteral` (no resolution here: the domain does no I/O, and the name
//! a URL carries is resolved and checked again where the clone runs).
//!
//! An earlier Java guard compared string prefixes, and a URL parser normalizes an IPv6 address
//! before anyone reads it: `::ffff:127.0.0.1` comes back as `::ffff:7f00:1`, which the pattern
//! matching never saw. So a literal is first read into its bytes, **the way the JDK reads it**
//! (`InetAddress.ofLiteral`), and only the bytes are classified.
//!
//! **Which strings count as a literal is a contract, not a detail.** Rust's `Ipv4Addr::from_str`
//! refuses `2852039166` and `169.254.43518`; the JDK reads both as `169.254.169.254`, and the
//! repository URL rules refuse them on that reading. A parser that disagreed would accept, in
//! Rust, a URL Java refuses — so [`parse_literal`] is the JDK's algorithm, proven by values the
//! JVM computed (`tests/java_parity.rs`).

pub use vectispire_contracts::net::*;
