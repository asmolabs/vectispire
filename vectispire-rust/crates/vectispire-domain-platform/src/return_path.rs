//! A page of this application to come back to after signing in, and nothing else — Java's `ReturnPath`.
//!
//! **The value arrives in a URL anybody can write** — a link mailed to a colleague — and ends in a
//! `Location` header, so every form a browser would follow off this origin is an open redirect with
//! Vectispire's name on the sign-in page before it. A browser reads `//host` and `/\host` as
//! protocol-relative, strips tabs and newlines before parsing, and a server or proxy on the way may
//! decode `%2F%2Fhost` into `//host`. Hence an allow-list of shape rather than a deny-list of hosts: one
//! leading slash, printable ASCII, no backslash, no dot segment, bounded — and every percent-decoding of
//! it held to the same rules, so an encoding cannot smuggle through what the plain form would have been
//! refused for. The sign-in page itself and `/` are refused too: returning to the first loops, and the
//! second has nothing to remember.
//!
//! Proven against the JVM (`parity/Oidc.java`, `tests/java_parity_oidc.rs`).

pub use vectispire_contracts::return_path::{ReturnPath, form_encoded};
