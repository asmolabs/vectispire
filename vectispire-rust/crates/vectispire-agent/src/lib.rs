//! The remote agent: claims scans from the control plane by long polling and runs them where the
//! code is (decision 0003).
//!
//! **It holds no database connection, and cannot.** `vectispire-storage` and `sqlx` are not in
//! this crate's graph, nor in that of [`vectispire_scanning`], which runs its scans: an agent with a
//! database connection would need `ENCRYPTION_KEY`, which opens every deployment key Vectispire stores.
//! That is a fact about `Cargo.toml`, checked for both crates by `tests/isolation.rs` and by
//! `deny.toml`'s wrappers, not a rule somebody has to remember.
//!
//! What runs a scan — the executors, the scanners, the clone, the budget, the executor's settings — is
//! [`vectispire_scanning`]'s, which the control plane's built-in worker links too; this crate is the
//! protocol around it.
//!
//! | module | what it holds |
//! |---|---|
//! | [`config`] | the variables, Java's names read too |
//! | [`protocol`] | one method per route, Java's reading of every status; the [`vectispire_scanning::executor::Source`] of an agent's supplies |
//! | [`recipient`] | the process's sealing pair, its signed announcement, a task's credentials opened |
//! | [`agent`] | the loop: announce, claim, heartbeat, report, submit, stop |

#![warn(unreachable_pub)]

pub mod agent;
pub mod config;
pub mod protocol;
pub mod recipient;
mod slots;
