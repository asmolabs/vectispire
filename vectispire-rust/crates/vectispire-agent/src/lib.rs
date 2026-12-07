//! The remote agent: claims scans from the control plane by long polling and runs them where the
//! code is (decision 0003).
//!
//! **It holds no database connection, and cannot.** `vectispire-storage` and `sqlx` are not in
//! this crate's graph: an agent with a database connection would need `ENCRYPTION_KEY`, which
//! opens every deployment key Vectispire stores. That is a fact about `Cargo.toml`, checked by
//! `tests/isolation.rs`, not a rule somebody has to remember.
//!
//! | module | what it holds |
//! |---|---|
//! | [`config`] | the variables, Java's names read too |
//! | [`protocol`] | one method per route, Java's reading of every status |
//! | [`recipient`] | the process's sealing pair, its signed announcement, a task's credentials opened |
//! | [`executor`] | the execution boundary — the trait, what it is handed, the test executor |
//! | [`scanning`] | the executors that run scans — Docker, Kubernetes — and every scanner they run |
//! | [`agent`] | the loop: announce, claim, heartbeat, report, submit, stop |

pub mod agent;
pub mod config;
pub mod executor;
pub mod protocol;
pub mod recipient;
pub mod scanning;
pub mod secret;
mod slots;
