//! The remote agent: claims scans from the control plane by long polling and runs them where the
//! code is (decision 0003).
//!
//! **It holds no database connection, and cannot.** `vectispire-storage` and `sqlx` are not in
//! this crate's graph: an agent with a database connection would need `ENCRYPTION_KEY`, which
//! opens every deployment key Vectispire stores. That is a fact about `Cargo.toml`, checked by
//! `tests/isolation.rs`, not a rule somebody has to remember.

pub mod config;
pub mod protocol;

/// Runs one claimed scan. **Not ported yet**: the scanners, the clone and the container runner are
/// the next step of the agent's port, and until one exists the binary does not claim — a claimed
/// scan nobody runs is a scan taken from an agent that could have.
pub trait ScanExecutor: Send + Sync {
    fn name(&self) -> &'static str;
}
