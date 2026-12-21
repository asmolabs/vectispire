//! What the container probes are answered — `routes::health` says it in the contract's words. Down when the
//! database does not answer, when a background job is crash-looping, when one has stopped beating — hung on a
//! pass (`maintenance::JobHealth`) — and when Vault refuses the token of its custody
//! (`kms::Kms::token_refused`). What failed is said in the log, never to the probe.

use crate::kms::Kms;
use crate::state::Work;
use vectispire_storage::Database;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Liveness,
    Readiness,
}

/// Whether to route requests here: the jobs, then Vault's custody, then the database.
pub(crate) async fn ready(work: &Work, db: &Database, keys: &Kms) -> bool {
    up(Probe::Readiness, work, Some((db, keys))).await
}

/// Whether the process is worth keeping: `false` while a background job is hung on a pass, and for nothing
/// else. **The database is not asked** — the parameters say so: a liveness probe that failed with it restarted
/// every pod at once whenever MySQL went away.
pub(crate) async fn alive(work: &Work) -> bool {
    up(Probe::Liveness, work, None).await
}

async fn up(
    probe: Probe,
    work: &Work,
    // What readiness asks besides the jobs; liveness asks neither — a restart fixes neither a database away nor a
    // token Vault refuses, which the `vault-token` job already reads afresh every minute.
    ready: Option<(&Database, &Kms)>,
) -> bool {
    let stalled = work.jobs.stalled();
    let failing = work.jobs.failing();
    if !stalled.is_empty() {
        // Hung on an await: from outside, a job that never ends its pass looks like one that runs.
        tracing::error!(jobs = ?stalled, "health: background jobs have stopped beating — hung on a pass");
    }
    if probe == Probe::Readiness && !failing.is_empty() {
        // A relay or a lease reclaim that keeps panicking leaves the instance serving requests and doing none
        // of what they queue: that is not an instance to route to.
        tracing::warn!(jobs = ?failing, "health: background jobs are failing");
    }
    if let Some(verdict) = judged(probe, !stalled.is_empty(), !failing.is_empty()) {
        return verdict;
    }
    let Some((db, keys)) = ready else {
        return true;
    };
    if keys.token_refused() {
        // Expired or revoked: no secret is sealed or opened — second factors, deploy keys, integrations. A restart
        // reads the token afresh; one that still holds a dead token stops at start, loudly.
        tracing::error!("health: Vault refuses the token of its custody");
        return false;
    }
    match db.ping().await {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%error, "health: the database does not answer");
            false
        }
    }
}

/// What the jobs alone decide: down while one is stalled, whichever the probe; up for liveness otherwise; down for
/// readiness while one is crash-looping; `None` when the database is to be asked.
const fn judged(probe: Probe, stalled: bool, failing: bool) -> Option<bool> {
    match (probe, stalled, failing) {
        (_, true, _) => Some(false),
        (Probe::Liveness, false, _) => Some(true),
        (Probe::Readiness, false, true) => Some(false),
        (Probe::Readiness, false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Probe, judged};

    #[test]
    fn liveness_is_down_for_a_hung_job_only_and_readiness_for_any_trouble() {
        assert_eq!(judged(Probe::Liveness, true, false), Some(false));
        assert_eq!(judged(Probe::Liveness, false, true), Some(true));
        assert_eq!(judged(Probe::Liveness, false, false), Some(true));
        assert_eq!(judged(Probe::Readiness, true, false), Some(false));
        assert_eq!(judged(Probe::Readiness, false, true), Some(false));
        assert_eq!(judged(Probe::Readiness, false, false), None);
    }
}
