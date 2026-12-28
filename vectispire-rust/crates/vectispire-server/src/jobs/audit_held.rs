//! The audit entries governance actions held in their transactions (`t_audit_held`, V19) and nobody chained:
//! the action's process stopped between its commit and the chaining, or the chain refused the entry then.
//!
//! **Each minute, from the first one**: the first pass runs as the process starts, so what a stopped instance
//! left is in the chain before anyone reads it. An entry younger than [`GRACE`] is left to the request that
//! held it, which chains it right after its commit; taking it first would be harmless — moving an entry deletes
//! its row under the chain's lock, once — but would date it on this pass rather than on its request.
//!
//! **No election**: two instances moving one entry move it once. An entry that stays — the chain unwritable, a
//! vocabulary this version does not know — is said at error level at every pass, with how many wait and since
//! when: an action with no entry in the log yet is what the auditor would ask about.

use crate::state::AppState;
use std::time::Duration;
use vectispire_kernel::instant::Duration as Span;
use vectispire_storage::audit;

/// Each minute: the window in which a stopped process's actions are missing from the log.
pub(crate) const INTERVAL: Duration = Duration::from_secs(60);

/// What the request that held an entry is given to chain it itself.
pub(crate) const GRACE: Span = Span::seconds(30);

/// The most entries one pass moves: a backlog drains over a few minutes instead of holding the chain's lock
/// for all of it at once.
pub(crate) const MAX_PER_PASS: i64 = 200;

/// One pass: the entries held longer than [`GRACE`] chained; how many.
pub(crate) async fn chain_waiting(state: &AppState) -> usize {
    let now = state.clock.now();
    match state
        .audit
        .chain_waiting(&state.db, now, GRACE, MAX_PER_PASS)
        .await
    {
        Ok(chained) => {
            if chained > 0 {
                tracing::warn!(
                    chained,
                    "audit: entries held by actions whose process stopped before chaining them are now chained"
                );
            }
            chained
        }
        Err(error) => {
            let (waiting, oldest) = audit::held_waiting(&state.db).await.unwrap_or((-1, None));
            tracing::error!(
                %error,
                waiting,
                oldest = oldest.map(|at| at.java_string()),
                "audit: held entries could not be chained; their actions are committed and not in the log yet"
            );
            0
        }
    }
}

pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            chain_waiting(&state).await;
        }
    })
}
