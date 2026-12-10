//! The triage's maintenance: decisions past their review date returned under review — Java's
//! `TriageExpiryTask`, hourly.
//!
//! **Nothing called Java's `expireStale` for as long as it existed**: an acceptance recorded "for thirty
//! days" kept its date, exported it into SARIF as "to review on …", and never came back, because the
//! only caller was its own tests. This function is the task; the maintenance tick is what calls it, and
//! a wiring nobody exercises is not wired.

use crate::state::AppState;
use std::time::Duration;
use vectispire_storage::triage;

/// Hourly rather than on page load: a dismissal that lapses overnight must stop dismissing in the VEX
/// document a customer downloads and the verdict a pipeline asks for at three in the morning. The
/// worst case is an acceptance outliving its date by an hour.
pub const EXPIRY_INTERVAL: Duration = Duration::from_secs(3600);

/// Returns every decision past its review date under review, now; the ids expired. **Never fails the
/// tick**: a failure is logged and the next pass tries again.
pub async fn expire_stale(state: &AppState) -> Vec<i64> {
    match triage::expire_stale(&state.db, state.clock.now()).await {
        Ok(expired) => {
            if !expired.is_empty() {
                tracing::info!(
                    count = expired.len(),
                    "maintenance: triage decision(s) returned under review"
                );
            }
            expired
        }
        Err(error) => {
            tracing::error!(%error, "maintenance: the expired triage decisions could not be returned under review");
            Vec::new()
        }
    }
}

/// The expiry's tick, for the life of the process. The first pass runs at start: a decision that
/// lapsed while the control plane was down stops counting at once, not an hour later.
pub fn spawn(state: AppState, pulse: crate::maintenance::Pulse) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXPIRY_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            expire_stale(&state).await;
            // Java's `SlaBreachTask`, right after the expiry (`MaintenanceTask.Sequence.SLA_BREACHES`).
            crate::housekeeping::signal_sla_breaches(&state).await;
        }
    })
}
