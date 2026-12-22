//! Says in the control plane's log that scans needing a credential wait with no executor able to be handed
//! it — Java's `CredentialedBacklogTask`, every minute the state holds, at most every quarter of an hour.
//!
//! **A task and not a line in a gauge**: a gauge is read when something scrapes it, and an installation that
//! scrapes nothing would never see the line; the claim path is per agent and cannot tell "this agent is kept"
//! — harmless while a verified agent or the built-in worker takes the scans — from "nobody can take them".
//! Every instance runs it: each instance's log says it, which is where its operator reads, and each instance
//! counts its own built-in worker.

use crate::state::AppState;
use vectispire_domain::agent_activity::{BacklogWarning, Say};

/// How often the watch looks — Java's scheduling tick.
pub(crate) const TICK: std::time::Duration = std::time::Duration::from_secs(60);

/// One look: what the backlog is now, and what the log says of it given what it last said.
pub async fn look(state: &AppState, said: &mut BacklogWarning) -> Say {
    let unserved = match crate::agent_activity_service::unserved_now(state).await {
        Ok(unserved) => unserved,
        Err(error) => {
            tracing::warn!(?error, "the credentialed backlog could not be read");
            return Say::Nothing;
        }
    };
    let say = said.decide(unserved.scans, state.clock.now());
    match say {
        Say::Warning => tracing::warn!("{}", unserved.warning()),
        Say::Cleared => tracing::info!(
            "The scans needing a credential are served again: an executor able to be handed it takes them."
        ),
        Say::Nothing => {}
    }
    say
}

pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut said = BacklogWarning::default();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            look(&state, &mut said).await;
        }
    })
}
