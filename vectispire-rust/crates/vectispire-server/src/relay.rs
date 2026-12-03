//! The relay that drains the outbox — Java's `OutboxService.relay` and its maintenance tasks: each due
//! message claimed, delivered by the handler of its type, settled in a statement of its own (the
//! twelfth failing must not undo the eleven delivered), retried with a doubling wait, abandoned after
//! eight attempts with its reason on the row. **It never fails the tick**: an unreachable destination
//! must not stop the rest.

use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::instant::Instant;
use vectispire_domain::outbox::{self, Status, agent_result_audit};
use vectispire_storage::audit::Record;
use vectispire_storage::outbox::{self as store, Message};

/// The types this relay delivers. Only these are claimed: see `vectispire_storage::outbox::due`.
const HANDLED: &[&str] = &[agent_result_audit::TYPE];
/// The tick: the shortest retry delay, so a message is never kept waiting past its turn.
pub const RELAY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// Sixty ticks: the delivered messages are purged hourly.
const PURGE_EVERY: u32 = 60;

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Relayed {
    pub sent: u32,
    /// Will be tried again.
    pub failed: u32,
    /// Out of attempts.
    pub abandoned: u32,
}

/// Why a delivery did not happen, as the row keeps it.
#[derive(Debug)]
struct Undelivered {
    kind: &'static str,
    message: String,
}

/// Tries each due message once.
pub async fn relay(state: &AppState, limit: i64) -> Relayed {
    let at = state.clock.now();
    let due = match store::due(&state.db, HANDLED, at, limit).await {
        Ok(due) => due,
        Err(error) => {
            tracing::error!(%error, "outbox: the due messages could not be read");
            return Relayed::default();
        }
    };
    let mut relayed = Relayed::default();
    for message in due {
        // Claimed before it is delivered: every instance reads the same due rows.
        match store::claim(&state.db, &message.id, at, at + outbox::CLAIM_WINDOW).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                tracing::error!(%error, id = %message.id, "outbox: a message could not be claimed");
                continue;
            }
        }
        let attempts = message.attempts + 1;
        let settled = match deliver(state, &message, at).await {
            Ok(()) => {
                relayed.sent += 1;
                store::mark_sent(&state.db, &message.id, attempts, at).await
            }
            Err(undelivered) => {
                let next = outbox::next_attempt_at(attempts, at);
                let error = outbox::recordable_error(undelivered.kind, &undelivered.message);
                if next.is_some() {
                    relayed.failed += 1;
                    tracing::warn!(id = %message.id, attempts, "outbox message failed, retried later: {error}");
                } else {
                    relayed.abandoned += 1;
                    tracing::error!(id = %message.id, attempts, "outbox message abandoned: {error}");
                }
                let status = if next.is_some() {
                    Status::Pending
                } else {
                    Status::Failed
                };
                store::record_attempt(&state.db, &message.id, attempts, &error, status, next).await
            }
        };
        if let Err(error) = settled {
            // The claim lapses and the message is tried again: delivery is at least once.
            tracing::error!(%error, id = %message.id, "outbox: a delivery could not be recorded");
        }
    }
    if relayed.sent > 0 {
        tracing::info!(sent = relayed.sent, "outbox: messages delivered");
    }
    relayed
}

/// Hands a message to the handler of its type.
async fn deliver(state: &AppState, message: &Message, at: Instant) -> Result<(), Undelivered> {
    match message.message_type.as_str() {
        agent_result_audit::TYPE => {
            let queued: agent_result_audit::Queued = serde_json::from_str(&message.payload)
                .map_err(|_| Undelivered {
                    kind: "IllegalStateException",
                    message: format!(
                        "Agent result audit {} has an unreadable payload",
                        message.id
                    ),
                })?;
            let record = Record::new(
                AuditOperation::AgentResultSubmitted,
                queued.scan_id.to_string(),
                queued.delivered_description(&message.id),
            )
            .by(queued.agent_name.clone())
            .from_client(queued.ip_address.clone(), queued.user_agent.clone());
            state
                .audit
                .append(&state.db, &record, at)
                .await
                .map(|_| ())
                .map_err(|error| Undelivered {
                    kind: "StorageError",
                    message: error.to_string(),
                })
        }
        // Never reached: only the handled types are read. Said rather than skipped, should it be.
        other => Err(Undelivered {
            kind: "IllegalStateException",
            message: format!("No handler for outbox type {other}"),
        }),
    }
}

/// Deletes what was delivered more than a week ago.
pub async fn purge(state: &AppState) {
    let cutoff = state.clock.now() - outbox::SENT_RETENTION;
    match store::delete_sent_before(&state.db, cutoff).await {
        Ok(0) => {}
        Ok(purged) => tracing::info!(purged, "maintenance: delivered outbox messages purged"),
        Err(error) => {
            tracing::error!(%error, "maintenance: delivered outbox messages could not be purged")
        }
    }
}

/// The relay's tick, for the life of the process: relayed every minute, purged every hour.
pub fn spawn(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(RELAY_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut passes: u32 = 0;
        loop {
            tick.tick().await;
            relay(&state, outbox::MAX_PER_PASS).await;
            passes = passes.wrapping_add(1);
            if passes.is_multiple_of(PURGE_EVERY) {
                purge(&state).await;
            }
        }
    })
}
