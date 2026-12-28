//! The relay that drains the outbox — Java's `OutboxService.relay` and its maintenance tasks: each due
//! message claimed, delivered by the handler of its type, settled in a statement of its own (the
//! twelfth failing must not undo the eleven delivered), retried with a doubling wait, abandoned after
//! eight attempts with its reason on the row. **It never fails the tick**: an unreachable destination
//! must not stop the rest.

use crate::notify::{self, Channels, Undelivered};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::outbox::{self, Status, agent_result_audit};
use vectispire_domain::tickets::token::{self, TokenAlert};
use vectispire_kernel::instant::Instant;
use vectispire_storage::audit::Record;
use vectispire_storage::outbox::{self as store, Message};

/// The types this relay delivers. Only these are claimed: see `vectispire_storage::outbox::due`.
fn handled() -> Vec<&'static str> {
    [
        agent_result_audit::TYPE,
        token::ALERT_AUDIT_TYPE,
        vectispire_domain::reactions::CHECKLIST_ANSWER,
        vectispire_domain::reactions::OWASP_REPORT,
        vectispire_domain::triage_rules::audit_delivery::TYPE,
    ]
    .into_iter()
    .chain(notify::HANDLED.iter().copied())
    .chain(crate::siem::HANDLED.iter().copied())
    .collect()
}
/// The tick: the shortest retry delay, so a message is never kept waiting past its turn.
pub(crate) const RELAY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// Sixty ticks: the delivered messages are purged hourly.
const PURGE_EVERY: u32 = 60;

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Relayed {
    pub sent: u32,
    /// Will be tried again.
    pub failed: u32,
    /// Out of attempts, or its destination gone.
    pub abandoned: u32,
    /// Kept pending, no attempt counted: its channel is switched off for now.
    pub held: u32,
}

/// Tries each due message once.
pub async fn relay(state: &AppState, limit: i64) -> Relayed {
    let at = state.clock.now();
    let due = match store::due(&state.db, &handled(), at, limit).await {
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
            // Kept, not counted: a channel the governor switched off may be switched back in a minute,
            // and spending the attempts meanwhile would abandon what it was meant to keep.
            Err(held @ Undelivered::Held(_)) => {
                relayed.held += 1;
                let next = Some(at + outbox::HOLD_INTERVAL);
                store::record_attempt(
                    &state.db,
                    &message.id,
                    message.attempts,
                    &held.recorded_error(),
                    Status::Pending,
                    next,
                )
                .await
            }
            // Abandoned at once: nothing about waiting brings back a team somebody deleted.
            Err(gone @ Undelivered::Gone(_)) => {
                relayed.abandoned += 1;
                tracing::error!(id = %message.id, "outbox message abandoned: {}", gone.recorded_error());
                store::record_attempt(
                    &state.db,
                    &message.id,
                    attempts,
                    &gone.recorded_error(),
                    Status::Failed,
                    None,
                )
                .await
            }
            Err(failed) => {
                let next = outbox::next_attempt_at(attempts, at);
                let error = failed.recorded_error();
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
    if crate::siem::HANDLED.contains(&message.message_type.as_str()) {
        let syslog = crate::siem::SyslogSender::new();
        let exporter = crate::siem::Exporter::of(state, &syslog);
        return crate::siem::deliver(
            &exporter,
            &message.message_type,
            &message.payload,
            &message.id,
        )
        .await;
    }
    if message.message_type == token::ALERT_AUDIT_TYPE {
        return token_alert_audit(state, message, at).await;
    }
    if message.message_type == vectispire_domain::triage_rules::audit_delivery::TYPE {
        return triage_rule_audit(state, message, at).await;
    }
    if message.message_type == vectispire_domain::reactions::CHECKLIST_ANSWER {
        return checklist_answer(state, message).await;
    }
    if message.message_type == vectispire_domain::reactions::OWASP_REPORT {
        // Handed to the writer, never written here: a model answering in minutes would hold the tick, and
        // the claim would lapse to another instance meanwhile.
        return crate::owasp::deliver(state, &message.id, &message.payload)
            .await
            .map(|_| ())
            .map_err(|message| Undelivered::Failed {
                kind: "IllegalStateException",
                message,
            });
    }
    if message.message_type != agent_result_audit::TYPE {
        let channels = Channels {
            db: &state.db,
            keys: &state.keys,
            http: state.egress.http.as_ref(),
            public_url: state.work.scanning.public_url.as_deref(),
            mail: state.egress.mail.as_deref(),
        };
        if message.message_type == vectispire_domain::notifications::token_alert::TYPE {
            return notify::deliver_alert(&channels, &message.payload, &message.id, at).await;
        }
        return notify::deliver(
            &channels,
            &message.message_type,
            &message.payload,
            message.team_id,
            at,
        )
        .await;
    }
    let queued: agent_result_audit::Queued =
        serde_json::from_str(&message.payload).map_err(|_| Undelivered::Failed {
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
        .map_err(|error| Undelivered::Failed {
            kind: "StorageError",
            message: error.to_string(),
        })
}

/// `TriageRuleAuditDelivery`: the audit entry of a standing rule's application, queued with the issues it
/// settled. One per scan and rule, with the count; no actor — nobody looked at those issues. A delivery
/// recorded twice carries the same message id, which tells a duplicate from a second application.
async fn triage_rule_audit(
    state: &AppState,
    message: &Message,
    at: Instant,
) -> Result<(), Undelivered> {
    use vectispire_domain::triage_rules::audit_delivery::Queued;
    let queued: Queued =
        serde_json::from_str(&message.payload).map_err(|_| Undelivered::Failed {
            kind: "IllegalStateException",
            message: format!("Triage rule audit {} has an unreadable payload", message.id),
        })?;
    let record = Record::new(
        AuditOperation::TriageRuleApplied,
        queued.rule_id.to_string(),
        queued.delivered_description(&message.id),
    );
    state
        .audit
        .append(&state.db, &record, at)
        .await
        .map(|_| ())
        .map_err(|error| Undelivered::Failed {
            kind: "StorageError",
            message: error.to_string(),
        })
}

/// `TokenAlertAudit`: the audit entry of a token's change of state, queued with the record that it was said.
/// Its operation is the event's, which the audit log signals to the SIEM; no actor — nobody did this.
async fn token_alert_audit(
    state: &AppState,
    message: &Message,
    at: Instant,
) -> Result<(), Undelivered> {
    let alert: TokenAlert =
        serde_json::from_str(&message.payload).map_err(|_| Undelivered::Failed {
            kind: "IllegalStateException",
            message: format!("Token alert audit {} has an unreadable payload", message.id),
        })?;
    let record = Record::new(
        alert.operation(),
        alert.reference.clone(),
        alert.audit_description(&message.id),
    );
    state
        .audit
        .append(&state.db, &record, at)
        .await
        .map(|_| ())
        .map_err(|error| Undelivered::Failed {
            kind: "StorageError",
            message: error.to_string(),
        })
}

/// `ChecklistAnswerDelivery`: the draft checklist of the project the repository is filed in, answered by
/// Vectispire from the new evidence (`crate::checklists::answer_from_evidence`).
async fn checklist_answer(state: &AppState, message: &Message) -> Result<(), Undelivered> {
    let payload: serde_json::Value =
        serde_json::from_str(&message.payload).map_err(|_| Undelivered::Failed {
            kind: "IllegalStateException",
            message: format!("Checklist answer {} has an unreadable payload", message.id),
        })?;
    let repository = payload
        .get("repository_id")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| Undelivered::Failed {
            kind: "IllegalStateException",
            message: format!("Checklist answer {} names no repository", message.id),
        })?;
    crate::checklists::answer_from_evidence(
        &crate::checklists::service::Context::from(state),
        repository,
    )
    .await
    .map(|_| ())
    .map_err(|error| Undelivered::Failed {
        kind: "StorageError",
        message: error.to_string(),
    })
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
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(RELAY_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut passes: u32 = 0;
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            relay(&state, outbox::MAX_PER_PASS).await;
            passes = passes.wrapping_add(1);
            if passes.is_multiple_of(PURGE_EVERY) {
                purge(&state).await;
            }
        }
    })
}
