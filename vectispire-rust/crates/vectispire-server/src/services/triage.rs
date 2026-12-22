//! The triage's maintenance: decisions past their review date returned under review — Java's
//! `TriageExpiryTask`, hourly.
//!
//! **Nothing called Java's `expireStale` for as long as it existed**: an acceptance recorded "for thirty
//! days" kept its date, exported it into SARIF as "to review on …", and never came back, because the
//! only caller was its own tests. This function is the task; the maintenance tick is what calls it, and
//! a wiring nobody exercises is not wired.

use crate::state::AppState;
use std::time::Duration;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::triage_rules::TriageRuleViewExt;
use vectispire_storage::audit::Record;
use vectispire_storage::{triage, triage_rules};

/// Hourly rather than on page load: a dismissal that lapses overnight must stop dismissing in the VEX
/// document a customer downloads and the verdict a pipeline asks for at three in the morning. The
/// worst case is an acceptance outliving its date by an hour.
pub(crate) const EXPIRY_INTERVAL: Duration = Duration::from_secs(3600);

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
                // Audited, with no actor: an accepted risk that stops hiding an issue is a step of the exception's
                // life an auditor reads in the trail, not only in each issue's history (lot I §4).
                state
                    .audit(Record::new(
                        AuditOperation::IssueTriageExpired,
                        format!("{} issues", expired.len()),
                        expiry_description(&expired),
                    ))
                    .await;
            }
            expired
        }
        Err(error) => {
            tracing::error!(%error, "maintenance: the expired triage decisions could not be returned under review");
            Vec::new()
        }
    }
}

/// The expiry's audit sentence: the issues named, the first [`NAMED`] of them, the rest counted — an entry
/// is never purged, and a turn that expires thousands must not write a description as long as the backlog.
#[must_use]
pub(crate) fn expiry_description(expired: &[i64]) -> String {
    const NAMED: usize = 100;
    let named = expired
        .iter()
        .take(NAMED)
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let more = expired.len().saturating_sub(NAMED);
    format!(
        "{} triage decision(s) reached their review date and came back under review, their approval lapsed: issues {named}{}",
        expired.len(),
        if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        }
    )
}

/// Marks lapsed every standing triage rule whose review date has come (decision 0050 §6) — **before** the
/// expiry, which then brings back, the same turn, the issues they settled: each took the rule's date as its
/// own. Audited with no actor, like any lapse; not signalled, since nothing was decided. **Never fails the
/// tick**: a failure is logged and the next pass tries again. The ids lapsed.
pub(crate) async fn lapse_rules(state: &AppState) -> Vec<i64> {
    // Each lapse commits with its entry (A-4).
    let audit = |rule: &triage_rules::Rule| {
        vec![Record::new(
            AuditOperation::TriageRuleLapsed,
            rule.view.id.to_string(),
            format!(
                "Standing triage rule {} lapsed: its review date passed; the issues it settled come back under review: {}",
                rule.view.id,
                rule.view.describe()
            ),
        )]
    };
    let lapsed = match triage_rules::lapse_due(&state.db, state.clock.now(), audit).await {
        Ok(lapsed) => lapsed,
        Err(error) => {
            tracing::error!(%error, "maintenance: the standing triage rules past their date could not be marked lapsed");
            return Vec::new();
        }
    };
    for rule in &lapsed {
        state.chain(&rule.held).await;
    }
    let lapsed: Vec<_> = lapsed.into_iter().map(|rule| rule.value).collect();
    if !lapsed.is_empty() {
        tracing::info!(
            count = lapsed.len(),
            "maintenance: standing triage rule(s) lapsed"
        );
    }
    lapsed.iter().map(|rule| rule.view.id).collect()
}

/// The expiry's tick, for the life of the process. The first pass runs at start: a decision that
/// lapsed while the control plane was down stops counting at once, not an hour later.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXPIRY_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            // Java's `TriageRuleExpiryTask` (`MaintenanceTask.Sequence.TRIAGE_RULE_LAPSE`), before the expiry.
            lapse_rules(&state).await;
            expire_stale(&state).await;
            // Java's `SlaBreachTask`, right after the expiry (`MaintenanceTask.Sequence.SLA_BREACHES`).
            crate::housekeeping::signal_sla_breaches(&state).await;
        }
    })
}
