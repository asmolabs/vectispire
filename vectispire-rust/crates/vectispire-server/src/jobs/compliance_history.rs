//! The monthly compliance capture — Java's `ComplianceHistoryTask` and `SnapshotRetentionTask`, hourly.
//!
//! **Written at every pass, not once a month**: the current month's row is rewritten, so a closed month
//! carries its end-of-month state — nobody expects "August" to mean the first of August. The capture is of
//! the whole estate, never of a reader's slice; the route that reads it is gated on the role instead.
//!
//! **Never fails the tick**: a capture that fails is a hole in a chart, logged; a tick that stops would be
//! a purge that stops. Started by `maintenance::spawn`, which `main` starts and a test runs.

use crate::compliance_service::estate as compliance_estate;
use crate::error::ApiError;
use crate::state::AppState;
use std::time::Duration;
use vectispire_domain::compliance::SummaryScope;
use vectispire_domain::compliance::history::{self, Rules};
use vectispire_domain::compliance::soa;
use vectispire_domain::rule_set::CoverageExt;
use vectispire_domain::rule_set::{Coverage, CoverageState};
use vectispire_domain::rules::read_files;
use vectispire_domain::sla::java_parse_int;
use vectispire_domain::visibility::Visibility;
use vectispire_storage::{compliance, compliance_history as store, rule_sets, settings};

/// Hourly, as Java's maintenance tick runs both tasks.
pub(crate) const CAPTURE_INTERVAL: Duration = Duration::from_secs(3600);

/// `evidence_retention_days` and its catalogue default: the captures are the record an assessment reads.
const RETENTION: (&str, i64) = ("evidence_retention_days", 400);

/// A boolean setting as `SettingsService.isEnabled` reads it: exactly `true`, the default when no row.
async fn enabled(state: &AppState, key: &str, default: bool) -> Result<bool, ApiError> {
    Ok(settings::get(&state.db, key)
        .await?
        .map_or(default, |value| value == "true"))
}

/// More than the shipped rule installed, and reaching the languages of every repository whose newest finished
/// scan read them. Code analysis itself is always on: every repository scan runs Semgrep, and Java's
/// `sast_enabled` — off by default, so this was false on most installations — is no longer read.
async fn code_analysis_reaches(state: &AppState) -> Result<bool, ApiError> {
    let active = match rule_sets::active(&state.db).await? {
        Some(set) => read_files(&set.files)
            .ok_or_else(|| ApiError::internal(&format!("rule set {} is unreadable", set.id)))?,
        None => Vec::new(),
    };
    let purls = rule_sets::purl_types(&state.db).await?;
    if Coverage::assess(&active, &purls).state == CoverageState::Unconfigured {
        return Ok(false);
    }
    Ok(history::code_analysis_reaches(
        &store::repository_evidence(&state.db).await?,
    ))
}

/// One pass: every framework's verdict of this month, written; an unmeasured one's row dropped.
async fn capture_once(state: &AppState) -> Result<usize, ApiError> {
    let estate = compliance_estate(state, &Visibility::Everything).await?;
    let summary = estate.summary(SummaryScope::Estate);
    let now = state.clock.now();
    let declared = compliance::declarations(&state.db).await?;
    let statements: Vec<soa::SoaStatement> = summary
        .evaluations
        .iter()
        .map(|evaluation| soa::reconcile(evaluation, &declared, now))
        .collect();
    let rules = Rules {
        freshness_days: estate.freshness_days,
        end_of_life_enabled: enabled(state, "eol_detection_enabled", true).await?,
        code_analysis_reaches: code_analysis_reaches(state).await?,
    };
    let captures = history::capture(&summary, &statements, rules, now);
    Ok(store::apply(&state.db, &captures).await?)
}

/// `ComplianceHistoryService.capture`: how many frameworks were captured; zero, logged, when it failed.
pub async fn capture(state: &AppState) -> usize {
    match capture_once(state).await {
        Ok(captured) => captured,
        Err(error) => {
            tracing::warn!(?error, "maintenance: compliance capture skipped");
            0
        }
    }
}

/// `SnapshotRetentionTask`: the captures past the evidence window removed; none when the window is
/// unlimited (zero or less). An unreadable setting reads as its default.
pub async fn purge(state: &AppState) -> u64 {
    let days = match settings::get(&state.db, RETENTION.0).await {
        Ok(stored) => stored
            .as_deref()
            .and_then(java_parse_int)
            .unwrap_or(RETENTION.1),
        Err(error) => {
            tracing::warn!(%error, "maintenance: compliance snapshot purge skipped");
            return 0;
        }
    };
    if days <= 0 {
        return 0;
    }
    let cutoff = state.clock.now() - vectispire_kernel::instant::Duration::days(days);
    match store::purge_before(&state.db, cutoff).await {
        Ok(purged) => {
            if purged > 0 {
                tracing::info!(
                    purged,
                    "maintenance: compliance snapshot(s) past the evidence window removed"
                );
            }
            purged
        }
        Err(error) => {
            tracing::warn!(%error, "maintenance: compliance snapshot purge skipped");
            0
        }
    }
}

/// The hourly tick, for the life of the process; the first pass at start, so a restart late in a month
/// still records it.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CAPTURE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            capture(&state).await;
            purge(&state).await;
        }
    })
}
