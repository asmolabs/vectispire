//! The weekly posture report — Java's `PostureDigestService` and its `WeeklyDigestTask`, offered every hour.
//!
//! **No outbox, unlike every other notification**: a digest is derived from the database as it stands, so a
//! failed send loses nothing — the next tick recomputes it and tries again, with fresher numbers.
//!
//! **Once a week, and the audit log is what remembers**: "has one gone out since Monday" is a
//! `POSTURE_DIGEST_SENT` entry, written **after** the send — a crash in between sends one twice next tick,
//! a duplicate somebody can ignore, rather than a week of silence. Enabling it mid-week sends one at once.
//!
//! **One report for the deployment** — every figure the whole installation's, the security team's feed, as
//! the global webhook is. Every figure comes from a reading a screen already makes, never recounted here.

use crate::notify::{self, Channels, Undelivered};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::compliance::summary;
use vectispire_domain::day::Day;
use vectispire_domain::issue::Severity;
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_domain::notifications::mail::MailContent;
use vectispire_domain::notifications::posture_digest::{Counts, PostureDigest};
use vectispire_domain::posture::security::OverviewCounts;
use vectispire_domain::posture::security::OverviewCountsExt;
use vectispire_domain::posture::trends::{self, WindowDays};
use vectispire_domain::rule_set::InvalidRuleSet;
use vectispire_domain::settings::Setting;
use vectispire_domain::visibility::Visibility;
use vectispire_storage::audit::Record;
use vectispire_storage::{StorageError, audit, notifications as store, posture};

/// Hourly for a weekly job: the report decides for itself whether one went out since Monday.
pub(crate) const INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// The window the "this week" figures cover.
const WEEK_DAYS: i64 = 7;

/// Why a turn did not send — logged, and tried again next tick.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DigestFailure {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    /// The active rule set no longer reads back: the overview's coverage cannot be measured.
    UnreadableRules(#[from] InvalidRuleSet),
    #[error("{0}")]
    Undelivered(#[from] Undelivered),
}

/// Sends this week's report if it is due and has not gone out; whether one was sent. **Never fails**: a mail
/// relay being down must not stop the other tasks — the failure is logged and left for the next turn.
pub async fn run_once(state: &AppState) -> bool {
    match send(state).await {
        Ok(sent) => sent,
        Err(failure) => {
            // No audit entry: the entry is what records that a report went out, and one written for a failure
            // would suppress every retry for the rest of the week.
            tracing::warn!(
                "The weekly posture report could not be sent; it will be retried next tick: {failure}"
            );
            false
        }
    }
}

async fn enabled(state: &AppState, setting: Setting) -> Result<bool, StorageError> {
    Ok(vectispire_storage::settings::get(&state.db, setting.key())
        .await?
        .as_deref()
        .unwrap_or(setting.default_value())
        == "true")
}

async fn send(state: &AppState) -> Result<bool, DigestFailure> {
    if !enabled(state, Setting::NotificationDigestEnabled).await? {
        return Ok(false);
    }
    let now = state.clock.now();
    let week = Day::of(now).monday();
    if audit::count_since(&state.db, AuditOperation::PostureDigestSent, week.start()).await? > 0 {
        return Ok(false);
    }
    let settings = store::settings(&state.db)
        .await?
        .with_mail_relay(state.mail_relay());
    // A channel the governor switched off is not a destination (decision 0040).
    let to_webhook = !settings.webhook_url.is_empty()
        && store::switched_on(&state.db, ChannelKind::Webhook).await?;
    let to_mail = settings.is_configured(ChannelKind::Mail)
        && store::switched_on(&state.db, ChannelKind::Mail).await?;
    if !to_webhook && !to_mail {
        // Nowhere to send is not a failure to retry hourly for a week: the settings screen shows it.
        return Ok(false);
    }

    let digest = PostureDigest::of(week, counts(state).await?);
    let channels = Channels {
        db: &state.db,
        keys: &state.keys,
        http: state.egress.http.as_ref(),
        public_url: state.work.scanning.public_url.as_deref(),
        mail: state.egress.mail.as_deref(),
    };
    if to_webhook {
        // Signed like every webhook message: a report saying "nothing is late" is the one somebody would forge.
        notify::post_signed(
            &channels,
            &settings,
            &settings.webhook_url,
            &vectispire_domain::notifications::jackson_json(&digest.webhook_body()),
            "weekly report webhook URL",
            now,
        )
        .await?;
    }
    if to_mail {
        let content = MailContent {
            subject: digest.as_subject(),
            body: digest.as_plain_text(),
        };
        notify::send_mail(&channels, &settings, &content, now).await?;
    }

    let how = match (to_webhook, to_mail) {
        (true, true) => " to the webhook and by e-mail",
        (true, false) => " to the webhook",
        _ => " by e-mail",
    };
    // No actor: nobody asked for this one, and a "system" user would put a person who does not exist into a
    // compliance report.
    state
        .audit(Record::new(
            AuditOperation::PostureDigestSent,
            week.to_string(),
            format!(
                "Weekly posture report sent{how}: {} open, {} late.",
                digest.counts.open_total, digest.counts.overdue_count
            ),
        ))
        .await;
    tracing::info!(week = %week, "Weekly posture report sent.");
    Ok(true)
}

/// The figures, every one from a reading a screen already makes — a report recounting on its own ends up
/// disagreeing with the dashboard, and it is the report that gets forwarded.
async fn counts(state: &AppState) -> Result<Counts, DigestFailure> {
    let everything = Visibility::Everything;
    let now = state.clock.now();
    let input = vectispire_storage::compliance::overview(&state.db, &everything).await?;
    let postures = OverviewCounts::of(&summary::overview(&input)?);

    let week = WindowDays::parse(Some(WEEK_DAYS), 7, 1)
        .unwrap_or_else(|_| unreachable!("seven days is a window the rule accepts"));
    let today = Day::of(now);
    let since = today.minus_days(i64::from(week.get()) - 1).start();
    let lifespans = posture::lifespans_since(&state.db, &everything, Some(since)).await?;
    let series = trends::over(&lifespans, today, week, None);
    let opened = series.points.iter().map(|point| point.opened).sum();
    let resolved = series.points.iter().map(|point| point.resolved).sum();
    let open_total = series.points.last().map_or(0, |point| point.open);

    let by_severity = posture::backlog_by_severity(&state.db, &everything).await?;
    let backlog_by_severity = Severity::ALL
        .iter()
        .filter_map(|severity| {
            by_severity
                .get(severity.wire_name())
                .filter(|count| **count > 0)
                .map(|count| (*severity, *count))
        })
        .collect();
    let sla = vectispire_storage::issues::remediation_sla(&state.db).await?;
    let overdue = posture::overdue(&state.db, &everything, &sla, now).await?;

    Ok(Counts {
        open_total,
        backlog_by_severity,
        opened_this_week: opened,
        resolved_this_week: resolved,
        overdue_count: overdue,
        failing_targets: postures.failing_count,
        total_targets: postures.total_count,
        never_scanned: postures.never_scanned_count,
        last_scan_failed: postures.last_scan_failed_count,
        mean_days_to_resolve: series.mean_days_to_resolve,
    })
}

/// The task, for the life of the process: offered at start, then hourly.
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
            run_once(&state).await;
        }
    })
}
