//! The two stored documents a checklist's answer rests on by their SHA-256 — a measurement's evidence
//! and a forge's reading — as Java's `ObjectNode`s wrote them: each struct's fields in the order Java put
//! the members, every absent value written `null`, an instant as `Instant.toString`. Written through
//! [`vectispire_kernel::jackson_json`], so the escapes and the numbers are Jackson's; a field moved here moves every
//! digest Java stored. Proven by the JVM (`tests/java_parity_checklists.rs`,
//! `tests/java_parity_change_reviews.rs`).

use super::{
    ChangeReviewEvidence, Figure, Measurement, MergedChange, NoDataReason, RepositoryEvidence,
    ReviewHistory, ReviewSettings,
};
use serde::Serialize;
use vectispire_kernel::instant::Instant;

/// `Measurement`'s evidence.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub(super) struct EvidenceDocument<'a> {
    outcome: &'static str,
    reason: Option<&'static str>,
    as_of: Option<String>,
    repositories: Vec<RepositoryLine<'a>>,
    figures: Vec<FigureLine<'a>>,
    summary: &'a str,
}

impl<'a> From<&'a Measurement> for EvidenceDocument<'a> {
    fn from(measurement: &'a Measurement) -> Self {
        Self {
            outcome: measurement.outcome.wire_name(),
            reason: measurement.reason.map(NoDataReason::wire_name),
            as_of: measurement.as_of.map(Instant::java_string),
            repositories: measurement.repositories.iter().map(Into::into).collect(),
            figures: measurement.figures.iter().map(Into::into).collect(),
            summary: &measurement.summary,
        }
    }
}

/// One repository's line: its look flattened into four members, all `null` when it had none.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct RepositoryLine<'a> {
    repository_id: i64,
    scope: Option<&'a str>,
    status: &'static str,
    source: Option<&'static str>,
    source_id: Option<i64>,
    at: Option<String>,
    digest: Option<&'a str>,
    met: Option<bool>,
    detail: Option<&'a str>,
}

impl<'a> From<&'a RepositoryEvidence> for RepositoryLine<'a> {
    fn from(evidence: &'a RepositoryEvidence) -> Self {
        let look = evidence.look.as_ref();
        Self {
            repository_id: evidence.repository_id,
            scope: evidence.scope.as_deref(),
            status: evidence.status.wire_name(),
            source: look.map(|l| l.source.wire_name()),
            source_id: look.map(|l| l.id),
            at: look.map(|l| l.at.java_string()),
            digest: look.and_then(|l| l.digest.as_deref()),
            met: evidence.met,
            detail: evidence.detail.as_deref(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct FigureLine<'a> {
    scope: &'a str,
    severity: &'a str,
    open: i64,
    resolved: i64,
    met: Option<bool>,
    detail: Option<&'a str>,
}

impl<'a> From<&'a Figure> for FigureLine<'a> {
    fn from(figure: &'a Figure) -> Self {
        Self {
            scope: &figure.scope,
            severity: &figure.severity,
            open: figure.open,
            resolved: figure.resolved,
            met: figure.met,
            detail: figure.detail.as_deref(),
        }
    }
}

/// `ChangeReviewEvidence.json`. Its own wire struct rather than the type's `Serialize`, which is the
/// facts' form: the two may part without moving a stored digest.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub(super) struct ReviewDocument<'a> {
    forge: &'a str,
    project: &'a str,
    branch: &'a str,
    window_days: i64,
    settings: Option<SettingsMembers<'a>>,
    settings_unread: Option<&'a str>,
    history: Option<HistoryMembers<'a>>,
    history_unread: Option<&'a str>,
}

impl<'a> From<&'a ChangeReviewEvidence> for ReviewDocument<'a> {
    fn from(evidence: &'a ChangeReviewEvidence) -> Self {
        Self {
            forge: &evidence.forge,
            project: &evidence.project,
            branch: &evidence.branch,
            window_days: evidence.window_days,
            settings: evidence.settings.as_ref().map(Into::into),
            settings_unread: evidence.settings_unread.as_deref(),
            history: evidence.history.as_ref().map(Into::into),
            history_unread: evidence.history_unread.as_deref(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct SettingsMembers<'a> {
    required_approvals: i64,
    author_approval_prevented: bool,
    direct_push_refused: bool,
    described: &'a str,
}

impl<'a> From<&'a ReviewSettings> for SettingsMembers<'a> {
    fn from(settings: &'a ReviewSettings) -> Self {
        Self {
            required_approvals: settings.required_approvals,
            author_approval_prevented: settings.author_approval_prevented,
            direct_push_refused: settings.direct_push_refused,
            described: &settings.described,
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct HistoryMembers<'a> {
    complete: bool,
    changes: Vec<ChangeMembers<'a>>,
}

impl<'a> From<&'a ReviewHistory> for HistoryMembers<'a> {
    fn from(history: &'a ReviewHistory) -> Self {
        Self {
            complete: history.complete,
            changes: history.changes.iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct ChangeMembers<'a> {
    reference: &'a str,
    merged_at: String,
    peer_approvals: i64,
    author_approved: bool,
}

impl<'a> From<&'a MergedChange> for ChangeMembers<'a> {
    fn from(change: &'a MergedChange) -> Self {
        Self {
            reference: &change.reference,
            merged_at: change.merged_at.java_string(),
            peer_approvals: change.peer_approvals,
            author_approved: change.author_approved,
        }
    }
}
