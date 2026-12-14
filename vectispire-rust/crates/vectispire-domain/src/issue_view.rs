//! The backlog as `GET /api/v1/issues` and `GET /api/v1/issues/{id}` answer it — Java's `IssueView`,
//! `BacklogEntry`, `IssuePage` and `IssueDetail`. **An external contract** (the CI/CD API): every field
//! Java's records carry, under the same names — `isKev` and `isDirectDependency` included — and `null`
//! where Java writes `null`.

use crate::issue::{FindingType, IssueState, Severity, TriageStatus};
use crate::scan::ScanStatus;
use crate::sla::{RemediationSla, SlaState};
use crate::target::{ScanTarget, TargetKind};
use crate::target_names::TargetNames;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// An issue as it crosses the API: the row's fields, and none of the row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssueView {
    pub id: i64,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    pub fingerprint: String,
    #[serde(rename = "type")]
    pub kind: Lenient<FindingType>,
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub file_path: Option<String>,
    pub owasp_category: Option<String>,
    pub source: Option<String>,
    pub tool: Option<String>,
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
    pub import_source: Option<String>,
    /// As stored: a spelling of another case (Java wrote some) is kept, and read leniently where it decides.
    pub severity: Option<Lenient<Severity>>,
    pub epss_score: Option<f64>,
    pub is_kev: bool,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub fix_state: Option<String>,
    pub fix_versions: Option<String>,
    pub link: Option<String>,
    pub description: Option<String>,
    pub state: Lenient<IssueState>,
    pub first_seen_at: Instant,
    pub last_seen_at: Instant,
    pub resolved_at: Option<Instant>,
    pub resolution_seconds: Option<i64>,
    pub first_seen_scan_id: Option<i64>,
    pub last_seen_scan_id: Option<i64>,
    pub times_seen: i32,
    pub triage_status: Lenient<TriageStatus>,
    pub triage_justification: Option<String>,
    pub triage_comment: Option<String>,
    pub triaged_by: Option<String>,
    pub triaged_at: Option<Instant>,
    pub triage_expires_at: Option<Instant>,
    pub triage_requested_status: Option<Lenient<TriageStatus>>,
    pub is_direct_dependency: Option<bool>,
    pub line: Option<i32>,
    pub ticket_ref: Option<String>,
    pub ticket_attached_by: Option<String>,
    pub ticket_url: Option<String>,
    /// Rust's, from 2.0.0: what the scanned source says to silence it (`nosemgrep`, `gitleaks:allow`,
    /// `checkov:skip: <reason>`) at its latest sighting. The scanners report such a finding instead of
    /// dropping it, so the comment is shown to the person who triages — it decides nothing itself.
    pub suppressed_in_source: Option<String>,
    /// The standing triage rule whose decision the issue carries (decision 0050): set when a scan or an
    /// import created the issue and the rule settled it, with `triagedBy` null. `null` on every issue a person
    /// decided, and once a later decision, an expiry or the rule's revocation replaced it.
    #[serde(default)]
    pub triage_rule_id: Option<i64>,
    /// Who asked for the exception the issue waits on or carries, and when (lot I §4, V10). `null` on a
    /// decision that asked nothing, and on an exception granted before 2.1.
    #[serde(default)]
    pub triage_requested_by: Option<String>,
    #[serde(default)]
    pub triage_requested_at: Option<Instant>,
    /// The second person who approved it, and when; never `triageRequestedBy` (four-eyes).
    #[serde(default)]
    pub triage_approved_by: Option<String>,
    #[serde(default)]
    pub triage_approved_at: Option<Instant>,
    /// `four_eyes`, or `legacy` for an exception granted before 2.1 recorded its approval — one person may
    /// have decided alone. `null` while nothing is approved.
    #[serde(default)]
    pub triage_approval: Option<String>,
}

impl IssueView {
    /// The target its columns name — the repository when both are set — or `None` for a row attached to
    /// neither, which only an unrestricted reader sees (`RowVisibility.requireVisibleIssue`).
    #[must_use]
    pub fn target(&self) -> Option<ScanTarget> {
        ScanTarget::of_columns(self.repo_id, self.container_id)
    }

    /// The tool that reported the issue: a plugin's own name for its tool, else the tool it declares, else
    /// the scanner the finding came from (`grype`, `semgrep`, `gitleaks`, `checkov`, an import's source).
    /// What the screens show and the backlog's `tool` filter compares — `TOOL` in the storage's SQL.
    #[must_use]
    pub fn detected_by(&self) -> Option<&str> {
        [&self.tool_name, &self.tool, &self.source]
            .into_iter()
            .filter_map(Option::as_deref)
            // Spaces only, as SQL's `trim` cuts them: the filter and the screen read one name.
            .map(|name| name.trim_matches(' '))
            .find(|name| !name.is_empty())
    }

    /// `targetKind`: `container` when the image column is set, `repository` otherwise — the page's rule
    /// (`TargetNaming.Names.kindOf`), which reads the image column where the detail reads the repository's.
    const fn kind_by_container(&self) -> TargetKind {
        if self.container_id.is_some() {
            TargetKind::Container
        } else {
            TargetKind::Repository
        }
    }
}

/// An issue, plus the target it was found on and where it stands against its remediation window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BacklogEntry {
    #[serde(flatten)]
    pub issue: IssueView,
    pub target_kind: TargetKind,
    pub target_name: String,
    pub sla_due_at: Option<Instant>,
    pub sla_state: Option<SlaState>,
    pub sla_days: Option<i64>,
}

impl BacklogEntry {
    /// The row with its target named and its deadline assessed, as `IssueQueryService.named` builds it.
    #[must_use]
    pub fn of(issue: IssueView, names: &TargetNames, sla: &RemediationSla, now: Instant) -> Self {
        let assessment = sla.assess(
            Severity::lenient(issue.severity.as_ref().map(Lenient::as_str)),
            issue.first_seen_at,
            issue.state.is(IssueState::Open),
            TriageStatus::lenient(issue.triage_status.as_str())
                .is_some_and(TriageStatus::is_settled),
            now,
        );
        Self {
            target_kind: issue.kind_by_container(),
            target_name: names.of(issue.repo_id, issue.container_id),
            sla_due_at: assessment.map(|a| a.due_at),
            sla_state: assessment.map(|a| a.state),
            sla_days: assessment.map(|a| a.days),
            issue,
        }
    }
}

/// One page of the backlog. `limit` and `offset` are what was asked once clamped — not the page that
/// was cut, which starts at the page boundary below the offset (Java's quirk, kept: a client reads them).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IssuePage {
    pub items: Vec<BacklogEntry>,
    pub total: i64,
    pub limit: u32,
    pub offset: u32,
}

/// Where an issue was seen: one scan that observed it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Sighting {
    pub scan_id: i64,
    pub status: Lenient<ScanStatus>,
    pub branch: String,
    pub version: Option<String>,
    pub scanned_at: Instant,
    pub severity: Option<Lenient<Severity>>,
}

/// One triage transition, as the history screen and the issue's detail read it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageDecision {
    pub from_status: Option<Lenient<TriageStatus>>,
    pub to_status: Option<Lenient<TriageStatus>>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub actor: Option<String>,
    pub origin: Option<String>,
    pub occurred_at: Option<Instant>,
    pub expires_at: Option<Instant>,
    pub scan_id: Option<i64>,
    /// Always `null` on an issue's detail, which does not resolve it.
    pub version: Option<String>,
    pub previous_resolved_at: Option<Instant>,
    pub requested_status: Option<Lenient<TriageStatus>>,
    /// The standing triage rule the entry speaks for: the rule that settled the issue at its creation
    /// (origin `rule`, actor `null`), or whose decision a revocation (origin `review`) or an expiry took away.
    /// `null` on every other entry.
    #[serde(default)]
    pub rule_id: Option<i64>,
}

/// One issue, with what a row cannot carry — where it was seen, and what was decided.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssueDetail {
    #[serde(flatten)]
    pub issue: IssueView,
    pub target_kind: TargetKind,
    pub target_name: String,
    pub sightings: Vec<Sighting>,
    pub decisions: Vec<TriageDecision>,
}

impl IssueDetail {
    #[must_use]
    pub fn of(
        issue: IssueView,
        names: &TargetNames,
        sightings: Vec<Sighting>,
        decisions: Vec<TriageDecision>,
    ) -> Self {
        // The detail's rule reads the repository column, where the page's reads the image's: the two
        // differ only on a row naming both, which no producer writes.
        let target_kind = if issue.repo_id.is_some() {
            TargetKind::Repository
        } else {
            TargetKind::Container
        };
        Self {
            target_kind,
            target_name: names.of(issue.repo_id, issue.container_id),
            sightings,
            decisions,
            issue,
        }
    }
}
