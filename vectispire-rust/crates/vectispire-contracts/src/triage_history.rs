//! The wire side of the domain's `triage_history`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::triage_history`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// A repository row of the history list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RepositoryHistory {
    pub id: i64,
    pub name: String,
    /// Masked: a URL's credentials never leave in a trail.
    pub url: String,
    pub branch: Option<String>,
    /// The version of the newest scan that read one — a failed clone does not blank it.
    pub version: Option<String>,
    pub project_type: Option<String>,
    pub scan_count: usize,
    pub last_scan_at: Option<Instant>,
    pub open_issues: i64,
    /// The entries of its issues' histories that are decisions — a reopening is not one.
    pub decisions: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub from_status: Option<Lenient<crate::issue::TriageStatus>>,
    pub to_status: Lenient<crate::issue::TriageStatus>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    /// `None` when nobody decided: an expiry or a reopening (see `origin`).
    pub actor: Option<String>,
    pub origin: Option<String>,
    pub occurred_at: Instant,
    pub expires_at: Option<Instant>,
    pub scan_id: Option<i64>,
    /// The project version that scan read, when it is one of the trail's.
    pub version: Option<String>,
    pub previous_resolved_at: Option<Instant>,
    pub requested_status: Option<Lenient<crate::issue::TriageStatus>>,
    /// The standing triage rule the entry speaks for (decision 0050): the rule that settled the issue at its
    /// creation (origin `rule`, no actor), or whose decision a revocation (origin `review`) or an expiry took
    /// away. `None` on every other entry.
    #[serde(default)]
    pub rule_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ObservedIssue {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: Lenient<crate::issue::FindingType>,
    pub identifier: Option<String>,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub file_path: Option<String>,
    /// Where the issue stands **today**: resolved under an old scan means fixed since.
    pub state: Lenient<crate::issue::IssueState>,
    pub triage_status: Option<Lenient<crate::issue::TriageStatus>>,
    pub first_seen_at: Option<Instant>,
    pub resolved_at: Option<Instant>,
    pub decisions: Vec<Decision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScanHistory {
    pub id: i64,
    pub status: Lenient<crate::scan::ScanStatus>,
    pub branch: Option<String>,
    pub version: Option<String>,
    pub project_type: Option<String>,
    pub created_at: Instant,
    pub duration_ms: Option<i64>,
    pub findings_count: i32,
    pub new_issues_count: i32,
    pub resolved_issues_count: i32,
    pub error: Option<String>,
    pub issues: Vec<ObservedIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Dossier {
    pub repository: RepositoryHistory,
    pub scans: Vec<ScanHistory>,
    pub generated_at: Instant,
}
