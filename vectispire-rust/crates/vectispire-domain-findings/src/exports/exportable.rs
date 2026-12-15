//! An issue as the exports read it: the stored row ([`IssueRecord`]) and the narrower, typed reading the
//! per-target documents are built from ([`ExportableIssue`], Java's `IssueViews.forExport`).
//!
//! **Every reading decides something**, and each is Java's: an unreadable triage is *under review*,
//! never a dismissal; an unknown severity is `unknown`; a fix state nobody wrote is `unknown`, never
//! `fixed`; an unknown directness stays unknown rather than reading as transitive.

use crate::issue::{FindingType, IssueState, Severity, TriageStatus};
use crate::target::ScanTarget;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// The columns of `t_issue` the exports read, as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct IssueRecord {
    pub id: i64,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    pub fingerprint: String,
    pub kind: String,
    pub identifier: Option<String>,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub is_kev: bool,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub is_direct_dependency: Option<bool>,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub fix_state: Option<String>,
    pub fix_versions: Option<String>,
    pub link: Option<String>,
    pub description: Option<String>,
    pub state: String,
    pub triage_status: String,
    pub triage_justification: Option<String>,
    pub triage_comment: Option<String>,
    pub triaged_by: Option<String>,
    pub triaged_at: Option<Instant>,
    pub triage_expires_at: Option<Instant>,
    pub first_seen_at: Instant,
    pub last_seen_at: Instant,
    pub times_seen: i32,
    /// The standing triage rule whose decision the issue carries (decision 0050); `None` when a person decided.
    pub triage_rule_id: Option<i64>,
}

impl IssueRecord {
    #[must_use]
    pub fn target(&self) -> Option<ScanTarget> {
        ScanTarget::of_columns(self.repo_id, self.container_id)
    }

    /// `IssueState.RESOLVED.wireName().equalsIgnoreCase(state)` — how the fleet documents read it.
    #[must_use]
    pub fn resolved_ignoring_case(&self) -> bool {
        self.state
            .eq_ignore_ascii_case(IssueState::Resolved.wire_name())
    }
}

/// Whether a dependency was declared by the project or pulled in by another — or nobody knows, which a
/// container scan cannot tell, and which no export prints as a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Directness {
    Direct,
    Transitive,
    Unknown,
}

impl Directness {
    /// The label exports print — empty when nothing is known, rather than the word "unknown", which
    /// would read as a finding about the dependency.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Transitive => "transitive",
            Self::Unknown => "",
        }
    }
}

wire_enum! {
    /// Whether a fix has been published upstream.
    pub enum FixState {
        Fixed => "fixed",
        NotFixed => "not-fixed",
        WontFix => "wont-fix",
        Unknown => "unknown",
    }
}

/// One issue as the per-target documents read it.
#[derive(Debug, Clone, PartialEq)]
pub struct ExportableIssue {
    pub id: i64,
    pub fingerprint: Option<String>,
    pub kind: Option<FindingType>,
    pub identifier: Option<String>,
    pub severity: Severity,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub kev: bool,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub directness: Directness,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub fix_state: FixState,
    pub fix_versions: Option<String>,
    pub link: Option<String>,
    pub description: Option<String>,
    pub resolved: bool,
    pub triage_status: TriageStatus,
    pub triage_justification: Option<String>,
    pub triage_comment: Option<String>,
    pub triaged_by: Option<String>,
    pub triaged_at: Option<Instant>,
    pub triage_expires_at: Option<Instant>,
    pub first_seen_at: Option<Instant>,
    pub last_seen_at: Option<Instant>,
    pub times_seen: Option<i32>,
    /// The standing triage rule that settled the issue, and who approved it — `None` on an issue a person
    /// decided. Nobody looked at a ruled issue, so the exports name the rule and its approver where they would
    /// name a decider, never one invented (decision 0050 §4).
    pub settled_by_rule: Option<SettledByRule>,
}

/// The standing triage rule that settled an issue at its creation, as an export names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledByRule {
    pub rule_id: i64,
    /// Who made the rule active — its second person, or its proposer where one person could.
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
}

impl Default for ExportableIssue {
    /// Java's builder: id 1, everything else absent — so a case states only what it is about.
    fn default() -> Self {
        Self {
            id: 1,
            fingerprint: None,
            kind: None,
            identifier: None,
            severity: Severity::Unknown,
            cvss_score: None,
            epss_score: None,
            kev: false,
            package_name: None,
            package_version: None,
            purl: None,
            directness: Directness::Unknown,
            file_path: None,
            line: None,
            fix_state: FixState::Unknown,
            fix_versions: None,
            link: None,
            description: None,
            resolved: false,
            // The builder leaves it null; every export reads null and `under_review` alike, and a row
            // always reaches here through `forExport`, which never hands a null on.
            triage_status: TriageStatus::UnderReview,
            triage_justification: None,
            triage_comment: None,
            triaged_by: None,
            triaged_at: None,
            triage_expires_at: None,
            first_seen_at: None,
            last_seen_at: None,
            times_seen: None,
            settled_by_rule: None,
        }
    }
}

impl From<&IssueRecord> for ExportableIssue {
    fn from(row: &IssueRecord) -> Self {
        Self {
            id: row.id,
            fingerprint: Some(row.fingerprint.clone()),
            // `FindingType.fromWireName`: exact.
            kind: FindingType::from_wire(&row.kind),
            identifier: row.identifier.clone(),
            severity: Severity::lenient(row.severity.as_deref()),
            cvss_score: row.cvss_score,
            epss_score: row.epss_score,
            kev: row.is_kev,
            package_name: row.package_name.clone(),
            package_version: row.package_version.clone(),
            purl: row.purl.clone(),
            directness: match row.is_direct_dependency {
                None => Directness::Unknown,
                Some(true) => Directness::Direct,
                Some(false) => Directness::Transitive,
            },
            file_path: row.file_path.clone(),
            line: row.line,
            fix_state: row
                .fix_state
                .as_deref()
                .and_then(FixState::from_wire)
                .unwrap_or(FixState::Unknown),
            fix_versions: row.fix_versions.clone(),
            link: row.link.clone(),
            description: row.description.clone(),
            // `equals`, not `equalsIgnoreCase`: the per-target documents read the state exactly.
            resolved: IssueState::from_wire(&row.state) == Some(IssueState::Resolved),
            // An unreadable triage is under review, never a dismissal.
            triage_status: TriageStatus::lenient(&row.triage_status)
                .unwrap_or(TriageStatus::UnderReview),
            triage_justification: row.triage_justification.clone(),
            triage_comment: row.triage_comment.clone(),
            triaged_by: row.triaged_by.clone(),
            triaged_at: row.triaged_at,
            triage_expires_at: row.triage_expires_at,
            first_seen_at: Some(row.first_seen_at),
            last_seen_at: Some(row.last_seen_at),
            times_seen: Some(row.times_seen),
            // The rule's approver is read beside the row: `IssueRecord` carries the rule's id only.
            settled_by_rule: None,
        }
    }
}

impl ExportableIssue {
    /// `timesSeen`, where none or zero reads as one: an issue is in the backlog because it was seen.
    #[must_use]
    pub fn times_seen_or_once(&self) -> i32 {
        match self.times_seen {
            None | Some(0) => 1,
            Some(times) => times,
        }
    }
}
