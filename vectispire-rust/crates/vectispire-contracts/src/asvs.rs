//! Wire types for the dedicated OWASP ASVS 5.0 project assessment (`/asvs` and `/projects/{id}/asvs`).
//!
//! Kept deliberately separate from `/checklist-templates` (company-specific guidelines): ASVS 5.0 is a
//! standard verification catalogue embedded by Vectispire in English and French, evaluated per project
//! from deterministic tool signals (open findings, JUnit suites, SBOM/API applicability, code excerpts)
//! alongside human decisions.

use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Target ASVS 5.0 verification level (cumulative: L2 includes L1, L3 includes L1 and L2).
    pub enum AsvsLevel {
        L1 => "L1",
        L2 => "L2",
        L3 => "L3",
    }
}

impl AsvsLevel {
    #[must_use]
    pub const fn number(self) -> i32 {
        match self {
            Self::L1 => 1,
            Self::L2 => 2,
            Self::L3 => 3,
        }
    }

    #[must_use]
    pub const fn from_number(value: i32) -> Option<Self> {
        match value {
            1 => Some(Self::L1),
            2 => Some(Self::L2),
            3 => Some(Self::L3),
            _ => None,
        }
    }
}

wire_enum! {
    /// Human decision standing on one ASVS 5.0 requirement of a project.
    pub enum AsvsDecisionStatus {
        Compliant => "COMPLIANT",
        PartiallyCompliant => "PARTIALLY_COMPLIANT",
        NonCompliant => "NON_COMPLIANT",
        NotApplicable => "NOT_APPLICABLE",
        NotAssessed => "NOT_ASSESSED",
    }
}

wire_enum! {
    /// Deterministic reading of Vectispire's own tools on one requirement.
    pub enum AsvsMeasuredStatus {
        /// One or more ASVS-tagged JUnit suites ran with zero failures and no contradicting open finding.
        PassByTests => "PASS_BY_TESTS",
        /// One or more open, unsettled findings map to this requirement (via ASVS tag or CWE).
        FailByFindings => "FAIL_BY_FINDINGS",
        /// One or more ASVS-tagged JUnit suites failed or errored.
        FailByTests => "FAIL_BY_TESTS",
        /// No deterministic check produced a pass or fail verdict for this requirement.
        NotMeasured => "NOT_MEASURED",
    }
}

wire_enum! {
    /// What deterministic tools suggest for a requirement — never an answer until a person decides.
    pub enum AsvsSuggestionKind {
        /// Open finding or failing test contradicts the requirement.
        No => "NO",
        /// Passing ASVS-tagged test suite supports the requirement.
        Yes => "YES",
        /// Technology/chapter appears absent from every repository's inventory — confirm before deciding.
        NotApplicable => "NOT_APPLICABLE",
        /// No verdict, but code excerpts or unauthenticated endpoints point a reviewer to the relevant lines.
        ReviewCode => "REVIEW_CODE",
    }
}

wire_enum! {
    /// Agreement between the human decision and what deterministic tools observed.
    pub enum AsvsDivergence {
        /// Declared compliant while open findings or failing tests contradict it.
        Contradicted => "CONTRADICTED",
        /// Human decision not yet recorded.
        Unassessed => "UNASSESSED",
        /// Declared non-compliant or partial while ASVS-tagged tests pass.
        Understated => "UNDERSTATED",
        /// Declared not applicable (with justification).
        NotApplicable => "NOT_APPLICABLE",
        /// Declared compliant/partial/non-compliant where no deterministic tool measured it.
        NotMeasuredHere => "NOT_MEASURED_HERE",
        /// Human decision and deterministic measurement agree.
        Consistent => "CONSISTENT",
    }
}

/// One open finding linked to an ASVS requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsFindingRef {
    pub issue_id: i64,
    pub repository_id: i64,
    pub repository: String,
    pub severity: Lenient<crate::issue::Severity>,
    pub identifier: Option<String>,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub tool: String,
    /// Why this finding matched (`ASVS:V1.2.4`, `CWE-89`, or `SECRET`).
    pub matched_by: String,
}

/// One JUnit test suite linked to an ASVS requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsTestRef {
    pub repository_id: i64,
    pub repository: String,
    pub suite_name: String,
    pub tests: i32,
    pub failures: i32,
    pub errors: i32,
    pub skipped: i32,
}

/// One code pointer (excerpt or unauthenticated API endpoint) helping a reviewer inspect a chapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsCodePointer {
    pub repository_id: i64,
    pub repository: String,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub snippet: String,
}

/// Deterministic suggestion shown alongside a requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsSuggestion {
    pub kind: AsvsSuggestionKind,
    /// True when the suggestion rests on concrete tool findings or passing/failing tests (one-click
    /// eligible); false for N/A applicability heuristics and code-review hints.
    pub supported: bool,
    pub rationale: String,
}

/// The human decision recorded on one requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsDecision {
    pub status: Lenient<AsvsDecisionStatus>,
    pub comment: Option<String>,
    pub evidence_url: Option<String>,
    pub decided_by: String,
    pub decided_at: Instant,
}

/// One ASVS 5.0 requirement evaluated for a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsRequirementView {
    pub req_id: String,
    pub chapter_id: String,
    pub chapter_name: String,
    pub section_id: String,
    pub section_name: String,
    pub level: AsvsLevel,
    pub description: String,
    pub measured: AsvsMeasuredStatus,
    pub divergence: AsvsDivergence,
    pub decision: Option<AsvsDecision>,
    pub suggestion: Option<AsvsSuggestion>,
    pub findings: Vec<AsvsFindingRef>,
    pub tests: Vec<AsvsTestRef>,
}

/// Chapter-level roll-up (`V1`…`V17`) for one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsChapterSummary {
    pub chapter_id: String,
    pub chapter_name: String,
    pub total: i32,
    pub compliant: i32,
    pub partially_compliant: i32,
    pub non_compliant: i32,
    pub not_applicable: i32,
    pub not_assessed: i32,
    pub with_findings: i32,
    pub contradicted: i32,
    pub suggested: i32,
    /// Relevant code pointers for this chapter (from deterministic `asvs_excerpts` and API discovery).
    pub pointers: Vec<AsvsCodePointer>,
}

/// Top-level figures for one project's ASVS evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsSummaryCounts {
    pub total: i32,
    pub assessed: i32,
    pub compliant: i32,
    pub partially_compliant: i32,
    pub non_compliant: i32,
    pub not_applicable: i32,
    pub not_assessed: i32,
    pub with_findings: i32,
    pub passed_by_tests: i32,
    pub contradicted: i32,
    pub suggested: i32,
}

/// `GET /api/v1/projects/{id}/asvs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsProjectView {
    pub project_id: i64,
    pub project_name: String,
    pub standard_version: String,
    pub language: String,
    pub target_level: AsvsLevel,
    pub ruleset_version: String,
    pub repository_count: i32,
    pub inventoried_repositories: i32,
    pub computed_at: Instant,
    pub summary: AsvsSummaryCounts,
    pub chapters: Vec<AsvsChapterSummary>,
    pub requirements: Vec<AsvsRequirementView>,
}

/// One row of `GET /api/v1/asvs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsProjectOverview {
    pub project_id: i64,
    pub project_name: String,
    pub solution_name: Option<String>,
    pub repository_count: i32,
    pub target_level: AsvsLevel,
    pub summary: AsvsSummaryCounts,
}

/// `GET /api/v1/asvs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AsvsOverview {
    pub standard_version: String,
    pub ruleset_version: String,
    pub computed_at: Instant,
    pub projects: Vec<AsvsProjectOverview>,
}

/// `PUT /api/v1/projects/{id}/asvs/level`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AsvsLevelRequest {
    pub level: AsvsLevel,
}

/// `PUT /api/v1/projects/{id}/asvs/requirements/{req_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AsvsEntryRequest {
    pub status: AsvsDecisionStatus,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub evidence_url: Option<String>,
}
