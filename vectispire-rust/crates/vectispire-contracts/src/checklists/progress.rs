//! The wire side of the domain's `checklists::progress`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::progress`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

/// Counts of one answer value, by who gave it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Split {
    /// A person, on their own.
    pub person: i64,
    /// Vectispire, from a measurement.
    pub measurement: i64,
    /// A person accepting or editing a model's suggestion.
    pub suggestion: i64,
}

impl Split {
    #[must_use]
    pub const fn total(&self) -> i64 {
        self.person + self.measurement + self.suggestion
    }
}

/// The agreement rate's counts for a domain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AgreementCounts {
    /// Lines answered that had a suggestion.
    pub suggested: i64,
    pub accepted_unchanged: i64,
    pub accepted_with_other_comment: i64,
    pub answered_otherwise: i64,
}

/// One domain of one revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DomainProgress {
    pub domain: String,
    pub lines: i64,
    pub yes: Split,
    pub no: Split,
    pub not_applicable: Split,
    pub unanswered: i64,
    pub agreement: AgreementCounts,
}

wire_enum! {
    /// How a line changed from one revision to the next.
    pub enum ChangeKind {
        /// *Yes* became *no*.
        Regression => "regression",
        /// *No* became *yes*.
        Improvement => "improvement",
        /// Newly *not applicable*.
        NewlyNotApplicable => "newly-not-applicable",
        /// The requirement's text changed between the two versions: shown as changed, never as a regression.
        TextChanged => "text-changed",
    }
}

/// A line that changed between two consecutive revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LineChange {
    pub item_key: String,
    pub domain: String,
    pub control: String,
    pub kind: ChangeKind,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// One revision's progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RevisionProgress {
    pub revision: i64,
    pub status: Lenient<crate::checklists::answers::ChecklistStatus>,
    pub version: i64,
    pub opened_at: Instant,
    pub signed_off_at: Option<Instant>,
    pub carried_from: Option<CarriedFrom>,
    pub domains: Vec<DomainProgress>,
    /// The lines that changed since the previous revision of the list; empty for the first.
    pub changes: Vec<LineChange>,
}

/// `GET /api/v1/projects/{id}/checklists/progress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProgressView {
    pub template_slug: String,
    pub template_name: String,
    /// Oldest first: every signed-off revision, then the open one.
    pub revisions: Vec<RevisionProgress>,
}

/// A revision of another template the first one carried its answers from — an ASVS level changed (settled
/// question 1), shown as a marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CarriedFrom {
    pub template_slug: String,
    pub revision: i64,
}
