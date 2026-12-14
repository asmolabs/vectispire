//! The wire side of the domain's `checklists`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists`.

pub mod answers;
pub mod cells;
pub mod contacts;
pub mod items;
pub mod layout;
pub mod maven;
pub mod measurement;
pub mod progress;
pub mod requests;
pub mod rule;
pub mod suggestions;
pub mod template;
pub mod text;
pub mod views;

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Why a checklist write is refused with a 409 — the problem's `code`, so that a screen offers to
    /// read again, derive a version or hand the act to somebody else without reading the sentence.
    pub enum Cause {
        Changed => "checklist-changed",
        LineChanged => "checklist-line-changed",
        NotDraft => "checklist-not-draft",
        NotSubmitted => "checklist-not-submitted",
        NotSignedOff => "checklist-not-signed-off",
        NotLatest => "checklist-not-latest",
        Incomplete => "checklist-incomplete",
        FourEyes => "checklist-four-eyes",
        VersionNotPublished => "checklist-version-not-published",
        SameVersion => "checklist-same-version",
        VersionUnrenderable => "checklist-version-unrenderable",
        NothingToConfirm => "checklist-nothing-to-confirm",
        EvidenceWithdrawn => "checklist-evidence-withdrawn",
        MeasurementContradicted => "checklist-measurement-contradicted",
        MeasurementChanged => "checklist-measurement-changed",
        TemplateNotDraft => "checklist-template-not-draft",
        TemplateNoLayout => "checklist-template-no-layout",
        TemplateChanged => "checklist-template-changed",
        TemplateHasDraft => "checklist-template-has-draft",
        TemplateNotPublished => "checklist-template-not-published",
        TemplateRetired => "checklist-template-retired",
        TemplateNothingToPair => "checklist-template-nothing-to-pair",
        TemplateUnrenderable => "checklist-template-unrenderable",
        /// Decision 0051: `checklist_ai_suggestions` is off, or the configured provider is disabled.
        SuggestionsOff => "checklist-suggestions-off",
        /// A request for suggestions is still running on the project: a local model answers one at a time.
        SuggestionsRunning => "checklist-suggestions-running",
        /// The suggestion was dismissed: an answer is not written from it.
        SuggestionDismissed => "checklist-suggestion-dismissed",
        /// An unsupported suggestion offers no one-click acceptance: the person writes their own comment.
        SuggestionUnsupported => "checklist-suggestion-unsupported",
        /// A revision's bundle past what one zip without ZIP64 holds.
        BundleTooLarge => "checklist-bundle-too-large",
        /// `ApproverNotIndependentException.CAUSE`.
        ApproverNotIndependent => "approver-not-independent",
    }
}

/// A line kept from a submission or a sign-off, with what keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IncompleteLine {
    pub item_id: i64,
    pub position: u32,
    pub problems: Vec<answers::LineProblem>,
}

/// A line whose measurement refused the write: its answer, what the rule finds now and, for a sign-off,
/// what it found at the submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MeasuredLine {
    pub item_id: i64,
    pub position: u32,
    pub answer: Option<String>,
    pub outcome: String,
    pub reason: Option<String>,
    pub submitted_outcome: Option<String>,
    pub submitted_reason: Option<String>,
}

/// A cell a sign-off writes that carries a formula other cells depend on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UnrenderableCell {
    pub cell: String,
    pub kind: String,
    pub range: String,
}

/// A template, a layout, a rule or an answer refused — 400, in words meant for the person who can
/// correct it. Every sentence names the part, the cell or the row it is about.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Invalid(pub String);

impl Invalid {
    #[must_use]
    pub fn new(sentence: &str) -> Self {
        Self(sentence.to_owned())
    }
}
