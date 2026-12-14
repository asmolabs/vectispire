//! Security checklists (decision 0032): the organisation's templates, imported from its workbooks and
//! versioned, answered per project by people, measured where a rule is bound.
//!
//! | Java | here |
//! |---|---|
//! | `ChecklistText` | [`text`] |
//! | `CellRef`, `CellRange`, `CellValue`, `Sheet`, `ListValidation` | [`cells`] |
//! | `Workbook`, `WorkbookReader` | [`workbook`] |
//! | `ChecklistColumn`, `HeaderCell`, `AnswerWords`, `ChecklistLayout`, `LayoutProposal` | [`layout`] |
//! | `ItemKey`, `EvidenceRequirement`, `ChecklistItem`, `TemplateItems`, `TemplateVersion` | [`items`] |
//! | `VersionPairing` | [`pairing`] |
//! | `ChecklistRule`, `ToolScope`, `CoverageScope`, `AllowedComponent`, `SeverityThreshold`, `Ratios` | [`rule`] |
//! | `MavenVersion`, `MavenVersionRange` | [`maven`] |
//! | `StoredForms` | [`stored`] |
//! | `ChecklistAnswer`, `GivenAnswer`, `AnswerAuthor`, the statuses, `LineProblem`, `Reconciliation` | [`answers`] |
//! | the template service's forms and sentences | [`template`] |
//! | the project checklist service's rules: carrying, authors, the edition | [`revision`] |
//! | the views | [`views`] |
//!
//! **What is a contract here** is data: the item key, the content digest and the rule's canonical form
//! and digest are stored and compared across versions and with Java's rows; they are proven against the
//! JVM (`parity/Checklists.java`, `tests/java_parity_checklists.rs`). The routes are the screens'.

pub mod answers;
pub mod bundle;
pub mod cells;
pub mod contacts;
pub mod decisions;
pub mod document;
pub mod document_zip;
pub mod items;
pub mod layout;
pub mod maven;
pub mod measurement;
pub mod pairing;
pub mod progress;
pub mod reminder;
pub mod render;
pub mod requests;
pub mod revision;
pub mod rule;
pub mod statement;
pub mod stored;
pub mod suggestions;
pub mod template;
pub mod text;
pub mod views;
pub mod workbook;

use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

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

/// What a 409 carries beside its sentence, as the problem's extension members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Members {
    None,
    /// `lines`, each with its problems.
    Incomplete(Vec<IncompleteLine>),
    /// `lines`, each with its measurement.
    Measured(Vec<MeasuredLine>),
    /// `cells`, each a formula a sign-off would write over.
    Cells(Vec<UnrenderableCell>),
    /// `gesture` and `windowDays`, the approver independence refusal's.
    Independence {
        gesture: String,
        window_days: i64,
    },
}

/// A checklist write refused for the state it found — 409, its cause the problem's `code`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct Conflict {
    pub cause: Cause,
    pub detail: String,
    pub members: Members,
}

impl Conflict {
    #[must_use]
    pub fn new(cause: Cause, detail: impl Into<String>) -> Self {
        Self {
            cause,
            detail: detail.into(),
            members: Members::None,
        }
    }

    #[must_use]
    pub fn with(mut self, members: Members) -> Self {
        self.members = members;
        self
    }
}

/// Every refusal a checklist route makes for the request or the state it met.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// 400.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    /// 404, in the words of an absent thing.
    #[error("{0}")]
    NotFound(String),
    /// 403, a role that may not take this decision.
    #[error("{0}")]
    Forbidden(String),
    /// 409.
    #[error(transparent)]
    Conflict(#[from] Conflict),
    /// 503: a part of the module this build does not carry, refused rather than half done.
    #[error("{0}")]
    Unavailable(String),
}
