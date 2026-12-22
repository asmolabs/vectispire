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
/// Moved below the checklists, since the report output and the scan evidence write and read the same zip.
pub use vectispire_domain_findings::document_zip;
pub mod items;
pub mod layout;
pub mod maven;
pub mod measurement;
pub mod package;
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

pub use vectispire_contracts::checklists::Invalid;

pub use vectispire_contracts::checklists::Cause;
pub use vectispire_contracts::checklists::{IncompleteLine, MeasuredLine, UnrenderableCell};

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
