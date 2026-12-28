//! The wire side of the domain's `checklists::suggestions`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::suggestions`.

use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::wire_enum;

use crate::checklists::views::AnswerRow;

wire_enum! {
    /// What a model proposes for a line.
    pub enum ProposedValue {
        Yes => "YES",
        No => "NO",
        NotApplicable => "NOT_APPLICABLE",
        Undetermined => "UNDETERMINED",
    }
}

wire_enum! {
    /// Whether a suggestion rests on a citation that was checked.
    pub enum Support {
        Supported => "supported",
        Unsupported => "unsupported",
    }
}

wire_enum! {
    /// Where a request stands.
    pub enum RequestStatus {
        Running => "running",
        Completed => "completed",
        /// The process stopped, or the run outlived any wait for the model: what it finished is kept.
        Interrupted => "interrupted",
    }
}

wire_enum! {
    /// What became of one chapter of a request.
    pub enum ChapterOutcome {
        /// The model answered, and its answer was read.
        Suggested => "suggested",
        /// The model did not answer, or its answer did not parse: no suggestion — absent, never empty.
        Failed => "failed",
        /// No scan of the project's repositories read excerpts for this chapter: nothing was sent.
        NoExcerpts => "no-excerpts",
        /// Every line of the chapter is measured by a rule: its measurement answers it, no model is asked.
        NothingToSuggest => "nothing-to-suggest",
    }
}

impl ProposedValue {
    /// The answer a person accepting it unchanged gives: none for *undetermined*.
    #[must_use]
    pub const fn answer(self) -> Option<crate::checklists::answers::ChecklistAnswer> {
        use crate::checklists::answers::ChecklistAnswer;
        match self {
            Self::Yes => Some(ChecklistAnswer::Yes),
            Self::No => Some(ChecklistAnswer::No),
            Self::NotApplicable => Some(ChecklistAnswer::NotApplicable),
            Self::Undetermined => None,
        }
    }
}

/// A citation that was checked against what was sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Citation {
    pub repository_id: i64,
    pub repository: String,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub quote: String,
}

/// What one chapter of a request came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChapterResult {
    pub outcome: ChapterOutcome,
    pub suggestions: i64,
    pub error: Option<String>,
    /// The SHA-256 of the sealed exchange, when one was kept.
    pub exchange_sha256: Option<String>,
}

/// A request as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RequestView {
    pub id: i64,
    pub chapters: Vec<String>,
    pub sources: Vec<SourceRef>,
    pub provider: String,
    pub model: String,
    pub model_identity: Option<String>,
    pub prompt_version: String,
    pub parameters: String,
    pub input_sha256: Option<String>,
    pub status: Lenient<RequestStatus>,
    pub outcomes: BTreeMap<String, ChapterResult>,
    pub requested_by: String,
    pub requested_at: Instant,
    pub completed_at: Option<Instant>,
}

/// A line's newest suggestion, clearly a model's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LineSuggestion {
    pub id: i64,
    pub request_id: i64,
    pub item_id: i64,
    pub item_key: String,
    pub chapter: String,
    pub value: Lenient<ProposedValue>,
    pub rationale: String,
    pub citations: Vec<Citation>,
    pub citations_offered: i64,
    pub citations_kept: i64,
    pub support: Lenient<Support>,
    pub provider: String,
    pub model: String,
    pub model_identity: Option<String>,
    pub prompt_version: String,
    pub created_at: Instant,
    pub dismissed_by: Option<String>,
    pub dismissed_at: Option<Instant>,
    /// The line's current answer was written from this suggestion.
    pub accepted: bool,
    /// Measured by a rule: its measurement answers it, and it is never suggested — kept for a line bound
    /// after the suggestion was made.
    pub bound: bool,
}

/// What a chapter offers to ask about on a revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChapterAvailability {
    pub chapter: String,
    /// Lines a model may be asked about: an ASVS identifier, no rule bound.
    pub lines: i64,
    /// A scan of a repository of the project read excerpts for it.
    pub excerpts: bool,
}

/// `GET …/checklists/{revision}/suggestions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SuggestionsView {
    /// `checklist_ai_suggestions` is on and the configured provider's integration is enabled.
    pub available: bool,
    /// The project asks its scans for excerpts.
    pub excerpts_requested: bool,
    pub chapters: Vec<ChapterAvailability>,
    pub requests: Vec<RequestView>,
    pub lines: Vec<LineSuggestion>,
}

/// A repository read, and the scan its excerpts came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SourceRef {
    pub label: String,
    pub repository_id: i64,
    pub repository: String,
    pub scan_id: i64,
}

/// The agreement of an answer with a suggestion of its line.
#[must_use]
pub fn agreement(answer: &AnswerRow, suggestion: &SuggestionRow) -> Agreement {
    let same_value = suggestion
        .value
        .known()
        .and_then(ProposedValue::answer)
        .is_some_and(|v| answer.value.is(v));
    if !same_value || answer.suggestion_id != Some(suggestion.id) {
        Agreement::Otherwise
    } else if answer.comment.as_deref().map(str::trim).unwrap_or("") == suggestion.rationale.trim()
    {
        Agreement::Unchanged
    } else {
        Agreement::DifferentComment
    }
}

/// `t_checklist_suggestion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuggestionRow {
    pub id: i64,
    pub request_id: i64,
    pub checklist_id: i64,
    pub item_id: i64,
    pub chapter: String,
    pub value: Lenient<ProposedValue>,
    pub rationale: String,
    pub citations: Vec<Citation>,
    pub citations_offered: i64,
    pub citations_kept: i64,
    pub support: Lenient<Support>,
    pub created_at: Instant,
    pub dismissed_by: Option<String>,
    pub dismissed_at: Option<Instant>,
}

impl SuggestionRow {
    /// A person may write an answer from it in one act: a supported *yes* or *no*, not dismissed.
    #[must_use]
    pub fn one_click(&self) -> bool {
        self.support.is(Support::Supported) && self.dismissed_at.is_none()
    }
}

/// How a current answer stands to the suggestion it was written from — the agreement rate's three counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agreement {
    /// The value and the comment are the model's.
    Unchanged,
    /// The value is the model's, the comment the person's own.
    DifferentComment,
    /// The person answered another value.
    Otherwise,
}
