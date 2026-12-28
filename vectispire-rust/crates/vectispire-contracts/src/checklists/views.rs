//! The wire side of the domain's `checklists::views`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::views`.

use super::UnrenderableCell;
use super::answers::AnswerAuthor;
use super::answers::ChecklistAnswer;
use super::answers::ChecklistStatus;
use super::answers::TemplateVersionStatus;
use super::layout::Layout;
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VersionSummary {
    pub id: i64,
    pub ordinal: i64,
    pub label: Option<String>,
    pub status: Lenient<TemplateVersionStatus>,
    /// The edits it has had; what a writer names to say they read it.
    pub revision: i64,
    pub source_sha256: String,
    pub source_size: i64,
    pub has_layout: bool,
    pub offers_not_applicable: bool,
    pub item_count: i64,
    pub previous_ordinal: Option<i64>,
    pub derived_from_ordinal: Option<i64>,
    pub draft_authors: Vec<String>,
    pub imported_at: Instant,
    pub imported_by: String,
    pub published_at: Option<Instant>,
    pub published_by: Option<String>,
    pub retired_at: Option<Instant>,
    pub retired_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TemplateView {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub created_at: Instant,
    pub created_by: String,
    pub versions: Vec<VersionSummary>,
}

/// A header entry as a layout form names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HeaderCellForm {
    pub label: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AnswerWordsForm {
    pub yes: Option<String>,
    pub no: Option<String>,
    #[serde(default)]
    pub not_applicable: Option<String>,
}

/// A layout as a person states it — and as a version shows its confirmed one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LayoutForm {
    pub sheet: Option<String>,
    #[serde(default)]
    pub columns: BTreeMap<String, String>,
    pub first_item_row: Option<i64>,
    pub last_item_row: Option<i64>,
    #[serde(default)]
    pub header: BTreeMap<String, HeaderCellForm>,
    pub answers: Option<AnswerWordsForm>,
}

impl From<&Layout> for LayoutForm {
    fn from(layout: &Layout) -> Self {
        Self {
            sheet: Some(layout.sheet().to_owned()),
            columns: layout
                .columns()
                .iter()
                .map(|(c, letters)| (c.wire_name().to_owned(), letters.clone()))
                .collect(),
            first_item_row: Some(i64::from(layout.first_item_row())),
            last_item_row: Some(i64::from(layout.last_item_row())),
            header: layout
                .header()
                .iter()
                .map(|(field, cell)| {
                    (
                        field.wire_name().to_owned(),
                        HeaderCellForm {
                            label: Some(cell.label.to_string()),
                            value: Some(cell.value.to_string()),
                        },
                    )
                })
                .collect(),
            answers: Some(AnswerWordsForm {
                yes: Some(layout.answers().yes().to_owned()),
                no: Some(layout.answers().no().to_owned()),
                not_applicable: layout.answers().not_applicable().map(str::to_owned),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemPair {
    pub added: Option<String>,
    pub removed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ItemView {
    pub id: i64,
    pub item_key: String,
    pub position: i64,
    pub domain: String,
    pub objective: String,
    pub control: String,
    pub contact: String,
    pub kpi: String,
    pub content_digest: String,
    pub sheet_row: i64,
    pub evidence_kind: Lenient<crate::checklists::items::EvidenceKind>,
    pub evidence_validity_months: Option<i64>,
    pub bound_rule: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VersionView {
    pub template_slug: String,
    pub template_name: String,
    pub version: VersionSummary,
    pub layout: Option<LayoutForm>,
    pub items: Vec<ItemView>,
    pub pairs: Vec<ItemPair>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PreviewCell {
    #[serde(rename = "ref")]
    pub reference: String,
    pub row: u32,
    pub column: String,
    pub text: String,
    pub formula: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PairingChange {
    pub change: String,
    pub paired_by_hand: bool,
    /// The key the item was read with — what a pair names it by.
    pub read_key: Option<String>,
    pub row: Option<u32>,
    pub control: Option<String>,
    pub previous_key: Option<String>,
    pub previous_row: Option<u32>,
    pub previous_control: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    pub template_slug: String,
    pub version: VersionSummary,
    pub sheets: Vec<String>,
    pub sheet: String,
    pub cells: Vec<PreviewCell>,
    /// More cells than a preview carries: the sheet was cut.
    pub truncated: bool,
    pub proposal: ProposedLayout,
    pub layout: Option<LayoutForm>,
    pub pairing: Vec<PairingChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RevisionSummary {
    pub project_id: i64,
    pub revision: i64,
    pub status: Lenient<ChecklistStatus>,
    /// The writes it has had; what a writer names to say they read it.
    pub edition: i64,
    pub template_slug: String,
    pub template_name: String,
    pub version: i64,
    pub version_label: Option<String>,
    pub author: String,
    pub opened_at: Instant,
    pub opened_by: String,
    pub supersedes_revision: Option<i64>,
    pub submitted_at: Option<Instant>,
    pub submitted_by: Option<String>,
    pub returned_at: Option<Instant>,
    pub returned_by: Option<String>,
    pub return_reason: Option<String>,
    pub signed_off_at: Option<Instant>,
    pub signed_off_by: Option<String>,
    pub sign_off_four_eyes: Option<bool>,
    pub superseded_at: Option<Instant>,
    pub superseded_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AnswerView {
    pub id: i64,
    pub item_id: i64,
    pub value: Lenient<ChecklistAnswer>,
    pub comment: Option<String>,
    pub answered_by: String,
    pub answered_by_kind: Lenient<AnswerAuthor>,
    pub answered_at: Instant,
    pub measurement_id: Option<i64>,
    /// The suggestion a person accepted or edited into this answer, when one was (decision 0051 §3).
    #[serde(default)]
    pub suggestion_id: Option<i64>,
    pub carried_from_id: Option<i64>,
    pub carried_by: Option<String>,
    pub carried_at: Option<Instant>,
    pub needs_confirmation: bool,
    pub withdrawn: bool,
    pub edition: i64,
}

impl From<&AnswerRow> for AnswerView {
    fn from(row: &AnswerRow) -> Self {
        Self {
            id: row.id,
            item_id: row.item_id,
            value: row.value.clone(),
            comment: row.comment.clone(),
            answered_by: row.answered_by.clone(),
            answered_by_kind: row.answered_by_kind.clone(),
            answered_at: row.answered_at,
            measurement_id: row.measurement_id,
            suggestion_id: row.suggestion_id,
            carried_from_id: row.carried_from_id,
            carried_by: row.carried_by.clone(),
            carried_at: row.carried_at,
            needs_confirmation: row.needs_confirmation,
            withdrawn: row.withdrawn,
            edition: row.edition,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EvidenceView {
    pub id: i64,
    pub item_id: i64,
    pub kind: String,
    pub link: Option<String>,
    pub file_name: Option<String>,
    pub media_type: Option<String>,
    pub file_size: Option<i64>,
    pub file_sha256: Option<String>,
    /// `yyyy-MM-dd`.
    pub performed_on: String,
    pub valid_until: Option<String>,
    pub added_by: String,
    pub added_at: Instant,
    pub carried_from_id: Option<i64>,
    pub edition: i64,
    pub withdrawn_by: Option<String>,
    pub withdrawn_at: Option<Instant>,
    pub in_date: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LineView {
    pub item_id: i64,
    pub item_key: String,
    pub position: i64,
    pub domain: String,
    pub objective: String,
    pub control: String,
    pub contact: String,
    pub kpi: String,
    pub evidence_kind: Lenient<crate::checklists::items::EvidenceKind>,
    pub evidence_validity_months: Option<i64>,
    pub rule: Option<Value>,
    pub answer: Option<AnswerView>,
    pub evidence: Vec<EvidenceView>,
    /// The edition at which the line last changed — what a write on it names.
    pub edition: i64,
    pub problems: Vec<super::answers::LineProblem>,
    /// The profiles its contact cell names, by the keys the contacts route gives them (`PO`, `ARCH`; none
    /// for `AUTO`): what a screen filters the lines by, split as the reminders split it (decision 0044).
    pub profiles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AnswerWordsView {
    pub yes: String,
    pub no: String,
    pub not_applicable: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChecklistView {
    pub checklist: RevisionSummary,
    pub project_name: String,
    pub offers_not_applicable: bool,
    pub answer_words: AnswerWordsView,
    pub authors: Vec<String>,
    pub four_eyes: bool,
    pub ready_to_submit: bool,
    pub lines: Vec<LineView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectContext {
    pub project_id: i64,
    pub project_name: String,
    /// The newest revision of the template the request named — or, with none named, the project's newest.
    pub latest_revision: Option<i64>,
    pub latest_edition: Option<i64>,
    /// Each template the project has revisions on, with its newest one (decision 0051 §2: one open revision
    /// per template), oldest template first.
    #[serde(default)]
    pub templates: Vec<TemplateLatest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Unrenderable {
    pub detail: String,
    pub cells: Vec<UnrenderableCell>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct OfferedVersion {
    pub template_slug: String,
    pub template_name: String,
    pub version: i64,
    pub label: Option<String>,
    pub item_count: i64,
    pub offers_not_applicable: bool,
    pub published_at: Option<Instant>,
    pub unrenderable: Option<Unrenderable>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LineHistory {
    pub project_id: i64,
    pub revision: i64,
    pub item_id: i64,
    pub answers: Vec<AnswerView>,
    pub evidence: Vec<EvidenceView>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MeasurementView {
    pub id: i64,
    pub item_id: i64,
    pub purpose: String,
    pub rule_kind: Lenient<crate::checklists::rule::Kind>,
    pub rule_digest: String,
    pub bound_rule: Option<Value>,
    pub outcome: String,
    pub reason: Option<String>,
    pub as_of: Option<Instant>,
    pub computed_at: Instant,
    pub computed_by: String,
    pub answer_id: Option<i64>,
    pub answer_value: Option<String>,
    pub reconciliation: Option<String>,
    pub evidence_digest: String,
    /// The evidence as it was judged and stored.
    pub evidence: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MeasuredLineView {
    pub item_id: i64,
    pub position: i64,
    pub item_key: String,
    pub rule: Option<Value>,
    pub answer: Option<String>,
    pub answer_id: Option<i64>,
    pub measurement: Option<MeasurementView>,
    pub at_submission: Option<MeasurementView>,
    pub reconciliation: String,
    pub problems: Vec<super::answers::LineProblem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MeasurementsView {
    pub project_id: i64,
    pub revision: i64,
    pub status: Lenient<ChecklistStatus>,
    /// What the rules find now (a draft or a submitted revision), or what was stored.
    pub live: bool,
    pub computed_at: Option<Instant>,
    pub lines: Vec<MeasuredLineView>,
    /// The names of the repositories the evidence cites, as far as the reader sees them.
    pub repository_names: BTreeMap<i64, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProposedLayout {
    pub sheet: String,
    pub column_header_row: Option<u32>,
    pub first_item_row: Option<u32>,
    pub last_item_row: Option<u32>,
    pub columns: BTreeMap<String, String>,
    pub header: BTreeMap<String, HeaderCellForm>,
    pub answer_values: Vec<String>,
}

/// A template's newest revision on a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TemplateLatest {
    pub template_slug: String,
    pub template_name: String,
    pub revision: i64,
    pub edition: i64,
    pub status: Lenient<crate::checklists::answers::ChecklistStatus>,
}

/// `t_checklist_answer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerRow {
    pub id: i64,
    pub checklist_id: i64,
    pub item_id: i64,
    pub value: Lenient<ChecklistAnswer>,
    pub comment: Option<String>,
    pub answered_by: String,
    pub answered_by_id: Option<i64>,
    pub answered_by_kind: Lenient<AnswerAuthor>,
    pub answered_at: Instant,
    pub measurement_id: Option<i64>,
    /// The model's suggestion a person accepted or edited into this answer (decision 0051 §3): the answer is
    /// the person's, and this names what it was written from.
    pub suggestion_id: Option<i64>,
    pub carried_from_id: Option<i64>,
    pub carried_by: Option<String>,
    pub carried_by_id: Option<i64>,
    pub carried_at: Option<Instant>,
    pub needs_confirmation: bool,
    pub withdrawn: bool,
    pub edition: i64,
}

impl AnswerRow {
    #[must_use]
    pub fn by_system(&self) -> bool {
        // A kind this version does not know is a person's: never replaced by the scans.
        self.answered_by_kind.is(AnswerAuthor::System)
    }
}
