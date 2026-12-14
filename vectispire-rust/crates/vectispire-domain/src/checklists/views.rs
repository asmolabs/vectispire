//! What the checklist screens read and send: the rows as storage reads them, and the views built from
//! them. Screen routes: camelCase, an instant as an instant, a day as `yyyy-MM-dd`.

use super::answers::{
    AnswerAuthor, ChecklistAnswer, ChecklistStatus, ProofKind, TemplateVersionStatus, day_of,
};
use super::items::{ChecklistItem, EvidenceKind, EvidenceRequirement, ItemKey};
use super::layout::Layout;
use super::stored::DraftAuthor;
use super::{Invalid, UnrenderableCell};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

// ------------------------------------------------------------------ rows

/// `t_checklist_template`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRow {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub created_at: Instant,
    pub created_by: String,
}

/// `t_checklist_template_version`, its workbook's bytes aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRow {
    pub id: i64,
    pub template_id: i64,
    pub ordinal: i64,
    pub label: Option<String>,
    /// As stored: a status this version does not know is kept, and refuses every act on it.
    pub status: Lenient<TemplateVersionStatus>,
    pub revision: i64,
    pub source_sha256: String,
    pub source_size: i64,
    pub layout: Option<String>,
    pub offers_not_applicable: bool,
    pub item_pairs: Option<String>,
    pub previous_version_id: Option<i64>,
    pub derived_from_version_id: Option<i64>,
    pub draft_authors: String,
    pub imported_at: Instant,
    pub imported_by: String,
    pub published_at: Option<Instant>,
    pub published_by: Option<String>,
    pub retired_at: Option<Instant>,
    pub retired_by: Option<String>,
    pub item_count: i64,
}

impl VersionRow {
    #[must_use]
    pub fn status(&self) -> Option<TemplateVersionStatus> {
        self.status.known()
    }

    /// The draft's authors as stored.
    ///
    /// # Errors
    /// [`Invalid`] for a row that does not read.
    pub fn authors(&self) -> Result<Vec<DraftAuthor>, Invalid> {
        super::stored::read_authors(&self.draft_authors)
    }

    /// The confirmed layout, when there is one.
    ///
    /// # Errors
    /// [`Invalid`] for a row that does not read.
    pub fn read_layout(&self) -> Result<Option<Layout>, Invalid> {
        self.layout
            .as_deref()
            .map(super::stored::read_layout)
            .transpose()
    }
}

/// `t_checklist_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRow {
    pub id: i64,
    pub version_id: i64,
    pub item_key: String,
    pub position: i64,
    pub domain: String,
    pub objective: String,
    pub control: String,
    pub contact: String,
    pub kpi: String,
    pub content_digest: String,
    pub sheet_row: i64,
    pub evidence_kind: String,
    pub evidence_validity_months: Option<i64>,
    pub bound_rule: Option<String>,
}

impl ItemRow {
    /// What the line asks for, a kind this version does not know read as a file — the strictest.
    #[must_use]
    pub fn evidence_kind(&self) -> EvidenceKind {
        EvidenceKind::from_wire(&self.evidence_kind).unwrap_or(EvidenceKind::File)
    }

    /// The stored item as the domain reads it (`ChecklistTemplateService.domain`).
    ///
    /// # Errors
    /// [`Invalid`] for a row the domain refuses — a defect, since the row was written from the domain.
    pub fn item(&self) -> Result<ChecklistItem, Invalid> {
        let key = ItemKey::stored(&self.item_key)
            .ok_or_else(|| Invalid(format!("A stored item key is \"{}\".", self.item_key)))?;
        let evidence = EvidenceRequirement::new(
            EvidenceKind::from_wire(&self.evidence_kind).ok_or_else(|| {
                Invalid(format!(
                    "A stored evidence kind is \"{}\".",
                    self.evidence_kind
                ))
            })?,
            self.evidence_validity_months,
        )?;
        let row = u32::try_from(self.sheet_row).unwrap_or(1).max(1);
        Ok(ChecklistItem {
            key,
            position: u32::try_from(self.position).unwrap_or(1).max(1),
            domain: self.domain.clone(),
            objective: self.objective.clone(),
            control: self.control.clone(),
            contact: self.contact.clone(),
            kpi: self.kpi.clone(),
            row,
            evidence,
            bound_rule: self.bound_rule.clone(),
        })
    }

    /// The bound rule, as its canonical JSON.
    #[must_use]
    pub fn rule_view(&self) -> Option<Value> {
        self.bound_rule
            .as_deref()
            .and_then(|rule| serde_json::from_str(rule).ok())
    }
}

/// `t_checklist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecklistRow {
    pub id: i64,
    pub project_id: i64,
    pub template_version_id: i64,
    pub revision: i64,
    /// Typed where the row is read; a status this version does not know is kept as it was, and is no
    /// status any rule waits for.
    pub status: Lenient<ChecklistStatus>,
    pub edition: i64,
    pub author_id: i64,
    pub author: String,
    pub opened_at: Instant,
    pub opened_by: String,
    pub supersedes_id: Option<i64>,
    pub submitted_at: Option<Instant>,
    pub submitted_by: Option<String>,
    pub submitted_by_id: Option<i64>,
    pub returned_at: Option<Instant>,
    pub returned_by: Option<String>,
    pub return_reason: Option<String>,
    pub signed_off_at: Option<Instant>,
    pub signed_off_by: Option<String>,
    pub signed_off_by_id: Option<i64>,
    pub sign_off_four_eyes: Option<bool>,
    pub superseded_at: Option<Instant>,
    pub superseded_by: Option<String>,
}

impl ChecklistRow {
    /// # Errors
    /// [`Invalid`] for a status this version does not know — a defect.
    pub fn status(&self) -> Result<ChecklistStatus, Invalid> {
        self.status.known().ok_or_else(|| {
            Invalid(format!(
                "A checklist has an unknown status: {}",
                self.status
            ))
        })
    }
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

/// The current answer of each line among `rows`, oldest first: its newest row — unless that row is
/// Vectispire withdrawing its own answer, when the line has none (`ProjectChecklistService.currentOf`).
#[must_use]
pub fn current_answers(rows: &[AnswerRow]) -> BTreeMap<i64, &AnswerRow> {
    let mut current = BTreeMap::new();
    for row in rows {
        if row.withdrawn {
            current.remove(&row.item_id);
        } else {
            current.insert(row.item_id, row);
        }
    }
    current
}

/// `t_checklist_evidence`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRow {
    pub id: i64,
    pub checklist_id: i64,
    pub item_id: i64,
    pub kind: String,
    pub link: Option<String>,
    pub file_id: Option<i64>,
    pub file_name: Option<String>,
    pub media_type: Option<String>,
    pub file_size: Option<i64>,
    pub file_sha256: Option<String>,
    pub performed_on: Instant,
    pub valid_until: Option<Instant>,
    pub added_by: String,
    pub added_by_id: i64,
    pub added_at: Instant,
    pub carried_from_id: Option<i64>,
    pub carried_by_id: Option<i64>,
    pub edition: i64,
    pub withdrawn_by: Option<String>,
    pub withdrawn_by_id: Option<i64>,
    pub withdrawn_at: Option<Instant>,
    pub withdrawn_edition: Option<i64>,
}

impl EvidenceRow {
    #[must_use]
    pub fn facts(&self) -> super::answers::ProofFacts {
        super::answers::ProofFacts {
            kind: ProofKind::from_wire(&self.kind).unwrap_or(ProofKind::Link),
            withdrawn: self.withdrawn_at.is_some(),
            valid_until: self.valid_until.map(day_of),
        }
    }
}

// ------------------------------------------------------------------ template views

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

impl VersionSummary {
    /// `ordinals`: every version of the template by id, which a summary names its predecessor by.
    #[must_use]
    pub fn of(row: &VersionRow, ordinals: &BTreeMap<i64, i64>) -> Self {
        Self {
            id: row.id,
            ordinal: row.ordinal,
            label: row.label.clone(),
            status: row.status.clone(),
            revision: row.revision,
            source_sha256: row.source_sha256.clone(),
            source_size: row.source_size,
            has_layout: row.layout.is_some(),
            offers_not_applicable: row.offers_not_applicable,
            item_count: row.item_count,
            previous_ordinal: row
                .previous_version_id
                .and_then(|id| ordinals.get(&id).copied()),
            derived_from_ordinal: row
                .derived_from_version_id
                .and_then(|id| ordinals.get(&id).copied()),
            draft_authors: row
                .authors()
                .unwrap_or_default()
                .into_iter()
                .map(|a| a.username)
                .collect(),
            imported_at: row.imported_at,
            imported_by: row.imported_by.clone(),
            published_at: row.published_at,
            published_by: row.published_by.clone(),
            retired_at: row.retired_at,
            retired_by: row.retired_by.clone(),
        }
    }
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

impl TemplateView {
    #[must_use]
    pub fn of(template: &TemplateRow, versions: &[VersionRow]) -> Self {
        let ordinals = versions.iter().map(|v| (v.id, v.ordinal)).collect();
        Self {
            id: template.id,
            slug: template.slug.clone(),
            name: template.name.clone(),
            created_at: template.created_at,
            created_by: template.created_by.clone(),
            versions: versions
                .iter()
                .map(|v| VersionSummary::of(v, &ordinals))
                .collect(),
        }
    }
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
    pub evidence_kind: String,
    pub evidence_validity_months: Option<i64>,
    pub bound_rule: Option<Value>,
}

impl From<&ItemRow> for ItemView {
    fn from(row: &ItemRow) -> Self {
        Self {
            id: row.id,
            item_key: row.item_key.clone(),
            position: row.position,
            domain: row.domain.clone(),
            objective: row.objective.clone(),
            control: row.control.clone(),
            contact: row.contact.clone(),
            kpi: row.kpi.clone(),
            content_digest: row.content_digest.clone(),
            sheet_row: row.sheet_row,
            evidence_kind: row.evidence_kind.clone(),
            evidence_validity_months: row.evidence_validity_months,
            bound_rule: row.rule_view(),
        }
    }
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
pub struct ProposedLayout {
    pub sheet: String,
    pub column_header_row: Option<u32>,
    pub first_item_row: Option<u32>,
    pub last_item_row: Option<u32>,
    pub columns: BTreeMap<String, String>,
    pub header: BTreeMap<String, HeaderCellForm>,
    pub answer_values: Vec<String>,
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

// ------------------------------------------------------------------ project checklist views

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

/// A template version as a revision names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRef {
    pub template_slug: String,
    pub template_name: String,
    pub ordinal: i64,
    pub label: Option<String>,
}

impl RevisionSummary {
    #[must_use]
    pub fn of(row: &ChecklistRow, version: &VersionRef, supersedes_revision: Option<i64>) -> Self {
        Self {
            project_id: row.project_id,
            revision: row.revision,
            status: row.status.clone(),
            edition: row.edition,
            template_slug: version.template_slug.clone(),
            template_name: version.template_name.clone(),
            version: version.ordinal,
            version_label: version.label.clone(),
            author: row.author.clone(),
            opened_at: row.opened_at,
            opened_by: row.opened_by.clone(),
            supersedes_revision,
            submitted_at: row.submitted_at,
            submitted_by: row.submitted_by.clone(),
            returned_at: row.returned_at,
            returned_by: row.returned_by.clone(),
            return_reason: row.return_reason.clone(),
            signed_off_at: row.signed_off_at,
            signed_off_by: row.signed_off_by.clone(),
            sign_off_four_eyes: row.sign_off_four_eyes,
            superseded_at: row.superseded_at,
            superseded_by: row.superseded_by.clone(),
        }
    }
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

impl EvidenceView {
    #[must_use]
    pub fn of(row: &EvidenceRow, today: time::Date) -> Self {
        Self {
            id: row.id,
            item_id: row.item_id,
            kind: row.kind.clone(),
            link: row.link.clone(),
            file_name: row.file_name.clone(),
            media_type: row.media_type.clone(),
            file_size: row.file_size,
            file_sha256: row.file_sha256.clone(),
            performed_on: day_of(row.performed_on).to_string(),
            valid_until: row.valid_until.map(|v| day_of(v).to_string()),
            added_by: row.added_by.clone(),
            added_at: row.added_at,
            carried_from_id: row.carried_from_id,
            edition: row.edition,
            withdrawn_by: row.withdrawn_by.clone(),
            withdrawn_at: row.withdrawn_at,
            in_date: row.facts().in_date(today),
        }
    }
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
    pub evidence_kind: String,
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

/// A template's newest revision on a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TemplateLatest {
    pub template_slug: String,
    pub template_name: String,
    pub revision: i64,
    pub edition: i64,
    pub status: String,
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

/// A requirement as a version shows it, for the audit and the screen.
#[must_use]
pub fn requirement_of(row: &ItemRow) -> Option<EvidenceRequirement> {
    EvidenceKind::from_wire(&row.evidence_kind)
        .and_then(|kind| EvidenceRequirement::new(kind, row.evidence_validity_months).ok())
}

// ------------------------------------------------------------------ measurements

/// `t_checklist_measurement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementRow {
    pub id: i64,
    pub checklist_id: i64,
    pub item_id: i64,
    pub purpose: String,
    pub rule_kind: String,
    pub rule_digest: String,
    pub bound_rule: String,
    pub outcome: String,
    pub reason: Option<String>,
    pub as_of: Option<Instant>,
    pub computed_at: Instant,
    pub computed_by: String,
    pub answer_id: Option<i64>,
    pub answer_value: Option<String>,
    pub reconciliation: Option<String>,
    pub evidence_digest: String,
    pub evidence: String,
}

impl MeasurementRow {
    /// The repositories its evidence names — what a reader must still see to be shown it.
    #[must_use]
    pub fn repositories(&self) -> Vec<i64> {
        serde_json::from_str::<Value>(&self.evidence)
            .ok()
            .and_then(|v| v.get("repositories").and_then(Value::as_array).cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.get("repositoryId").and_then(Value::as_i64))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MeasurementView {
    pub id: i64,
    pub item_id: i64,
    pub purpose: String,
    pub rule_kind: String,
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

impl From<&MeasurementRow> for MeasurementView {
    fn from(row: &MeasurementRow) -> Self {
        Self {
            id: row.id,
            item_id: row.item_id,
            purpose: row.purpose.clone(),
            rule_kind: row.rule_kind.clone(),
            rule_digest: row.rule_digest.clone(),
            bound_rule: serde_json::from_str(&row.bound_rule).ok(),
            outcome: row.outcome.clone(),
            reason: row.reason.clone(),
            as_of: row.as_of,
            computed_at: row.computed_at,
            computed_by: row.computed_by.clone(),
            answer_id: row.answer_id,
            answer_value: row.answer_value.clone(),
            reconciliation: row.reconciliation.clone(),
            evidence_digest: row.evidence_digest.clone(),
            evidence: serde_json::from_str(&row.evidence).ok(),
        }
    }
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
