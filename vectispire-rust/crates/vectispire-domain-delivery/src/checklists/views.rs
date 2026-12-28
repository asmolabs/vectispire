//! What the checklist screens read and send: the rows as storage reads them, and the views built from
//! them. Screen routes: camelCase, an instant as an instant, a day as `yyyy-MM-dd`.

use super::Invalid;
use super::answers::{ChecklistStatus, ProofKind, TemplateVersionStatus, day_of};
use super::items::{ChecklistItem, EvidenceKind, EvidenceRequirement, ItemKey};
use super::layout::Layout;
use super::stored::DraftAuthor;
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

pub use vectispire_contracts::checklists::views::AnswerRow;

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

pub use vectispire_contracts::checklists::views::{
    AnswerView, AnswerWordsForm, AnswerWordsView, ChecklistView, EvidenceView, HeaderCellForm,
    ItemPair, ItemView, LayoutForm, LineHistory, LineView, MeasuredLineView, MeasurementView,
    MeasurementsView, OfferedVersion, PairingChange, Preview, PreviewCell, ProjectContext,
    RevisionSummary, TemplateView, Unrenderable, VersionSummary, VersionView,
};

pub use vectispire_contracts::checklists::views::{ProposedLayout, TemplateLatest};

// ------------------------------------------------------------------ project checklist views

/// A template version as a revision names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRef {
    pub template_slug: String,
    pub template_name: String,
    pub ordinal: i64,
    pub label: Option<String>,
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

impl From<&MeasurementRow> for MeasurementView {
    fn from(row: &MeasurementRow) -> Self {
        Self {
            id: row.id,
            item_id: row.item_id,
            purpose: row.purpose.clone(),
            rule_kind: row.rule_kind.as_str().into(),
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

/// What [`EvidenceView`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait EvidenceViewExt: Sized {
    #[must_use]
    fn of(row: &EvidenceRow, today: time::Date) -> Self;
}

impl EvidenceViewExt for EvidenceView {
    fn of(row: &EvidenceRow, today: time::Date) -> Self {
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

/// What [`RevisionSummary`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait RevisionSummaryExt: Sized {
    #[must_use]
    fn of(row: &ChecklistRow, version: &VersionRef, supersedes_revision: Option<i64>) -> Self;
}

impl RevisionSummaryExt for RevisionSummary {
    fn of(row: &ChecklistRow, version: &VersionRef, supersedes_revision: Option<i64>) -> Self {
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
            evidence_kind: row.evidence_kind.as_str().into(),
            evidence_validity_months: row.evidence_validity_months,
            bound_rule: row.rule_view(),
        }
    }
}

/// What [`TemplateView`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait TemplateViewExt: Sized {
    #[must_use]
    fn of(template: &TemplateRow, versions: &[VersionRow]) -> Self;
}

impl TemplateViewExt for TemplateView {
    fn of(template: &TemplateRow, versions: &[VersionRow]) -> Self {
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

/// What [`VersionSummary`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait VersionSummaryExt: Sized {
    /// `ordinals`: every version of the template by id, which a summary names its predecessor by.
    #[must_use]
    fn of(row: &VersionRow, ordinals: &BTreeMap<i64, i64>) -> Self;
}

impl VersionSummaryExt for VersionSummary {
    fn of(row: &VersionRow, ordinals: &BTreeMap<i64, i64>) -> Self {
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
