//! A revision's document — Java's `ChecklistDocumentService`, its pure part: the statement built from the
//! rows, the measurements a closed revision is rendered with, the repositories they carry (decision 0042),
//! the package's names. The server reads the rows, renders ([`super::render`]) and signs.

use super::answers::{ChecklistAnswer, MeasurementOutcome, Reconciliation, day_of};
use super::layout::AnswerWords;
use super::statement::{self, Act, Answer, Line, Measured, Proof, Statement};
use super::views::{
    AnswerRow, ChecklistRow, EvidenceRow, ItemRow, MeasurementRow, TemplateRow, VersionRow,
};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::instant::Instant;

pub const WORKBOOK: &str = "checklist.xlsx";
pub const STATEMENT: &str = "checklist.json";
pub const SIGNATURE: &str = ".sig";
pub const WORKBOOK_SIGNATURE: &str = "checklist.xlsx.sig";
pub const STATEMENT_SIGNATURE: &str = "checklist.json.sig";
/// Schema named in a checklist revision bundle's `manifest.json` so `vectispire-verify` tells it from
/// the compliance evidence bundle and the suggestion export.
pub const BUNDLE_SCHEMA: &str = "vectispire-checklist-bundle/1";
/// Schema named in a checklist suggestion export's `manifest.json`.
pub const SUGGESTIONS_SCHEMA: &str = "vectispire-checklist-suggestions/1";
/// Column `t_checklist_document.product_version`.
pub const MAX_PRODUCT_VERSION: usize = 100;

/// The package's name: `checklist-project-7-revision-3.zip`.
#[must_use]
pub fn file_name(project_id: i64, revision: i64) -> String {
    format!("checklist-project-{project_id}-revision-{revision}.zip")
}

/// Absent and hidden in the same words: a revision the reader may not read is one the project does not have.
#[must_use]
pub fn absent(project_name: &str, revision: i64) -> String {
    format!("Project \"{project_name}\" has no checklist revision {revision}.")
}

/// What a statement is built from.
#[derive(Debug, Clone, Copy)]
pub struct Rows<'a> {
    pub project_id: i64,
    pub project_name: &'a str,
    pub checklist: &'a ChecklistRow,
    pub version: &'a VersionRow,
    pub template: &'a TemplateRow,
    pub words: &'a AnswerWords,
    pub items: &'a [ItemRow],
    pub answers: &'a [AnswerRow],
    pub evidence: &'a [EvidenceRow],
    pub measured: &'a BTreeMap<i64, Measured>,
    /// By answer id: the answers written from a model's suggestion.
    pub suggested: &'a BTreeMap<i64, statement::Suggested>,
    pub signed: bool,
    pub product_version: Option<&'a str>,
    pub now: Instant,
}

/// The statement of one revision: what the workbook receives, and `checklist.json`.
#[must_use]
pub fn statement(rows: &Rows<'_>) -> Statement {
    let checklist = rows.checklist;
    let lines = rows
        .items
        .iter()
        .map(|item| {
            let mut given: Vec<&AnswerRow> = rows
                .answers
                .iter()
                .filter(|a| a.item_id == item.id)
                .collect();
            given.sort_by_key(|a| a.id);
            let history: Vec<Answer> = given
                .iter()
                .map(|row| answer(row, rows.words, rows.suggested))
                .collect();
            let current = history.last().filter(|a| !a.withdrawn).cloned();
            let measurement = rows.measured.get(&item.id).cloned();
            let reconciliation = match &measurement {
                None => Reconciliation::NotMeasuredHere,
                Some(m) => Reconciliation::of(
                    current
                        .as_ref()
                        .and_then(|a| ChecklistAnswer::parse(Some(&a.value)).ok()),
                    MeasurementOutcome::from_wire(&m.outcome),
                ),
            };
            let mut proofs: Vec<&EvidenceRow> = rows
                .evidence
                .iter()
                .filter(|e| e.item_id == item.id)
                .collect();
            proofs.sort_by_key(|e| e.id);
            Line {
                item_id: item.id,
                key: item.item_key.clone(),
                position: i32::try_from(item.position).unwrap_or(i32::MAX),
                row: i32::try_from(item.sheet_row).unwrap_or(i32::MAX),
                domain: Some(item.domain.clone()),
                objective: Some(item.objective.clone()),
                control: Some(item.control.clone()),
                contact: Some(item.contact.clone()),
                kpi: Some(item.kpi.clone()),
                content_digest: Some(item.content_digest.clone()),
                evidence_required: Some(item.evidence_kind.clone()),
                evidence_validity_months: item
                    .evidence_validity_months
                    .and_then(|m| i32::try_from(m).ok()),
                answer: current,
                history,
                measurement,
                reconciliation: Some(reconciliation.wire_name().to_owned()),
                evidence: proofs.into_iter().map(proof).collect(),
            }
        })
        .collect();
    // A returned revision was submitted once and is not any more: its submission is named while it stands.
    let submission_stands = checklist.submitted_at.is_some_and(|submitted| {
        checklist
            .returned_at
            .is_none_or(|returned| submitted > returned)
    });
    Statement {
        form: statement::FORM,
        status: checklist.status.to_string(),
        signed: rows.signed,
        project: statement::Project {
            id: rows.project_id,
            name: rows.project_name.to_owned(),
        },
        revision: i32::try_from(checklist.revision).unwrap_or(i32::MAX),
        template: statement::Template {
            slug: rows.template.slug.clone(),
            name: rows.template.name.clone(),
            version: i32::try_from(rows.version.ordinal).unwrap_or(i32::MAX),
            label: rows.version.label.clone(),
            source_sha256: rows.version.source_sha256.clone(),
        },
        header: statement::Header {
            product: Some(rows.project_name.to_owned()),
            author: Some(checklist.author.clone()),
            date: checklist.signed_off_at,
        },
        opened: Some(Act {
            by: Some(checklist.opened_by.clone()),
            at: Some(checklist.opened_at),
        }),
        submitted: submission_stands.then(|| Act {
            by: checklist.submitted_by.clone(),
            at: checklist.submitted_at,
        }),
        signed_off: checklist.signed_off_at.map(|at| Act {
            by: checklist.signed_off_by.clone(),
            at: Some(at),
        }),
        four_eyes_required: checklist.sign_off_four_eyes,
        product_version: rows.product_version.map(str::to_owned),
        produced_at: rows.now,
        lines,
    }
}

fn answer(
    row: &AnswerRow,
    words: &AnswerWords,
    suggested: &BTreeMap<i64, statement::Suggested>,
) -> Answer {
    Answer {
        id: row.id,
        value: row.value.to_string(),
        word: ChecklistAnswer::parse(Some(row.value.as_str()))
            .ok()
            .map(|given| words.written(given).to_owned()),
        comment: row.comment.clone(),
        answered_by: Some(row.answered_by.clone()),
        answered_by_kind: Some(row.answered_by_kind.to_string()),
        answered_at: Some(row.answered_at),
        carried_from: row.carried_from_id,
        carried_by: row.carried_by.clone(),
        carried_at: row.carried_at,
        needs_confirmation: row.needs_confirmation,
        withdrawn: row.withdrawn,
        suggested: suggested.get(&row.id).cloned(),
    }
}

fn day(instant: Instant) -> String {
    let d = day_of(instant);
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

fn proof(row: &EvidenceRow) -> Proof {
    Proof {
        id: row.id,
        kind: row.kind.clone(),
        link: row.link.clone(),
        file_name: row.file_name.clone(),
        media_type: row.media_type.clone(),
        size: row.file_size,
        sha256: row.file_sha256.clone(),
        performed_on: Some(day(row.performed_on)),
        valid_until: row.valid_until.map(day),
        added_by: Some(row.added_by.clone()),
        added_at: Some(row.added_at),
        withdrawn_by: row.withdrawn_by.clone(),
        withdrawn_at: row.withdrawn_at,
    }
}

/// The measurement a closed revision is rendered with, per line: its submission's, replaced by the
/// sign-off's where there is one — what a signed package was rendered from, and what its readers are judged by.
#[must_use]
pub fn closed_measurements<'a>(
    submission: &'a [MeasurementRow],
    sign_off: &'a [MeasurementRow],
) -> BTreeMap<i64, &'a MeasurementRow> {
    let mut stored = BTreeMap::new();
    for row in submission.iter().chain(sign_off) {
        stored.insert(row.item_id, row);
    }
    stored
}

/// A stored measurement as the statement carries it.
#[must_use]
pub fn measured(row: &MeasurementRow) -> Measured {
    Measured {
        purpose: row.purpose.clone(),
        rule_kind: row.rule_kind.clone(),
        rule_digest: row.rule_digest.clone(),
        rule: row.bound_rule.clone(),
        outcome: row.outcome.clone(),
        reason: row.reason.clone(),
        as_of: row.as_of,
        computed_at: Some(row.computed_at),
        summary: stored_summary(&row.evidence),
        evidence_digest: Some(row.evidence_digest.clone()),
        evidence: Some(row.evidence.clone()),
    }
}

/// `Measurement.read(evidence).summary()`.
#[must_use]
pub fn stored_summary(evidence: &str) -> Option<String> {
    let node: serde_json::Value = serde_json::from_str(evidence).ok()?;
    node.get("summary")?.as_str().map(str::to_owned)
}

/// Every repository the rows' evidence names — `CarriedRepositories.of`; `None` when one of them cannot be
/// read back, which is not "no repository" (decision 0007).
#[must_use]
pub fn carried<'a>(rows: impl IntoIterator<Item = &'a MeasurementRow>) -> Option<BTreeSet<i64>> {
    let mut repositories = BTreeSet::new();
    for row in rows {
        let node: serde_json::Value = serde_json::from_str(&row.evidence).ok()?;
        for repository in node.get("repositories")?.as_array()? {
            repositories.insert(repository.get("repositoryId")?.as_i64()?);
        }
    }
    Some(repositories)
}

/// `CarriedRepositories.seenBy`: the reader sees each repository carried — or, when that cannot be told,
/// sees everything through a credential that narrows nothing.
#[must_use]
pub fn seen_by(
    carried: Option<&BTreeSet<i64>>,
    visibility: &crate::visibility::Visibility,
    narrowed_by_credential: bool,
) -> bool {
    use crate::target::ScanTarget;
    use vectispire_kernel::ids::RepositoryId;
    match carried {
        None => *visibility == crate::visibility::Visibility::Everything && !narrowed_by_credential,
        Some(ids) => ids
            .iter()
            .all(|id| visibility.permits(ScanTarget::Repository(RepositoryId(*id)))),
    }
}
