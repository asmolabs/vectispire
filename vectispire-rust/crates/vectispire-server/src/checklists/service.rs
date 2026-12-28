//! A project's checklist, as the application does it — what the routes of `routes::project_checklists` call.
//!
//! **A handler extracts, calls one function here, and maps its outcome.** Everything between — the reads, the
//! measurements, the conditional writes, the audit entries, the document rendered and signed for a sign-off
//! — is here, behind a [`Context`] (the database, the clock, the audit trail, the key custody, the signing
//! keys) and an [`Actor`](crate::auth::Actor) (who acts, from where). Nothing here knows of a request: a test
//! calls a function with a context and an actor, and reads the outcome or the [`Failure`].
//!
//! **What is decided without reading anything is the domain's** (`vectispire_domain::checklists::decisions`,
//! `revision`, `answers`): who may sign off, which transition a revision allows, which lines a judgement keeps,
//! the sentence of each refusal. What is here is the order of the reads and writes around those decisions —
//! Java's order, refusal by refusal, audited where Java audits.
//!
//! **The whole project, or nothing.** Every function takes a [`Project`] the whole-project guard ([`project`])
//! let through: a project that does not exist, one the caller sees nothing of and one it sees only part of
//! are all "Project not found." (404, never 403).

use vectispire_domain::checklists::views::EvidenceViewExt;
use vectispire_domain::checklists::views::RevisionSummaryExt;
mod checks;
mod contacts;
mod lines;
mod openings;
mod reads;
pub(crate) mod templates;
mod transitions;

pub(crate) use checks::{require_independent, require_renderable, workbook_of};
pub(crate) use contacts::{candidates, contacts, lines_for, link_contact, unlink_contact};
pub(crate) use lines::{
    FileProof, answer, answer_as_measured, attach_file, attach_link, confirm, prepare_file,
    withdraw,
};
pub(crate) use openings::{open, reopen};
pub use reads::list;
pub(crate) use reads::{context, download, history, measurements, offered, read};
pub(crate) use transitions::{return_to_authors, sign_off, submit};

use crate::auth::Actor;
use crate::checklists::LineMeasurement;
use crate::clock::Clock;
use crate::kms::Kms;
use crate::signing::{SigningError, SigningKeys};
use crate::state::AppState;
use std::collections::BTreeMap;
use vectispire_domain::checklists::answers::{
    self, ChecklistStatus, LineProblem, MeasurementOutcome,
};
use vectispire_domain::checklists::decisions;
use vectispire_domain::checklists::layout::AnswerWords;
use vectispire_domain::checklists::render::RenderError;
use vectispire_domain::checklists::revision;
use vectispire_domain::checklists::views::{
    AnswerRow, AnswerView, AnswerWordsView, ChecklistRow, ChecklistView, EvidenceView, ItemRow,
    LineView, MeasurementRow, RevisionSummary, VersionRef, VersionRow, current_answers,
};
use vectispire_domain::checklists::{Conflict, Invalid, MeasuredLine, Refusal};
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::Instant;
use vectispire_storage::audit::{AuditWriter, Record};
use vectispire_storage::checklists::{self as store, Person};
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{Database, StorageError};

/// What the application layer acts through. Cheap to copy: references into the state.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub db: &'a Database,
    pub clock: &'a Clock,
    pub audit: &'a AuditWriter,
    pub keys: &'a Kms,
    pub signing: &'a SigningKeys,
}

impl<'a> From<&'a AppState> for Context<'a> {
    fn from(state: &'a AppState) -> Self {
        Self {
            db: &state.db,
            clock: &state.clock,
            audit: &state.audit,
            keys: &state.keys,
            signing: &state.documents.signing,
        }
    }
}

impl Context<'_> {
    #[must_use]
    pub(crate) fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Today, as a proof's validity is judged.
    #[must_use]
    pub(crate) fn today(&self) -> time::Date {
        answers::day_of(self.now())
    }

    /// Records, never failing the caller — in a task of its own, so a request dropped after its commit still
    /// leaves its entry.
    pub(crate) async fn record(&self, record: Record) {
        self.audit.record(self.db, record, self.now()).await;
    }

    /// The signing door's store: this context's database and keys, now.
    #[must_use]
    pub(crate) fn signing_store(&self) -> crate::signing::Store<'_> {
        crate::signing::Store {
            db: self.db,
            keys: self.keys,
            now: self.now(),
        }
    }
}

/// Why the application layer did not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// Refused for the request or the state it met: 400, 403, 404, 409 or 503, the domain's sentence.
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Signing(#[from] SigningError),
    #[error(transparent)]
    Render(#[from] RenderError),
    /// A stored row this version cannot read, a row gone between two reads: a defect, 500 with its cause in
    /// the log.
    #[error("{0}")]
    Defect(String),
}

impl From<Conflict> for Failure {
    fn from(conflict: Conflict) -> Self {
        Self::Refused(conflict.into())
    }
}

impl From<Invalid> for Failure {
    fn from(invalid: Invalid) -> Self {
        Self::Refused(invalid.into())
    }
}

impl Failure {
    pub(crate) fn defect(cause: impl std::fmt::Display) -> Self {
        Self::Defect(cause.to_string())
    }

    pub(crate) fn not_found(sentence: impl Into<String>) -> Self {
        Self::Refused(Refusal::NotFound(sentence.into()))
    }

    pub(crate) fn invalid(sentence: impl Into<String>) -> Self {
        Self::Refused(Refusal::Invalid(Invalid(sentence.into())))
    }
}

impl From<Failure> for crate::error::ApiError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Refused(refusal) => refusal.into(),
            Failure::Storage(error) => error.into(),
            Failure::Signing(error) => error.into(),
            Failure::Render(error) => error.into(),
            Failure::Defect(cause) => Self::internal(&cause),
        }
    }
}

pub(crate) type Outcome<T> = Result<T, Failure>;

/// A project the whole-project guard let through, and the repositories it judged it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub id: i64,
    pub name: String,
    pub repositories: Vec<i64>,
}

impl Project {
    fn document(&self) -> crate::checklist_document::Project<'_> {
        crate::checklist_document::Project {
            id: self.id,
            name: &self.name,
            repositories: &self.repositories,
        }
    }

    /// The audit entries' resource: `project/revision`.
    fn resource(&self, revision: i64) -> String {
        format!("{}/{revision}", self.id)
    }
}

/// The whole-project guard: the project, when the actor sees every repository filed in it (or was granted the
/// project and is not narrowed by its credential) — "Project not found." otherwise, absent or hidden alike.
///
/// `allowance` is what the request was admitted with (`auth::Scoped`): the guard judges by it and resolves
/// none of its own, so the route's signature is the proof that a visibility stood between the caller and the
/// project (A-6).
///
/// # Errors
/// [`Refusal::NotFound`]; the storage's failure.
pub async fn project(
    ctx: &Context<'_>,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
) -> Outcome<Project> {
    let not_found = || Failure::not_found(revision::PROJECT_NOT_FOUND);
    let members = vectispire_storage::solutions::project(ctx.db, id)
        .await?
        .ok_or_else(not_found)?;
    let repositories: Vec<i64> = members
        .filed
        .iter()
        .filter_map(|t| match t.target {
            ScanTarget::Repository(r) => Some(r.0),
            ScanTarget::Container(_) => None,
        })
        .collect();
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: actor.narrowed_by_credential(),
    };
    if !reader.sees_whole_project(id, &repositories) {
        return Err(not_found());
    }
    Ok(Project {
        id,
        name: members.row.name.clone(),
        repositories,
    })
}

// ------------------------------------------------------------------------------------------ shared reads

/// The revision a path names, parsed after the guard as Java's order has it.
async fn require_revision(
    ctx: &Context<'_>,
    project: &Project,
    raw: &str,
) -> Outcome<ChecklistRow> {
    let number = decisions::revision_number(raw)?;
    store::revision(ctx.db, project.id, number)
        .await?
        .ok_or_else(|| Failure::not_found(revision::no_revision(&project.name, number)))
}

async fn require_line(ctx: &Context<'_>, checklist: &ChecklistRow, raw: &str) -> Outcome<ItemRow> {
    let id = decisions::path_id(raw, "line")?;
    store::item(ctx.db, id)
        .await?
        .filter(|item| item.version_id == checklist.template_version_id)
        .ok_or_else(|| Failure::not_found(revision::no_line(checklist.revision, id)))
}

async fn version_of(ctx: &Context<'_>, checklist: &ChecklistRow) -> Outcome<VersionRow> {
    store::version_by_id(ctx.db, checklist.template_version_id)
        .await?
        .ok_or_else(|| {
            Failure::Defect(format!(
                "The version of checklist {} is gone.",
                checklist.id
            ))
        })
}

async fn version_ref(ctx: &Context<'_>, version: &VersionRow) -> Outcome<VersionRef> {
    let template = store::template_by_id(ctx.db, version.template_id)
        .await?
        .ok_or_else(|| Failure::Defect(format!("Template {} is gone.", version.template_id)))?;
    Ok(VersionRef {
        template_slug: template.slug,
        template_name: template.name,
        ordinal: version.ordinal,
        label: version.label.clone(),
    })
}

fn words(version: &VersionRow) -> Outcome<AnswerWords> {
    version
        .read_layout()
        .map_err(Failure::defect)?
        .map(|layout| layout.answers().clone())
        .ok_or_else(|| Failure::defect("A published version has no layout."))
}

fn person(actor: &Actor) -> Person<'_> {
    Person {
        id: actor.id,
        name: &actor.username,
    }
}

async fn reread(ctx: &Context<'_>, checklist: &ChecklistRow) -> Outcome<ChecklistRow> {
    store::checklist(ctx.db, checklist.id)
        .await?
        .ok_or_else(|| Failure::Defect(format!("Checklist {} is gone.", checklist.id)))
}

/// Every bound line of `items`, measured over the guard's repositories now.
async fn measure(
    ctx: &Context<'_>,
    project: &Project,
    items: &[ItemRow],
) -> Outcome<Vec<LineMeasurement>> {
    Ok(crate::checklists::measure(ctx.db, &project.repositories, items, ctx.now()).await?)
}

fn outcomes(measured: &[LineMeasurement]) -> BTreeMap<i64, MeasurementOutcome> {
    measured
        .iter()
        .map(|l| (l.item.id, l.measurement.outcome))
        .collect()
}

fn tally(measured: &[LineMeasurement]) -> String {
    decisions::tally(
        &measured
            .iter()
            .map(|l| l.measurement.outcome)
            .collect::<Vec<_>>(),
    )
}

fn measured_line(
    line: &LineMeasurement,
    answer: Option<&AnswerRow>,
    submitted: Option<&MeasurementRow>,
) -> MeasuredLine {
    MeasuredLine {
        item_id: line.item.id,
        position: u32::try_from(line.item.position).unwrap_or(0),
        answer: answer.map(|a| a.value.to_string()),
        outcome: line.measurement.outcome.wire_name().to_owned(),
        reason: line.measurement.reason.map(|r| r.wire_name().to_owned()),
        submitted_outcome: submitted.map(|m| m.outcome.clone()),
        submitted_reason: submitted.and_then(|m| m.reason.clone()),
    }
}

/// A revision whole, as the page shows it — a draft's measured lines measured for the read: their problems
/// are the submission's own.
pub(crate) async fn view(
    ctx: &Context<'_>,
    project: &Project,
    checklist: &ChecklistRow,
) -> Outcome<ChecklistView> {
    let version = version_of(ctx, checklist).await?;
    let words = words(&version)?;
    let items = store::items(ctx.db, version.id).await?;
    let answers_rows = store::answers(ctx.db, checklist.id).await?;
    let evidence = store::evidence(ctx.db, checklist.id).await?;
    let today = ctx.today();
    let draft = checklist.status.is(ChecklistStatus::Draft);
    let measured = if draft {
        outcomes(&measure(ctx, project, &items).await?)
    } else {
        BTreeMap::new()
    };
    let current = current_answers(&answers_rows);
    let editions = revision::line_editions(&answers_rows, &evidence);
    let problems: BTreeMap<i64, Vec<LineProblem>> =
        decisions::judged(&items, &answers_rows, &evidence, today, &measured)
            .into_iter()
            .map(|(id, _, p)| (id, p))
            .collect();
    let lines: Vec<LineView> = items
        .iter()
        .map(|item| LineView {
            item_id: item.id,
            item_key: item.item_key.clone(),
            position: item.position,
            domain: item.domain.clone(),
            objective: item.objective.clone(),
            control: item.control.clone(),
            contact: item.contact.clone(),
            kpi: item.kpi.clone(),
            evidence_kind: item.evidence_kind.clone().into(),
            evidence_validity_months: item.evidence_validity_months,
            rule: item.rule_view(),
            answer: current.get(&item.id).map(|a| AnswerView::from(*a)),
            evidence: evidence
                .iter()
                .filter(|e| e.item_id == item.id)
                .map(|e| EvidenceView::of(e, today))
                .collect(),
            edition: editions.get(&item.id).copied().unwrap_or(0),
            problems: problems.get(&item.id).cloned().unwrap_or_default(),
            profiles: vectispire_domain::checklists::contacts::keys_of(&item.contact),
        })
        .collect();
    let ready = draft && lines.iter().all(|l| l.problems.is_empty());
    let authors = revision::authors_of(checklist, &answers_rows, &evidence);
    let mut names: Vec<String> = Vec::new();
    for author in &authors {
        if !names.contains(&author.username) {
            names.push(author.username.clone());
        }
    }
    let supersedes = match checklist.supersedes_id {
        Some(id) => store::checklist(ctx.db, id).await?.map(|c| c.revision),
        None => None,
    };
    Ok(ChecklistView {
        checklist: RevisionSummary::of(checklist, &version_ref(ctx, &version).await?, supersedes),
        project_name: project.name.clone(),
        offers_not_applicable: words.offers_not_applicable(),
        answer_words: AnswerWordsView {
            yes: words.yes().to_owned(),
            no: words.no().to_owned(),
            not_applicable: words.not_applicable().map(str::to_owned),
        },
        authors: names,
        four_eyes: vectispire_storage::triage::four_eyes(ctx.db)
            .await?
            .required,
        ready_to_submit: ready,
        lines,
    })
}

/// The revision read again and shown: what every write answers with.
async fn view_again(
    ctx: &Context<'_>,
    project: &Project,
    checklist: &ChecklistRow,
) -> Outcome<ChecklistView> {
    let checklist = reread(ctx, checklist).await?;
    view(ctx, project, &checklist).await
}
