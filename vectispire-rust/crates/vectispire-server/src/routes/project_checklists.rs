//! `/api/v1/projects/{id}/checklists` — a project's security checklist, answered by people (decision 0032
//! §4, §5, §8): Java's `ProjectChecklistsController` and `ProjectChecklistService`.
//!
//! **The whole project, or nothing.** Every route names a project and refuses it first: a project that
//! does not exist, one the caller sees nothing of and one it sees only part of are all "Project not
//! found." (404, never 403) — the tree's `checklistsVisible`, `Reader::sees_whole_project`. Reading is
//! `Caller<AnyAccount>` (the auditor reads); writing `Caller<Writer>`; signing off is further an
//! approver's (`can_approve_triage`), refused 403 before anything is read.
//!
//! **What a person has read is what is changed.** Every write names the edition its writer read: absent
//! is 400; a line's write is refused when *that line* changed since (`checklist-line-changed`), a
//! transition when *anything* did (`checklist-changed`). Each write is then one conditional statement on
//! the edition this request read, read again and decided again a few times before answering 409.
//!
//! **Measured lines** (§6): a line bound to a rule is measured over exactly the repositories the guard
//! judged the caller by (`crate::checklists::measure`) — for a read of a draft, an answer resting on its
//! measurement, the one-act answer, the submission and the sign-off, each time applied again, since
//! freshness is judged at every step that relies on it. Vectispire answers a draft's measured lines itself
//! after a revision is opened, moved or reopened (`crate::checklists::answer_automatically`).
//! A screen's routes: camelCase, `ListWindow`, a refusal told by its `code`.

use super::accounts::{ListQuery, path_id};
use super::checklist_templates::{corrupt, require_independent, require_renderable};
use crate::auth::{AnyAccount, Caller, Held as _, Requirement, Writer};
use crate::checklists::LineMeasurement;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params, RawBody};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::{
    self, AnswerFacts, ChecklistAnswer, ChecklistStatus, GivenAnswer, LineProblem,
    MeasurementOutcome, MeasurementPurpose, ProofKind, Reconciliation, TemplateVersionStatus,
};
use vectispire_domain::checklists::revision::{self, ATTEMPTS, Author, Carried};
use vectispire_domain::checklists::views::{
    AnswerRow, AnswerView, AnswerWordsView, ChecklistRow, ChecklistView, EvidenceRow, EvidenceView,
    ItemRow, LineHistory, LineView, MeasuredLineView, MeasurementView, MeasurementsView,
    OfferedVersion, ProjectContext, RevisionSummary, VersionRef, VersionRow, current_answers,
};
use vectispire_domain::checklists::{Cause, Conflict, MeasuredLine, Members, Refusal};
use vectispire_domain::digest::sha256_hex;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_storage::checklists::{
    self as store, LineWrite, NewAnswer, NewProof, Opened, Opening, Person, Transition, Written,
};

/// The ceiling on a proof's file: `vectispire.http.max-body.checklist-evidence`, 25 MB.
pub const EVIDENCE_LIMIT: usize = 25 * 1024 * 1024;

/// A project the whole-project guard let through, and the repositories it judged it by.
struct Guarded {
    id: i64,
    name: String,
    repositories: Vec<i64>,
}

async fn guard<R: Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    raw: &str,
) -> ApiResult<Guarded> {
    let id = path_id(raw, "project")?;
    let not_found = || ApiError::not_found(revision::PROJECT_NOT_FOUND);
    let members = vectispire_storage::solutions::project(&state.db, id)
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
    let allowance = caller.allowance(state).await?;
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: caller.credential.restriction() != Visibility::Everything,
    };
    if !reader.sees_whole_project(id, &repositories) {
        return Err(not_found());
    }
    Ok(Guarded {
        id,
        name: members.row.name.clone(),
        repositories,
    })
}

fn revision_of(raw: &str) -> ApiResult<i64> {
    raw.parse::<i32>().map(i64::from).map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid revision: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

async fn require_revision(
    state: &AppState,
    project: &Guarded,
    raw: &str,
) -> ApiResult<ChecklistRow> {
    let number = revision_of(raw)?;
    store::revision(&state.db, project.id, number)
        .await?
        .ok_or_else(|| ApiError::not_found(revision::no_revision(&project.name, number)))
}

async fn require_line(state: &AppState, checklist: &ChecklistRow, raw: &str) -> ApiResult<ItemRow> {
    let id = path_id(raw, "line")?;
    store::item(&state.db, id)
        .await?
        .filter(|item| item.version_id == checklist.template_version_id)
        .ok_or_else(|| ApiError::not_found(revision::no_line(checklist.revision, id)))
}

async fn version_of(state: &AppState, checklist: &ChecklistRow) -> ApiResult<VersionRow> {
    store::version_by_id(&state.db, checklist.template_version_id)
        .await?
        .ok_or_else(|| {
            ApiError::internal(&format!(
                "The version of checklist {} is gone.",
                checklist.id
            ))
        })
}

async fn version_ref(state: &AppState, version: &VersionRow) -> ApiResult<VersionRef> {
    let template = store::template_by_id(&state.db, version.template_id)
        .await?
        .ok_or_else(|| ApiError::internal(&format!("Template {} is gone.", version.template_id)))?;
    Ok(VersionRef {
        template_slug: template.slug,
        template_name: template.name,
        ordinal: version.ordinal,
        label: version.label.clone(),
    })
}

fn words(version: &VersionRow) -> ApiResult<vectispire_domain::checklists::layout::AnswerWords> {
    version
        .read_layout()
        .map_err(|e| corrupt(&e))?
        .map(|layout| layout.answers().clone())
        .ok_or_else(|| ApiError::internal(&"A published version has no layout."))
}

fn person<R: Requirement>(caller: &Caller<R>) -> Person<'_> {
    Person {
        id: caller.account.id,
        name: &caller.account.username,
    }
}

fn resource(project: &Guarded, revision: i64) -> String {
    format!("{}/{revision}", project.id)
}

fn today(state: &AppState) -> time::Date {
    answers::day_of(state.clock.now())
}

/// Every bound line of `items`, measured over the guard's repositories now.
async fn measure(
    state: &AppState,
    project: &Guarded,
    items: &[ItemRow],
) -> ApiResult<Vec<LineMeasurement>> {
    Ok(
        crate::checklists::measure(&state.db, &project.repositories, items, state.clock.now())
            .await?,
    )
}

fn outcomes(measured: &[LineMeasurement]) -> BTreeMap<i64, MeasurementOutcome> {
    measured
        .iter()
        .map(|l| (l.item.id, l.measurement.outcome))
        .collect()
}

fn measured_line(
    line: &LineMeasurement,
    answer: Option<&AnswerRow>,
    submitted: Option<&vectispire_domain::checklists::views::MeasurementRow>,
) -> MeasuredLine {
    MeasuredLine {
        item_id: line.item.id,
        position: u32::try_from(line.item.position).unwrap_or(0),
        answer: answer.map(|a| a.value.clone()),
        outcome: line.measurement.outcome.wire_name().to_owned(),
        reason: line.measurement.reason.map(|r| r.wire_name().to_owned()),
        submitted_outcome: submitted.map(|m| m.outcome.clone()),
        submitted_reason: submitted.and_then(|m| m.reason.clone()),
    }
}

/// "; 3 measured lines: 2 pass, 1 no data" — nothing when no line is measured.
fn tally(measured: &[LineMeasurement]) -> String {
    if measured.is_empty() {
        return String::new();
    }
    let mut counted: BTreeMap<MeasurementOutcome, usize> = BTreeMap::new();
    for line in measured {
        *counted.entry(line.measurement.outcome).or_default() += 1;
    }
    format!(
        "; {} {}{}",
        measured.len(),
        if measured.len() == 1 {
            "measured line: "
        } else {
            "measured lines: "
        },
        counted
            .iter()
            .map(|(o, n)| format!("{n} {}", o.wire_name().replace('_', " ")))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Vectispire's answers right after a revision was opened, moved or reopened: after the opening's own
/// commit and audit entry — a failure here is logged and leaves the lines for the next scan to answer.
async fn answer_after_opening(state: &AppState, project: &Guarded, opened: &ChecklistRow) {
    match crate::checklists::auto_answer_on(&state.db).await {
        Ok(true) => {
            if let Err(failed) = crate::checklists::answer_automatically(
                state,
                (project.id, &project.name),
                &project.repositories,
                opened,
            )
            .await
            {
                tracing::warn!(project = project.id, revision = opened.revision, error = %failed,
                    "a checklist revision was opened; answering its measured lines failed");
            }
        }
        Ok(false) => {}
        Err(failed) => {
            tracing::warn!(error = %failed, "the checklist auto-answer setting could not be read")
        }
    }
}

/// Each line's judgement, as a read, a submission and a sign-off make it, with the outcome of each line
/// measured for it — the one judgement, so that `readyToSubmit` cannot promise what the submission refuses.
fn judged(
    items: &[ItemRow],
    answers_rows: &[AnswerRow],
    evidence: &[EvidenceRow],
    today: time::Date,
    measured: &BTreeMap<i64, MeasurementOutcome>,
) -> Vec<(i64, u32, Vec<LineProblem>)> {
    let current = current_answers(answers_rows);
    items
        .iter()
        .map(|item| {
            let answer = current.get(&item.id).map(|a| AnswerFacts {
                value: ChecklistAnswer::from_wire(&a.value).unwrap_or(ChecklistAnswer::Yes),
                comment: a.comment.as_deref(),
                needs_confirmation: a.needs_confirmation,
            });
            let proofs: Vec<_> = evidence
                .iter()
                .filter(|e| e.item_id == item.id)
                .map(EvidenceRow::facts)
                .collect();
            (
                item.id,
                u32::try_from(item.position).unwrap_or(0),
                answers::problems(
                    item.evidence_kind(),
                    answer,
                    &proofs,
                    today,
                    measured.get(&item.id).copied(),
                ),
            )
        })
        .collect()
}

async fn view(
    state: &AppState,
    project: &Guarded,
    checklist: &ChecklistRow,
) -> ApiResult<ChecklistView> {
    let version = version_of(state, checklist).await?;
    let words = words(&version)?;
    let items = store::items(&state.db, version.id).await?;
    let answers_rows = store::answers(&state.db, checklist.id).await?;
    let evidence = store::evidence(&state.db, checklist.id).await?;
    let today = today(state);
    let draft = checklist.status == ChecklistStatus::Draft.wire_name();
    // A draft's measured lines are measured for the read: their problems are the submission's own.
    let measured = if draft {
        outcomes(&measure(state, project, &items).await?)
    } else {
        BTreeMap::new()
    };
    let current = current_answers(&answers_rows);
    let editions = revision::line_editions(&answers_rows, &evidence);
    let problems: BTreeMap<i64, Vec<LineProblem>> =
        judged(&items, &answers_rows, &evidence, today, &measured)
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
            evidence_kind: item.evidence_kind.clone(),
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
        Some(id) => store::checklist(&state.db, id).await?.map(|c| c.revision),
        None => None,
    };
    Ok(ChecklistView {
        checklist: RevisionSummary::of(checklist, &version_ref(state, &version).await?, supersedes),
        project_name: project.name.clone(),
        offers_not_applicable: words.offers_not_applicable(),
        answer_words: AnswerWordsView {
            yes: words.yes().to_owned(),
            no: words.no().to_owned(),
            not_applicable: words.not_applicable().map(str::to_owned),
        },
        authors: names,
        four_eyes: vectispire_storage::triage::four_eyes(&state.db)
            .await?
            .required,
        ready_to_submit: ready,
        lines,
    })
}

async fn reread(state: &AppState, checklist: &ChecklistRow) -> ApiResult<ChecklistRow> {
    store::checklist(&state.db, checklist.id)
        .await?
        .ok_or_else(|| ApiError::internal(&format!("Checklist {} is gone.", checklist.id)))
}

// ------------------------------------------------------------------ reads

/// `GET /api/v1/projects/{id}/checklists`: the project's revisions, newest first.
pub async fn list(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<String>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RevisionSummary>>> {
    let project = guard(&state, &caller, &raw).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let rows = store::checklists(&state.db, project.id).await?;
    let revisions: BTreeMap<i64, i64> = rows.iter().map(|r| (r.id, r.revision)).collect();
    let page = window.map_or_else(|| rows.clone(), |w| w.cut(&rows));
    let mut refs: BTreeMap<i64, VersionRef> = BTreeMap::new();
    let mut summaries = Vec::with_capacity(page.len());
    for row in &page {
        let version = match refs.get(&row.template_version_id) {
            Some(known) => known.clone(),
            None => {
                let version = version_ref(&state, &version_of(&state, row).await?).await?;
                refs.insert(row.template_version_id, version.clone());
                version
            }
        };
        let supersedes = row.supersedes_id.and_then(|id| revisions.get(&id).copied());
        summaries.push(RevisionSummary::of(row, &version, supersedes));
    }
    Ok(Json(summaries))
}

/// `GET …/checklists/context`: the project's name and its newest revision — what the page shows before a
/// checklist exists, behind the same guard.
pub async fn context(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<String>,
) -> ApiResult<Json<ProjectContext>> {
    let project = guard(&state, &caller, &raw).await?;
    let latest = store::latest(&state.db, project.id).await?;
    Ok(Json(ProjectContext {
        project_id: project.id,
        project_name: project.name,
        latest_revision: latest.as_ref().map(|c| c.revision),
        latest_edition: latest.as_ref().map(|c| c.edition),
    }))
}

/// `GET …/checklists/offered`: the published versions a checklist may be opened on, by slug then number,
/// each one no sign-off could fill in flagged with the trial's reason.
pub async fn offered(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<String>,
) -> ApiResult<Json<Vec<OfferedVersion>>> {
    guard(&state, &caller, &raw).await?;
    let mut offered = Vec::new();
    for template in store::templates(&state.db).await? {
        for version in store::versions(&state.db, template.id).await? {
            if version.status() != Some(TemplateVersionStatus::Published) {
                continue;
            }
            let unrenderable =
                match require_renderable(&state, &template, &version, Cause::VersionUnrenderable)
                    .await
                {
                    Ok(()) => None,
                    Err(refused) => Some(vectispire_domain::checklists::views::Unrenderable {
                        detail: refused.detail.clone(),
                        cells: refused
                            .members
                            .get("cells")
                            .and_then(|c| serde_json::from_value(c.clone()).ok())
                            .unwrap_or_default(),
                    }),
                };
            offered.push(OfferedVersion {
                template_slug: template.slug.clone(),
                template_name: template.name.clone(),
                version: version.ordinal,
                label: version.label.clone(),
                item_count: version.item_count,
                offers_not_applicable: version.offers_not_applicable,
                published_at: version.published_at,
                unrenderable,
            });
        }
    }
    Ok(Json(offered))
}

/// `GET …/checklists/{revision}`: a revision whole.
pub async fn read(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path((raw, number)): Path<(String, String)>,
) -> ApiResult<Json<ChecklistView>> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    Ok(Json(view(&state, &project, &checklist).await?))
}

/// `GET …/checklists/{revision}/items/{item_id}/history`: every answer and proof of one line, oldest first.
pub async fn history(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path((raw, number, item)): Path<(String, String, String)>,
) -> ApiResult<Json<LineHistory>> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let item = require_line(&state, &checklist, &item).await?;
    let today = today(&state);
    Ok(Json(LineHistory {
        project_id: project.id,
        revision: checklist.revision,
        item_id: item.id,
        answers: store::answers(&state.db, checklist.id)
            .await?
            .iter()
            .filter(|a| a.item_id == item.id)
            .map(AnswerView::from)
            .collect(),
        evidence: store::evidence(&state.db, checklist.id)
            .await?
            .iter()
            .filter(|e| e.item_id == item.id)
            .map(|e| EvidenceView::of(e, today))
            .collect(),
    }))
}

/// `GET …/checklists/{revision}/evidence/{evidence_id}/file`: an uploaded proof, withdrawn or not — only
/// ever as a download: an opaque type, an attachment, no sniffing, whatever the uploader declared (an
/// HTML or SVG file served inline would be a script on this origin).
pub async fn download(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path((raw, number, evidence_id)): Path<(String, String, String)>,
) -> ApiResult<Response> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let id = path_id(&evidence_id, "proof")?;
    let proof = store::evidence(&state.db, checklist.id)
        .await?
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(|| ApiError::not_found(revision::no_proof(checklist.revision, id)))?;
    let Some(file_id) = proof.file_id else {
        return Err(ApiError::not_found(format!(
            "Proof {id} is a link, not a file: it has nothing to download."
        )));
    };
    let (_, content) = store::file(&state.db, file_id)
        .await?
        .ok_or_else(|| ApiError::internal(&format!("The file of proof {id} is gone.")))?;
    let name = proof.file_name.unwrap_or_else(|| "proof".to_owned());
    let mut response = (StatusCode::OK, content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = HeaderValue::from_str(&attachment(&name)) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// `attachment; filename="…"; filename*=UTF-8''…` — the ASCII name with anything a header could be
/// split by replaced, and the exact name percent-encoded (RFC 6266).
fn attachment(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

/// `GET …/checklists/{revision}/measurements`: the measured lines beside their answers — what a signed-off
/// or superseded revision stored; a live reading for a draft or a submitted one is refused while the rules
/// are not ported (it has no measured line to show when none is bound).
pub async fn measurements(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path((raw, number)): Path<(String, String)>,
) -> ApiResult<Json<MeasurementsView>> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let status = checklist.status().map_err(|e| corrupt(&e))?;
    let bound: Vec<ItemRow> = store::items(&state.db, checklist.template_version_id)
        .await?
        .into_iter()
        .filter(|i| i.bound_rule.is_some())
        .collect();
    let live = matches!(status, ChecklistStatus::Draft | ChecklistStatus::Submitted);
    let newest = |rows: Vec<vectispire_domain::checklists::views::MeasurementRow>| {
        rows.into_iter()
            .map(|r| (r.item_id, r))
            .collect::<BTreeMap<_, _>>()
    };
    let at_submission = if matches!(
        status,
        ChecklistStatus::Submitted | ChecklistStatus::SignedOff
    ) {
        newest(store::measurements(&state.db, checklist.id, MeasurementPurpose::Submission).await?)
    } else {
        BTreeMap::new()
    };
    let mut stored = BTreeMap::new();
    if !live {
        stored.extend(newest(
            store::measurements(&state.db, checklist.id, MeasurementPurpose::Submission).await?,
        ));
        stored.extend(newest(
            store::measurements(&state.db, checklist.id, MeasurementPurpose::SignOff).await?,
        ));
    }
    // What was stored carries the repositories of its day: one taken out of the project since handed its
    // figures to a reader never shown it. Such a reader is told the revision is absent.
    let allowance = caller.allowance(&state).await?;
    let cited = at_submission
        .values()
        .chain(stored.values())
        .flat_map(|m| m.repositories());
    for repository in cited {
        if !allowance.visibility.permits(ScanTarget::Repository(
            vectispire_domain::target::RepositoryId(repository),
        )) {
            return Err(ApiError::not_found(revision::no_revision(
                &project.name,
                checklist.revision,
            )));
        }
    }
    let answers_rows = store::answers(&state.db, checklist.id).await?;
    let current = current_answers(&answers_rows);
    // A live revision is measured for this read, stored nowhere: each measurement shown as a read's.
    let now = state.clock.now();
    if live {
        for line in measure(&state, &project, &bound).await? {
            let answer = current.get(&line.item.id).copied();
            let value = answer.and_then(|a| ChecklistAnswer::from_wire(&a.value));
            let row = line.stored(
                MeasurementPurpose::Read,
                &caller.account.username,
                answer,
                value,
            );
            stored.insert(
                line.item.id,
                vectispire_domain::checklists::views::MeasurementRow {
                    id: 0,
                    checklist_id: checklist.id,
                    item_id: row.item_id,
                    purpose: row.purpose.wire_name().to_owned(),
                    rule_kind: row.rule_kind,
                    rule_digest: row.rule_digest,
                    bound_rule: row.bound_rule,
                    outcome: row.outcome,
                    reason: row.reason,
                    as_of: row.as_of,
                    computed_at: now,
                    computed_by: row.computed_by,
                    answer_id: row.answer_id,
                    answer_value: row.answer_value,
                    reconciliation: Some(row.reconciliation),
                    evidence_digest: row.evidence_digest,
                    evidence: row.evidence,
                },
            );
        }
    }
    let evidence = store::evidence(&state.db, checklist.id).await?;
    let today = today(&state);
    let lines = bound
        .iter()
        .map(|item| {
            let answer = current.get(&item.id);
            let measurement = stored.get(&item.id);
            let outcome = measurement.and_then(|m| MeasurementOutcome::from_wire(&m.outcome));
            let value = answer.and_then(|a| ChecklistAnswer::from_wire(&a.value));
            MeasuredLineView {
                item_id: item.id,
                position: item.position,
                item_key: item.item_key.clone(),
                rule: item.rule_view(),
                answer: answer.map(|a| a.value.clone()),
                answer_id: answer.map(|a| a.id),
                measurement: measurement.map(MeasurementView::from),
                at_submission: at_submission.get(&item.id).map(MeasurementView::from),
                reconciliation: if measurement.is_none() {
                    Reconciliation::NotMeasuredHere.wire_name().to_owned()
                } else {
                    Reconciliation::of(value, outcome).wire_name().to_owned()
                },
                problems: if live {
                    // The line's own judgement, narrowed to what its measurement adds: the contradiction,
                    // and what missing data asks of a "yes" — its comment and a proof in date.
                    let declared_yes = value == Some(ChecklistAnswer::Yes)
                        && Reconciliation::of(value, outcome)
                            == Reconciliation::DeclaredNotMeasured;
                    let proofs: Vec<_> = evidence
                        .iter()
                        .filter(|e| e.item_id == item.id)
                        .map(EvidenceRow::facts)
                        .collect();
                    let facts = answer.map(|a| AnswerFacts {
                        value: ChecklistAnswer::from_wire(&a.value).unwrap_or(ChecklistAnswer::Yes),
                        comment: a.comment.as_deref(),
                        needs_confirmation: a.needs_confirmation,
                    });
                    answers::problems(item.evidence_kind(), facts, &proofs, today, outcome)
                        .into_iter()
                        .filter(|p| {
                            *p == LineProblem::MeasurementContradicted
                                || (declared_yes && p.asked_where_no_data())
                        })
                        .collect()
                } else {
                    Vec::new()
                },
            }
        })
        .collect();
    let names = vectispire_storage::solutions::project(&state.db, project.id)
        .await?
        .map(|m| {
            m.filed
                .iter()
                .filter_map(|t| match t.target {
                    ScanTarget::Repository(r) if project.repositories.contains(&r.0) => {
                        Some((r.0, t.name.clone()))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Json(MeasurementsView {
        project_id: project.id,
        revision: checklist.revision,
        status: checklist.status.clone(),
        live,
        computed_at: live.then(|| state.clock.now()),
        lines,
        repository_names: names,
    }))
}

// ------------------------------------------------------------------ opening, moving, reopening

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenRequest {
    template: Option<String>,
    version: Option<i64>,
    edition: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EditionRequest {
    edition: Option<i64>,
}

async fn carry_onto(
    state: &AppState,
    previous: &ChecklistRow,
    version: &VersionRow,
) -> ApiResult<Carried> {
    let from = version_of(state, previous).await?;
    let offers = version
        .read_layout()
        .map_err(|e| corrupt(&e))?
        .is_some_and(|l| l.offers_not_applicable());
    revision::carry(
        from.template_id == version.template_id,
        &store::items(&state.db, from.id).await?,
        &store::items(&state.db, version.id).await?,
        offers,
        &store::answers(&state.db, previous.id).await?,
        &store::evidence(&state.db, previous.id).await?,
    )
    .map_err(|e| corrupt(&e))
}

async fn open_revision(
    state: &AppState,
    project: &Guarded,
    version: &VersionRow,
    previous: Option<&ChecklistRow>,
    carried: &Carried,
    who: Person<'_>,
) -> ApiResult<ChecklistRow> {
    let next = previous.map_or(1, |p| p.revision + 1);
    let open = previous.map(|p| (p, p.status().is_ok_and(ChecklistStatus::is_open)));
    let opened = store::open(
        &state.db,
        &Opening {
            project_id: project.id,
            version_id: version.id,
            revision: next,
            previous: open,
            opener: who,
            answers: &carried.answers,
            proofs: &carried.proofs,
            now: state.clock.now(),
        },
    )
    .await?;
    match opened {
        Opened::Revision(id) => store::checklist(&state.db, id)
            .await?
            .ok_or_else(|| ApiError::internal(&format!("Checklist {id} is gone."))),
        Opened::Stale => {
            let latest = store::latest(&state.db, project.id).await?;
            Err(Conflict::new(
                Cause::Changed,
                match latest {
                    Some(l) if l.revision >= next => format!(
                        "Somebody else opened revision {} of this project's checklist meanwhile. Read it again.",
                        l.revision
                    ),
                    _ => format!(
                        "Revision {} changed while this was being done — by somebody else. Read it again.",
                        next - 1
                    ),
                },
            )
            .into())
        }
    }
}

/// `POST /api/v1/projects/{id}/checklists` `{template, version, edition}`: opens the project's checklist on
/// a published version — its first, or the next revision with its answers carried.
pub async fn open(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<String>,
    Body(request): Body<OpenRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let project = guard(&state, &caller, &raw).await?;
    let (Some(slug), Some(ordinal)) = (
        request.template.as_deref().filter(|s| !s.trim().is_empty()),
        request.version,
    ) else {
        return Err(ApiError::bad_request(
            "Name the template (\"template\", its slug) and its version (\"version\", its number) to open the checklist on.",
        ));
    };
    let slug = vectispire_domain::text::java_strip(slug);
    let template = store::template(&state.db, slug).await?.ok_or_else(|| {
        ApiError::not_found(vectispire_domain::checklists::template::no_template(slug))
    })?;
    let version = store::version(&state.db, template.id, ordinal)
        .await?
        .ok_or_else(|| {
            ApiError::not_found(vectispire_domain::checklists::template::no_version(
                &template.slug,
                ordinal,
            ))
        })?;
    if version.status() != Some(TemplateVersionStatus::Published) {
        return Err(Conflict::new(
            Cause::VersionNotPublished,
            format!(
                "Version {ordinal} of \"{}\" is {}: a checklist opens on a published version.",
                template.slug, version.status
            ),
        )
        .into());
    }
    let latest = store::latest(&state.db, project.id).await?;
    match (&latest, request.edition) {
        (None, Some(_)) => {
            return Err(Conflict::new(
                Cause::Changed,
                "The project has no checklist any more: read it again.",
            )
            .into());
        }
        (Some(previous), None) => {
            return Err(Conflict::new(
                Cause::Changed,
                format!(
                    "The project already has a checklist — revision {}, {}, opened since you read it. Read it again; moving it to another version names the edition you read.",
                    previous.revision, previous.status
                ),
            )
            .into());
        }
        (Some(previous), Some(seen)) => {
            revision::require_seen(previous, seen, "moving it to another version")?;
            if previous.template_version_id == version.id {
                return Err(Conflict::new(
                    Cause::SameVersion,
                    format!(
                        "Revision {} is already on version {ordinal} of \"{}\"{}",
                        previous.revision,
                        template.slug,
                        if previous.status == ChecklistStatus::SignedOff.wire_name() {
                            ": reopen it for a new revision on the same version."
                        } else {
                            "."
                        }
                    ),
                )
                .into());
            }
        }
        (None, None) => {}
    }
    require_renderable(&state, &template, &version, Cause::VersionUnrenderable)
        .await
        .map_err(|mut refused| {
            let moving = latest.is_some();
            refused.detail = format!(
                "Version {} of \"{}\" cannot be signed off: no sign-off could fill its workbook in, so a checklist {} it could never be signed. {} A published version's workbook never changes: the template's managers publish a corrected version, and the checklist {}",
                version.ordinal,
                template.slug,
                if moving { "moved to" } else { "opened on" },
                refused.detail,
                if moving { "moves to that one instead." } else { "opens on that one instead." }
            );
            refused
        })?;
    let carried = match &latest {
        Some(previous) => carry_onto(&state, previous, &version).await?,
        None => Carried::default(),
    };
    let opened = open_revision(
        &state,
        &project,
        &version,
        latest.as_ref(),
        &carried,
        person(&caller),
    )
    .await?;
    let (operation, line) = match &latest {
        Some(previous) => (
            AuditOperation::ChecklistMovedToVersion,
            format!(
                "Checklist of project \"{}\": revision {} opened on version {ordinal} of \"{}\", moved from revision {}{}",
                project.name,
                opened.revision,
                template.slug,
                previous.revision,
                carried.describe()
            ),
        ),
        None => (
            AuditOperation::ChecklistOpened,
            format!(
                "Checklist of project \"{}\" opened on version {ordinal} of \"{}\", revision {}.",
                project.name, template.slug, opened.revision
            ),
        ),
    };
    state
        .audit(caller.record(operation, resource(&project, opened.revision), line))
        .await;
    answer_after_opening(&state, &project, &opened).await;
    let opened = reread(&state, &opened).await?;
    Ok((
        StatusCode::CREATED,
        Json(view(&state, &project, &opened).await?),
    ))
}

/// `POST …/checklists/{revision}/reopen` `{edition}`: the next revision of a signed-off one, on the same
/// version, every answer and proof carried as current. The signed revision is never modified.
pub async fn reopen(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number)): Path<(String, String)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let project = guard(&state, &caller, &raw).await?;
    let signed = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    if signed.status != ChecklistStatus::SignedOff.wire_name() {
        return Err(Conflict::new(
            Cause::NotSignedOff,
            format!(
                "Revision {} is {}: only a signed-off revision is reopened.",
                signed.revision, signed.status
            ),
        )
        .into());
    }
    if let Some(latest) = store::latest(&state.db, project.id).await?
        && latest.id != signed.id
    {
        return Err(Conflict::new(
            Cause::NotLatest,
            format!(
                "Revision {} has been followed by revision {}: act on that one.",
                signed.revision, latest.revision
            ),
        )
        .into());
    }
    revision::require_seen(&signed, seen, "reopening it")?;
    let version = version_of(&state, &signed).await?;
    let carried = carry_onto(&state, &signed, &version).await?;
    let opened = open_revision(
        &state,
        &project,
        &version,
        Some(&signed),
        &carried,
        person(&caller),
    )
    .await?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistReopened,
            resource(&project, opened.revision),
            format!(
                "Checklist of project \"{}\": signed-off revision {} reopened as revision {} on the same version{}",
                project.name,
                signed.revision,
                opened.revision,
                carried.describe()
            ),
        ))
        .await;
    answer_after_opening(&state, &project, &opened).await;
    let opened = reread(&state, &opened).await?;
    Ok((
        StatusCode::CREATED,
        Json(view(&state, &project, &opened).await?),
    ))
}

// ------------------------------------------------------------------ a line's writes

/// One write on one line of a draft, if the line is as the person read it — read again and decided again
/// a few times when another write came first. `prepare` decides the write from the revision as it is.
async fn write_line<'a, F>(
    state: &AppState,
    read: &ChecklistRow,
    item_id: i64,
    seen: i64,
    mut prepare: F,
) -> ApiResult<ChecklistRow>
where
    F: FnMut(&[AnswerRow]) -> Result<LineWrite<'a>, Refusal>,
{
    let mut current = read.clone();
    for _ in 0..ATTEMPTS {
        revision::require_status(
            &current,
            ChecklistStatus::Draft,
            Cause::NotDraft,
            "answered and proven",
        )?;
        let answers_rows = store::answers(&state.db, current.id).await?;
        let evidence = store::evidence(&state.db, current.id).await?;
        revision::require_line_seen(
            &current,
            seen,
            revision::line_edition(&answers_rows, &evidence, item_id),
        )?;
        let write = prepare(&answers_rows)?;
        match store::write_line(&state.db, &current, &write, state.clock.now()).await? {
            Written::Done => return reread(state, &current).await,
            Written::AlreadyWithdrawn => {
                if let LineWrite::Withdrawal { evidence_id, .. } = write {
                    return Err(Conflict::new(
                        Cause::EvidenceWithdrawn,
                        format!("Proof {evidence_id} was withdrawn by somebody else meanwhile."),
                    )
                    .into());
                }
            }
            Written::Moved => {}
        }
        current = reread(state, &current).await?;
    }
    Err(Conflict::new(
        Cause::Changed,
        format!(
            "Revision {} is being changed by somebody else right now. Read it again.",
            read.revision
        ),
    )
    .into())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnswerRequest {
    value: Option<String>,
    comment: Option<String>,
    measurement_digest: Option<String>,
    edition: Option<i64>,
}

/// `POST …/checklists/{revision}/items/{item_id}/answers`: a new row of the line's history, the principal
/// its author — resting on the line's measurement when the person names the one they read
/// (`measurementDigest`): applied again now, the answer is refused unless it judged the same evidence.
pub async fn answer(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number, item)): Path<(String, String, String)>,
    Body(request): Body<AnswerRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    let item = require_line(&state, &checklist, &item).await?;
    let version = version_of(&state, &checklist).await?;
    let given = GivenAnswer::new(
        ChecklistAnswer::parse(request.value.as_deref())?,
        request.comment.as_deref(),
        &words(&version)?,
    )?;
    let resting = match request
        .measurement_digest
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        None => None,
        Some(digest) => {
            if item.bound_rule.is_none() {
                return Err(ApiError::bad_request(format!(
                    "Line {} is measured by no rule: an answer cannot rest on a measurement it does not have.",
                    item.position
                )));
            }
            let measured = measure(&state, &project, std::slice::from_ref(&item))
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| ApiError::internal(&"A bound line measured nothing."))?;
            if measured.measurement.evidence_digest() != digest {
                let answers_rows = store::answers(&state.db, checklist.id).await?;
                let current = current_answers(&answers_rows);
                return Err(Conflict::new(
                    Cause::MeasurementChanged,
                    format!(
                        "The measurement of line {} is not the one you read: it is now {}. Read it again.",
                        item.position,
                        measured.measurement.described()
                    ),
                )
                .with(Members::Measured(vec![measured_line(&measured, current.get(&item.id).copied(), None)]))
                .into());
            }
            Some(measured)
        }
    };
    let stored = resting.as_ref().map(|m| {
        m.stored(
            MeasurementPurpose::Answer,
            &caller.account.username,
            None,
            Some(given.value),
        )
    });
    let me = person(&caller);
    let written = write_line(&state, &checklist, item.id, seen, |_| {
        Ok(LineWrite::Answer(NewAnswer {
            item_id: item.id,
            value: given.value.wire_name(),
            comment: given.comment.clone(),
            by: me,
            confirmed_from: None,
            measurement: stored.as_ref(),
        }))
    })
    .await?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistAnswered,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {}, line {} (row {}): answered {}{}{}.",
                project.name,
                checklist.revision,
                item.position,
                item.sheet_row,
                given.value,
                given.comment.as_ref().map_or_else(String::new, |c| format!(
                    ", with a comment of {} characters",
                    c.encode_utf16().count()
                )),
                resting.as_ref().map_or_else(String::new, |m| format!(
                    ", resting on its measurement — {}, evidence sha256 {}",
                    m.measurement.described(),
                    &m.measurement.evidence_digest()[..12]
                ))
            ),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(view(&state, &project, &written).await?),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShownMeasurement {
    item_id: Option<i64>,
    measurement_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AsMeasuredRequest {
    edition: Option<i64>,
    lines: Option<Vec<Option<ShownMeasurement>>>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AsMeasuredView {
    checklist: ChecklistView,
    answered: Vec<serde_json::Value>,
    skipped: Vec<serde_json::Value>,
}

/// `POST …/checklists/{revision}/answers/as-measured` `{edition, lines}`: every measured line the person
/// was shown answered "yes" as measured, in one act — a line only when it is named, still unanswered, and
/// its evidence is still the one read and passes; each other line named with why it was left alone.
#[allow(clippy::too_many_lines)]
pub async fn answer_as_measured(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number)): Path<(String, String)>,
    Body(request): Body<AsMeasuredRequest>,
) -> ApiResult<Json<AsMeasuredView>> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    let lines = store::items(&state.db, checklist.template_version_id).await?;
    let Some(shown) = &request.lines else {
        return Err(ApiError::bad_request(
            "Name the measurements you were shown (\"lines\": each line's itemId and the measurementDigest you read): only those are answered.",
        ));
    };
    let mut read: BTreeMap<i64, String> = BTreeMap::new();
    for element in shown {
        let Some((id, digest)) = element.as_ref().and_then(|e| {
            e.item_id.zip(
                e.measurement_digest
                    .as_deref()
                    .map(str::trim)
                    .filter(|d| !d.is_empty()),
            )
        }) else {
            return Err(ApiError::bad_request(
                "Each shown measurement names its line (\"itemId\") and the digest you read (\"measurementDigest\").",
            ));
        };
        let line = lines
            .iter()
            .find(|l| l.id == id)
            .ok_or_else(|| ApiError::bad_request(format!("This revision has no line {id}.")))?;
        if line.bound_rule.is_none() {
            return Err(ApiError::bad_request(format!(
                "Line {} is measured by no rule: an answer cannot rest on a measurement it does not have.",
                line.position
            )));
        }
        if read.insert(id, digest.to_owned()).is_some() {
            return Err(ApiError::bad_request(format!(
                "Line {} is named twice.",
                line.position
            )));
        }
    }
    revision::require_status(
        &checklist,
        ChecklistStatus::Draft,
        Cause::NotDraft,
        "answered",
    )?;
    revision::require_seen(&checklist, seen, "answering its measured lines")?;
    let words = words(&version_of(&state, &checklist).await?)?;
    let yes = GivenAnswer::new(ChecklistAnswer::Yes, None, &words)?;
    let measured = measure(&state, &project, &lines).await?;
    let answers_rows = store::answers(&state.db, checklist.id).await?;
    let current = current_answers(&answers_rows);
    let mut passing = Vec::new();
    let mut skipped = Vec::new();
    for line in &measured {
        let answer = current.get(&line.item.id);
        let found = &line.measurement;
        let digest = found.evidence_digest();
        let named = read.get(&line.item.id);
        let reason = if answer.is_some() {
            Some("already_answered")
        } else if named.is_some_and(|d| *d != digest) {
            Some("measurement_changed")
        } else {
            match found.outcome {
                MeasurementOutcome::Pass => named.is_none().then_some("not_shown"),
                MeasurementOutcome::Fail => Some("needs_comment"),
                MeasurementOutcome::NoData => Some("no_data"),
            }
        };
        match reason {
            None => passing.push(line),
            Some(reason) => skipped.push(serde_json::json!({
                "itemId": line.item.id,
                "position": line.item.position,
                "reason": reason,
                "outcome": found.outcome.wire_name(),
                "noDataReason": found.reason.map(|r| r.wire_name()),
                "evidenceDigest": digest,
                "answer": answer.map(|a| a.value.clone()),
            })),
        }
    }
    if passing.is_empty() {
        return Ok(Json(AsMeasuredView {
            checklist: view(&state, &project, &checklist).await?,
            answered: Vec::new(),
            skipped,
        }));
    }
    let me = person(&caller);
    let rows: Vec<store::MeasuredAnswer<'_>> = passing
        .iter()
        .map(|line| store::MeasuredAnswer {
            measurement: line.stored(
                MeasurementPurpose::Answer,
                &caller.account.username,
                None,
                Some(yes.value),
            ),
            value: yes.value.wire_name(),
            comment: None,
            withdrawn: false,
            by: Some(me),
        })
        .collect();
    let Some(written) =
        store::answer_measured(&state.db, &checklist, seen, &rows, state.clock.now()).await?
    else {
        return Err(revision::changed_meanwhile(checklist.revision).into());
    };
    let mut answered = Vec::new();
    for (line, (answer_id, measurement_id)) in passing.iter().zip(&written) {
        answered.push(serde_json::json!({
            "itemId": line.item.id,
            "position": line.item.position,
            "value": yes.value.wire_name(),
            "answerId": answer_id,
            "measurementId": measurement_id,
            "evidenceDigest": line.measurement.evidence_digest(),
        }));
        state
            .audit(caller.record(
                AuditOperation::ChecklistAnswered,
                resource(&project, checklist.revision),
                format!(
                    "Checklist of project \"{}\", revision {}, line {} (row {}): answered yes, resting on its measurement — {}, evidence sha256 {}; one of {} measured lines answered as measured in one act.",
                    project.name,
                    checklist.revision,
                    line.item.position,
                    line.item.sheet_row,
                    line.measurement.described(),
                    &line.measurement.evidence_digest()[..12],
                    passing.len()
                ),
            ))
            .await;
    }
    let checklist = reread(&state, &checklist).await?;
    Ok(Json(AsMeasuredView {
        checklist: view(&state, &project, &checklist).await?,
        answered,
        skipped,
    }))
}

/// `POST …/checklists/{revision}/items/{item_id}/confirmation` `{edition}`: an answer carried onto a line
/// that changed, stated to still hold — a new row under the confirmer's name.
pub async fn confirm(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number, item)): Path<(String, String, String)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    let item = require_line(&state, &checklist, &item).await?;
    let words = words(&version_of(&state, &checklist).await?)?;
    let me = person(&caller);
    let mut confirmed: Option<(AnswerRow, GivenAnswer)> = None;
    let written = write_line(&state, &checklist, item.id, seen, |rows| {
        let carried = current_answers(rows)
            .get(&item.id)
            .filter(|a| a.needs_confirmation)
            .map(|a| (*a).clone())
            .ok_or_else(|| {
                Conflict::new(
                    Cause::NothingToConfirm,
                    format!(
                        "Line {} has no carried answer awaiting confirmation.",
                        item.position
                    ),
                )
            })?;
        // Checked again under the new version's words: a "not applicable" it does not offer is answered
        // again, never confirmed into the revision.
        let given = GivenAnswer::new(
            ChecklistAnswer::parse(Some(&carried.value))?,
            carried.comment.as_deref(),
            &words,
        )?;
        let write = LineWrite::Answer(NewAnswer {
            item_id: item.id,
            value: given.value.wire_name(),
            comment: given.comment.clone(),
            by: me,
            confirmed_from: Some(carried.id),
            measurement: None,
        });
        confirmed = Some((carried, given));
        Ok(write)
    })
    .await?;
    let (carried, given) =
        confirmed.ok_or_else(|| ApiError::internal(&"A confirmation wrote nothing."))?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistAnswered,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {}, line {} (row {}): the answer {} carried from {} confirmed.",
                project.name, checklist.revision, item.position, item.sheet_row, given.value, carried.answered_by
            ),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(view(&state, &project, &written).await?),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkRequest {
    link: Option<String>,
    performed_on: Option<String>,
    edition: Option<i64>,
}

/// The proof's dates: the day the work was done, and the last day it holds by the line's validity.
fn dated(
    performed: time::Date,
    item: &ItemRow,
) -> (
    vectispire_domain::instant::Instant,
    Option<vectispire_domain::instant::Instant>,
) {
    (
        answers::start_of(performed),
        answers::valid_until(performed, item.evidence_validity_months).map(answers::start_of),
    )
}

/// `POST …/checklists/{revision}/items/{item_id}/evidence/links` `{link, performedOn, edition}`.
pub async fn attach_link(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number, item)): Path<(String, String, String)>,
    Body(request): Body<LinkRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    let item = require_line(&state, &checklist, &item).await?;
    let link = answers::require_link(request.link.as_deref())?;
    let performed = answers::require_day(request.performed_on.as_deref(), today(&state))?;
    let (performed_on, valid_until) = dated(performed, &item);
    let me = person(&caller);
    let written = write_line(&state, &checklist, item.id, seen, |_| {
        Ok(LineWrite::Proof(NewProof {
            item_id: item.id,
            kind: ProofKind::Link,
            link: Some(link.clone()),
            file: None,
            performed_on,
            valid_until,
            by: me,
        }))
    })
    .await?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistEvidenceAdded,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {}, line {}: a link attached as proof, performed on {performed} — {}",
                project.name,
                checklist.revision,
                item.position,
                vectispire_domain::checklists::text::clip(&link, 200)
            ),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(view(&state, &project, &written).await?),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileQuery {
    name: Option<String>,
    performed_on: Option<String>,
    edition: Option<i64>,
}

/// `POST …/checklists/{revision}/items/{item_id}/evidence/files?name=&performedOn=&edition=`: the file as
/// the raw body, at most 25 MB, stored apart and served back only as a download. Its declared media type
/// is stored and shown, never used to serve it.
pub async fn attach_file(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number, item)): Path<(String, String, String)>,
    Params(query): Params<FileQuery>,
    headers: HeaderMap,
    RawBody(content): RawBody<EVIDENCE_LIMIT>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(query.edition)?;
    let item = require_line(&state, &checklist, &item).await?;
    let name = answers::require_file_name(query.name.as_deref())?;
    let declared = headers
        .get(header::CONTENT_TYPE)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let media_type = answers::optional(
        declared.as_deref(),
        answers::MAX_MEDIA_TYPE,
        "The media type",
    )?
    .unwrap_or_else(|| "application/octet-stream".to_owned());
    let performed = answers::require_day(query.performed_on.as_deref(), today(&state))?;
    if content.is_empty() {
        return Err(ApiError::bad_request(
            "The body is the proof's file, and it is empty.",
        ));
    }
    let sha256 = sha256_hex(&content);
    let (performed_on, valid_until) = dated(performed, &item);
    let me = person(&caller);
    let written = write_line(&state, &checklist, item.id, seen, |_| {
        Ok(LineWrite::Proof(NewProof {
            item_id: item.id,
            kind: ProofKind::File,
            link: None,
            file: Some(store::ProofFile {
                name: name.clone(),
                media_type: media_type.clone(),
                bytes: &content,
                sha256: sha256.clone(),
            }),
            performed_on,
            valid_until,
            by: me,
        }))
    })
    .await?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistEvidenceAdded,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {}, line {}: the file \"{}\" attached as proof, {} bytes, sha256 {sha256}, performed on {performed}.",
                project.name,
                checklist.revision,
                item.position,
                vectispire_domain::checklists::text::clip(&name, 100),
                content.len()
            ),
        ))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(view(&state, &project, &written).await?),
    ))
}

/// `POST …/checklists/{revision}/evidence/{evidence_id}/withdrawal` `{edition}`: a proof withdrawn from a
/// draft's line — the row stays, dated and attributed.
pub async fn withdraw(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number, evidence_id)): Path<(String, String, String)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<Json<ChecklistView>> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    let id = path_id(&evidence_id, "proof")?;
    let proof = store::evidence(&state.db, checklist.id)
        .await?
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(|| ApiError::not_found(revision::no_proof(checklist.revision, id)))?;
    if let Some(at) = proof.withdrawn_at {
        return Err(Conflict::new(
            Cause::EvidenceWithdrawn,
            format!(
                "Proof {id} was withdrawn by {} on {}.",
                proof.withdrawn_by.as_deref().unwrap_or("null"),
                at.java_string()
            ),
        )
        .into());
    }
    let me = person(&caller);
    let written = write_line(&state, &checklist, proof.item_id, seen, |_| {
        Ok(LineWrite::Withdrawal {
            evidence_id: id,
            by: me,
        })
    })
    .await?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistEvidenceWithdrawn,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {}: proof {id} ({}) withdrawn.",
                project.name,
                checklist.revision,
                proof.file_name.as_deref().map_or_else(
                    || "a link".to_owned(),
                    |n| format!(
                        "the file \"{}\"",
                        vectispire_domain::checklists::text::clip(n, 100)
                    )
                )
            ),
        ))
        .await;
    Ok(Json(view(&state, &project, &written).await?))
}

// ------------------------------------------------------------------ submitting, returning, signing off

async fn incomplete_lines(
    state: &AppState,
    checklist: &ChecklistRow,
    measured: &[LineMeasurement],
) -> ApiResult<(Vec<vectispire_domain::checklists::IncompleteLine>, Vec<i64>)> {
    let items = store::items(&state.db, checklist.template_version_id).await?;
    let answers_rows = store::answers(&state.db, checklist.id).await?;
    let evidence = store::evidence(&state.db, checklist.id).await?;
    let judged = judged(
        &items,
        &answers_rows,
        &evidence,
        today(state),
        &outcomes(measured),
    );
    let contradicted = judged
        .iter()
        .filter(|(_, _, problems)| problems.contains(&LineProblem::MeasurementContradicted))
        .map(|(id, _, _)| *id)
        .collect();
    Ok((revision::incomplete_lines(&judged), contradicted))
}

/// `POST …/checklists/{revision}/submission` `{edition}`: for sign-off — refused while a line is
/// unanswered, a negative answer uncommented, a proof missing or out of date, a carried answer awaiting
/// confirmation; the measured lines measured again and a "yes" against a failure refused. The
/// measurements are stored with the submission, each with the answer it was reconciled with.
pub async fn submit(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number)): Path<(String, String)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<Json<ChecklistView>> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Draft,
        Cause::NotDraft,
        "submitted",
    )?;
    revision::require_seen(&checklist, seen, "submitting it")?;
    let items = store::items(&state.db, checklist.template_version_id).await?;
    let measured = measure(&state, &project, &items).await?;
    let (incomplete, contradicted) = incomplete_lines(&state, &checklist, &measured).await?;
    if !incomplete.is_empty() {
        return Err(revision::incomplete(
            format!(
                "Revision {} cannot be submitted: {}.",
                checklist.revision,
                revision::in_words(&incomplete)
            ),
            incomplete,
        )
        .into());
    }
    let answers_rows = store::answers(&state.db, checklist.id).await?;
    let current = current_answers(&answers_rows);
    let contradicted: Vec<MeasuredLine> = measured
        .iter()
        .filter(|l| contradicted.contains(&l.item.id))
        .map(|l| measured_line(l, current.get(&l.item.id).copied(), None))
        .collect();
    if !contradicted.is_empty() {
        let named: Vec<String> = contradicted
            .iter()
            .map(|l| format!("line {}", l.position))
            .collect();
        return Err(Conflict::new(
            Cause::MeasurementContradicted,
            format!(
                "Revision {} cannot be submitted: {} {} answered yes where the measurement fails. Answer no with the reason, or settle the findings by triage.",
                checklist.revision,
                named.join(", "),
                if contradicted.len() == 1 { "is" } else { "are" }
            ),
        )
        .with(Members::Measured(contradicted))
        .into());
    }
    let stored = stored_with_answers(
        &measured,
        MeasurementPurpose::Submission,
        &caller.account.username,
        &answers_rows,
    );
    let done = store::transition(
        &state.db,
        &checklist,
        seen,
        &Transition::Submit {
            by: person(&caller),
        },
        &stored,
        state.clock.now(),
    )
    .await?;
    if !done {
        return Err(revision::changed_meanwhile(checklist.revision).into());
    }
    state
        .audit(caller.record(
            AuditOperation::ChecklistSubmitted,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {} submitted for sign-off at edition {seen}{}.",
                project.name,
                checklist.revision,
                tally(&measured)
            ),
        ))
        .await;
    let checklist = reread(&state, &checklist).await?;
    Ok(Json(view(&state, &project, &checklist).await?))
}

/// The measurements as stored with a submission or a sign-off, each with the line's current answer.
fn stored_with_answers(
    measured: &[LineMeasurement],
    purpose: MeasurementPurpose,
    by: &str,
    answers_rows: &[AnswerRow],
) -> Vec<store::NewMeasurement> {
    let current = current_answers(answers_rows);
    measured
        .iter()
        .map(|line| {
            let answer = current.get(&line.item.id).copied();
            line.stored(
                purpose,
                by,
                answer,
                answer.and_then(|a| ChecklistAnswer::from_wire(&a.value)),
            )
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReturnRequest {
    reason: Option<String>,
    edition: Option<i64>,
}

/// `POST …/checklists/{revision}/return` `{reason, edition}`: a submitted revision back to its authors,
/// with the reason — a draft again.
pub async fn return_to_authors(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number)): Path<(String, String)>,
    Body(request): Body<ReturnRequest>,
) -> ApiResult<Json<ChecklistView>> {
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    let why = answers::optional(request.reason.as_deref(), answers::MAX_REASON, "The reason")?
        .ok_or_else(|| {
            ApiError::bad_request("Say why the checklist is returned: its authors read the reason.")
        })?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Submitted,
        Cause::NotSubmitted,
        "returned",
    )?;
    revision::require_seen(&checklist, seen, "returning it")?;
    let done = store::transition(
        &state.db,
        &checklist,
        seen,
        &Transition::Return {
            by: &caller.account.username,
            reason: &why,
        },
        &[],
        state.clock.now(),
    )
    .await?;
    if !done {
        return Err(revision::changed_meanwhile(checklist.revision).into());
    }
    state
        .audit(caller.record(
            AuditOperation::ChecklistReturned,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {} returned to its authors: {}",
                project.name,
                checklist.revision,
                vectispire_domain::checklists::text::clip(&why, 300)
            ),
        ))
        .await;
    let checklist = reread(&state, &checklist).await?;
    Ok(Json(view(&state, &project, &checklist).await?))
}

/// `POST …/checklists/{revision}/sign-off` `{edition}`: the release attestation — an approver's, with
/// four-eyes not one of the revision's authors. Every refusal Java makes before the document is made here,
/// in Java's order, audited where Java audits it; then the revision is signed off with its document
/// rendered and signed for it, both stored by one transaction (`crate::checklist_document`).
pub async fn sign_off(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, number)): Path<(String, String)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<Json<ChecklistView>> {
    // An approver's decision, like a triage: refused before the project is read, so the answer depends on
    // nothing but the role.
    if !caller.account.role.can_approve_triage() {
        return Err(ApiError::forbidden(
            if caller.account.role.governs_platform() {
                "Signing a checklist off is an approval, and the platform governor takes none: it decides the rules the others act under."
            } else {
                "Signing a checklist off is an approval, which this role may not give."
            },
        ));
    }
    let project = guard(&state, &caller, &raw).await?;
    let checklist = require_revision(&state, &project, &number).await?;
    let seen = revision::require_edition(request.edition)?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Submitted,
        Cause::NotSubmitted,
        "signed off",
    )?;
    revision::require_seen(&checklist, seen, "signing it off")?;
    let four_eyes = vectispire_storage::triage::four_eyes(&state.db).await?;
    let answers_rows = store::answers(&state.db, checklist.id).await?;
    let evidence = store::evidence(&state.db, checklist.id).await?;
    let authors: Vec<Author> = revision::authors_of(&checklist, &answers_rows, &evidence);
    let refused = |sentence: String| {
        caller.record(
            AuditOperation::ChecklistSignOffRefused,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {}: sign-off refused, {sentence}",
                project.name, checklist.revision
            ),
        )
    };
    if four_eyes.required && revision::wrote(caller.account.id, &caller.account.username, &authors)
    {
        state
            .audit(refused(format!(
                "four-eyes is on and the signer is one of its authors ({}).",
                revision::names(&authors)
            )))
            .await;
        return Err(Conflict::new(
            Cause::FourEyes,
            format!(
                "Four-eyes approval: revision {} was written by {}, so it is signed off by somebody else.",
                checklist.revision,
                revision::names(&authors)
            ),
        )
        .into());
    }
    let pairs: Vec<(i64, String)> = authors
        .iter()
        .map(|a| (a.account_id, a.username.clone()))
        .collect();
    if let Err(not_independent) =
        require_independent(&state, &pairs, caller.account.id, four_eyes).await
    {
        state
            .audit(refused(format!(
                "four-eyes is on and the signer and one of its authors ({}) administered one another's account within the independence window.",
                revision::names(&authors)
            )))
            .await;
        return Err(not_independent);
    }
    let items = store::items(&state.db, checklist.template_version_id).await?;
    let measured = measure(&state, &project, &items).await?;
    let (lapsed, _) = incomplete_lines(&state, &checklist, &measured).await?;
    if !lapsed.is_empty() {
        let words = revision::in_words(&lapsed);
        state
            .audit(refused(format!(
                "no longer complete since its submission — {words}"
            )))
            .await;
        return Err(revision::incomplete(
            format!(
                "Revision {} cannot be signed off: {words}. Return it to its authors.",
                checklist.revision
            ),
            lapsed,
        )
        .into());
    }
    // Outcome and reason, not the evidence's digest: a scan run since that finds the same is the same
    // picture; the rule's digest too — a measurement of another rule is another claim.
    let submitted: BTreeMap<i64, vectispire_domain::checklists::views::MeasurementRow> =
        store::measurements(&state.db, checklist.id, MeasurementPurpose::Submission)
            .await?
            .into_iter()
            .map(|m| (m.item_id, m))
            .collect();
    let current = current_answers(&answers_rows);
    let changed: Vec<MeasuredLine> = measured
        .iter()
        .filter(|line| {
            let before = submitted.get(&line.item.id);
            !before.is_some_and(|b| {
                b.outcome == line.measurement.outcome.wire_name()
                    && b.reason.as_deref() == line.measurement.reason.map(|r| r.wire_name())
                    && b.rule_digest == line.rule.digest()
            })
        })
        .map(|line| {
            measured_line(
                line,
                current.get(&line.item.id).copied(),
                submitted.get(&line.item.id),
            )
        })
        .collect();
    if !changed.is_empty() {
        let lines = changed
            .iter()
            .map(|l| {
                format!(
                    "line {} {}, now {}{}",
                    l.position,
                    l.submitted_outcome.as_ref().map_or_else(
                        || "measured nothing at the submission".to_owned(),
                        |o| format!(
                            "was {o}{}",
                            l.submitted_reason
                                .as_ref()
                                .map_or_else(String::new, |r| format!(" ({r})"))
                        )
                    ),
                    l.outcome,
                    l.reason
                        .as_ref()
                        .map_or_else(String::new, |r| format!(" ({r})"))
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        state
            .audit(refused(format!(
                "a measurement changed since the submission — {lines}"
            )))
            .await;
        return Err(Conflict::new(
            Cause::MeasurementChanged,
            format!(
                "Revision {} cannot be signed off: a measurement changed since its submission — {lines}. Return it to its authors.",
                checklist.revision
            ),
        )
        .with(Members::Measured(changed))
        .into());
    }
    // The revision as the transaction will leave it, and its document rendered and signed from that: the
    // sign-off's measurements over the submission's.
    // At the precision the columns keep: the statement signed now states the instant the row will hold.
    let now = state.clock.now().truncated_to_micros();
    let stored = stored_with_answers(
        &measured,
        MeasurementPurpose::SignOff,
        &caller.account.username,
        &answers_rows,
    );
    let mut rendered_with: BTreeMap<i64, vectispire_domain::checklists::statement::Measured> =
        submitted
            .iter()
            .map(|(item, row)| {
                (
                    *item,
                    vectispire_domain::checklists::document::measured(row),
                )
            })
            .collect();
    for m in &stored {
        rendered_with.insert(
            m.item_id,
            crate::checklist_document::measured_of_new(m, now),
        );
    }
    let signed_off = ChecklistRow {
        status: ChecklistStatus::SignedOff.wire_name().to_owned(),
        edition: checklist.edition + 1,
        signed_off_at: Some(now),
        signed_off_by: Some(caller.account.username.clone()),
        signed_off_by_id: Some(caller.account.id),
        sign_off_four_eyes: Some(four_eyes.required),
        ..checklist.clone()
    };
    let document = crate::checklist_document::produce_signed(
        &state,
        crate::checklist_document::Project {
            id: project.id,
            name: &project.name,
            repositories: &project.repositories,
        },
        &signed_off,
        &rendered_with,
    )
    .await?;
    let done = store::transition(
        &state.db,
        &checklist,
        seen,
        &Transition::SignOff {
            by: person(&caller),
            four_eyes: four_eyes.required,
            document: &document.row(project.id),
        },
        &stored,
        now,
    )
    .await?;
    if !done {
        return Err(revision::changed_meanwhile(checklist.revision).into());
    }
    state
        .audit(caller.record(
            AuditOperation::ChecklistSignedOff,
            resource(&project, checklist.revision),
            format!(
                "Checklist of project \"{}\", revision {} signed off, submitted by {}; four-eyes {}{}; signed document SHA-256 {}.",
                project.name,
                checklist.revision,
                checklist.submitted_by.as_deref().unwrap_or("null"),
                if four_eyes.required {
                    format!(
                        "required, and the signer is none of its authors ({})",
                        revision::names(&authors)
                    )
                } else {
                    "not required".to_owned()
                },
                tally(&measured),
                document.sha256
            ),
        ))
        .await;
    let checklist = reread(&state, &checklist).await?;
    Ok(Json(view(&state, &project, &checklist).await?))
}

#[cfg(test)]
mod tests {
    use super::attachment;

    #[test]
    fn a_download_names_its_file_and_nothing_else() {
        assert_eq!(
            attachment("report.pdf"),
            "attachment; filename=\"report.pdf\"; filename*=UTF-8''report.pdf"
        );
        let tricky = attachment("a\"b\r\nX-Injected: 1 é.html");
        assert!(!tricky.contains('\r') && !tricky.contains('\n'));
        assert!(tricky.starts_with("attachment; filename=\"a_b__X-Injected: 1 _.html\""));
        assert!(tricky.ends_with("filename*=UTF-8''a%22b%0D%0AX-Injected%3A%201%20%C3%A9.html"));
    }
}

// ------------------------------------------------------------------ contacts (decision 0044)

/// Whether an account may fill the project's checklist in: a role that causes effects, and the whole
/// project visible to it.
async fn can_fill(
    state: &AppState,
    account: i64,
    role: vectispire_domain::role::Role,
    project: &Guarded,
) -> ApiResult<bool> {
    if !role.can_cause_effects() {
        return Ok(false);
    }
    let allowance = vectispire_storage::visibility::allowance(&state.db, account, role).await?;
    Ok(Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: false,
    }
    .sees_whole_project(project.id, &project.repositories))
}

async fn contacts_view(
    state: &AppState,
    project: &Guarded,
    detailed: bool,
) -> ApiResult<vectispire_domain::checklists::contacts::ContactsView> {
    use vectispire_domain::checklists::contacts::{
        self as profiles, ContactView, ContactsView, Gap,
    };
    let Some(latest) = store::latest(&state.db, project.id).await? else {
        return Ok(ContactsView {
            project_id: project.id,
            revision: None,
            draft: false,
            profiles: Vec::new(),
        });
    };
    let draft = latest.status == ChecklistStatus::Draft.wire_name();
    let lines = store::items(&state.db, latest.template_version_id).await?;
    let answers_rows = store::answers(&state.db, latest.id).await?;
    let current = current_answers(&answers_rows);
    let mut open: BTreeMap<String, usize> = BTreeMap::new();
    if draft {
        for line in &lines {
            if current.get(&line.id).is_some_and(|a| !a.needs_confirmation) {
                continue;
            }
            for profile in profiles::of(&line.contact) {
                *open.entry(profile.key).or_default() += 1;
            }
        }
    }
    let linked: BTreeMap<String, i64> = store::contacts(&state.db, project.id)
        .await?
        .into_iter()
        .collect();
    let mut views = Vec::new();
    for profile in profiles::of_all(lines.iter().map(|l| l.contact.as_str())) {
        let open_lines = open.get(&profile.key).copied().unwrap_or(0);
        let Some(account_id) = linked.get(&profile.key).copied() else {
            views.push(ContactView {
                profile: profile.key,
                label: profile.label,
                open_lines,
                account_id: None,
                account_name: None,
                warning: None,
            });
            continue;
        };
        let account = vectispire_storage::users::find_by_id(&state.db, account_id).await?;
        let gap = match &account {
            None => Some(Gap::AccountGone),
            Some(a) if !a.active => Some(Gap::AccountInactive),
            Some(a) if !can_fill(state, a.id, a.role, project).await? => Some(Gap::CannotFill),
            Some(a) if a.email.as_deref().is_none_or(|e| e.trim().is_empty()) => Some(Gap::NoEmail),
            Some(_) => None,
        };
        views.push(ContactView {
            profile: profile.key,
            label: profile.label,
            open_lines,
            account_id: Some(account_id),
            account_name: account.as_ref().and_then(|a| {
                profiles::display_name(a.display_name.as_deref(), a.email.as_deref())
            }),
            warning: gap.map(|g| {
                if detailed {
                    g.wire_name().to_owned()
                } else {
                    profiles::NOT_REMINDED.to_owned()
                }
            }),
        });
    }
    Ok(ContactsView {
        project_id: project.id,
        revision: Some(latest.revision),
        draft,
        profiles: views,
    })
}

/// `GET …/checklists/contacts`: the profiles the newest revision's lines name, each with the account
/// linked to it and what would keep it from being reminded — in detail to a caller who may relink it.
pub async fn contacts(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<String>,
) -> ApiResult<Json<vectispire_domain::checklists::contacts::ContactsView>> {
    let project = guard(&state, &caller, &raw).await?;
    let detailed = caller.account.role.can_cause_effects();
    Ok(Json(contacts_view(&state, &project, detailed).await?))
}

/// `GET …/checklists/contacts/candidates`: the active accounts that may fill the checklist in.
pub async fn contact_candidates(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<String>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<vectispire_domain::checklists::contacts::Candidate>>> {
    use vectispire_domain::checklists::contacts::{Candidate, display_name};
    let project = guard(&state, &caller, &raw).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let mut every = Vec::new();
    for (account, _) in vectispire_storage::accounts::list(&state.db, state.clock.now()).await? {
        if account.active && can_fill(&state, account.id, account.role, &project).await? {
            every.push(Candidate {
                account_id: account.id,
                name: display_name(account.display_name.as_deref(), account.email.as_deref()),
            });
        }
    }
    Ok(Json(
        window.map_or_else(|| every.clone(), |w| w.cut(&every)),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContactRequest {
    account_id: Option<i64>,
}

/// `PUT …/checklists/contacts/{profile}` `{accountId}`: a profile linked to a candidate account.
pub async fn link_contact(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, profile)): Path<(String, String)>,
    Body(request): Body<ContactRequest>,
) -> ApiResult<Json<vectispire_domain::checklists::contacts::ContactsView>> {
    use vectispire_domain::checklists::contacts as profiles;
    let project = guard(&state, &caller, &raw).await?;
    let key = profiles::key_of(&profile);
    let named = match store::latest(&state.db, project.id).await? {
        Some(latest) => profiles::of_all(
            store::items(&state.db, latest.template_version_id)
                .await?
                .iter()
                .map(|l| l.contact.as_str()),
        )
        .into_iter()
        .find(|p| !key.is_empty() && p.key == key),
        None => None,
    }
    .ok_or_else(|| {
        ApiError::not_found(format!(
            "The checklist of project \"{}\" names no profile \"{}\".",
            project.name,
            vectispire_domain::text::java_strip(&profile)
        ))
    })?;
    let Some(account_id) = request.account_id else {
        return Err(ApiError::bad_request(
            "Name the account to link the profile to: accountId.",
        ));
    };
    // One sentence for an account that does not exist and one that cannot fill the checklist in.
    let account = vectispire_storage::users::find_by_id(&state.db, account_id).await?;
    let fills = match &account {
        Some(a) if a.active => can_fill(&state, a.id, a.role, &project).await?,
        _ => false,
    };
    if !fills {
        return Err(ApiError::bad_request(format!(
            "Account {account_id} cannot be linked: it does not exist, is deactivated, or cannot fill in this project's checklist."
        )));
    }
    let previous = store::link(
        &state.db,
        project.id,
        &named.key,
        account_id,
        &caller.account.username,
        state.clock.now(),
    )
    .await?;
    if previous != Some(account_id) {
        state
            .audit(caller.record(
                AuditOperation::ChecklistContactChanged,
                format!("{}/contacts/{}", project.id, named.key),
                format!(
                    "Checklist profile {} of project \"{}\" linked to account {account_id}{}.",
                    named.label,
                    project.name,
                    previous.map_or_else(String::new, |before| format!(
                        ", in place of account {before}"
                    ))
                ),
            ))
            .await;
    }
    Ok(Json(contacts_view(&state, &project, true).await?))
}

/// `DELETE …/checklists/contacts/{profile}`: the link removed — not refused for a profile the newest
/// version no longer names: its link is the one a screen cannot show, and this is how it goes.
pub async fn unlink_contact(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path((raw, profile)): Path<(String, String)>,
) -> ApiResult<Json<vectispire_domain::checklists::contacts::ContactsView>> {
    let project = guard(&state, &caller, &raw).await?;
    let key = vectispire_domain::checklists::contacts::key_of(&profile);
    if !key.is_empty()
        && let Some(account) = store::unlink(&state.db, project.id, &key).await?
    {
        state
            .audit(caller.record(
                AuditOperation::ChecklistContactChanged,
                format!("{}/contacts/{key}", project.id),
                format!(
                    "Checklist profile {key} of project \"{}\" unlinked from account {account}.",
                    project.name
                ),
            ))
            .await;
    }
    Ok(Json(contacts_view(&state, &project, true).await?))
}
