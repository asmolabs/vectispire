//! What a project's checklist shows: its revisions, a revision whole, a line's history, a proof's file, the
//! measured lines.

use super::{
    Context, Failure, Outcome, Project, checks, measure, require_line, require_revision, view,
};
use crate::auth::Actor;
use std::collections::BTreeMap;
use vectispire_domain::checklists::answers::{
    self, AnswerFacts, ChecklistAnswer, ChecklistStatus, LineProblem, MeasurementOutcome,
    MeasurementPurpose, Reconciliation,
};
use vectispire_domain::checklists::views::EvidenceViewExt;
use vectispire_domain::checklists::views::RevisionSummaryExt;
use vectispire_domain::checklists::views::{
    AnswerView, ChecklistView, EvidenceRow, EvidenceView, ItemRow, LineHistory, MeasuredLineView,
    MeasurementRow, MeasurementView, MeasurementsView, OfferedVersion, ProjectContext,
    RevisionSummary, TemplateLatest, Unrenderable, VersionRef, current_answers,
};
use vectispire_domain::checklists::{Cause, Members, decisions, revision};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::checklists as store;
use vectispire_storage::visibility::Allowance;

/// A page of the project's revisions, newest first: the page cut by the statement, the versions and the
/// revisions they superseded read for the page in a few statements — not two per revision.
///
/// # Errors
/// The storage's failure; a defect when a revision's version is gone.
pub async fn list(
    ctx: &Context<'_>,
    project: &Project,
    window: Option<ListWindow>,
) -> Outcome<Vec<RevisionSummary>> {
    let page = store::checklists_page(ctx.db, project.id, window).await?;
    let mut version_ids: Vec<i64> = page.iter().map(|r| r.template_version_id).collect();
    version_ids.sort_unstable();
    version_ids.dedup();
    let versions = store::versions_with_templates(ctx.db, &version_ids).await?;
    let mut superseded: BTreeMap<i64, i64> = page.iter().map(|r| (r.id, r.revision)).collect();
    let elsewhere: Vec<i64> = page
        .iter()
        .filter_map(|r| r.supersedes_id)
        .filter(|id| !superseded.contains_key(id))
        .collect();
    superseded.extend(store::revision_numbers(ctx.db, &elsewhere).await?);
    page.iter()
        .map(|row| {
            let (version, template) = versions.get(&row.template_version_id).ok_or_else(|| {
                Failure::Defect(format!("The version of checklist {} is gone.", row.id))
            })?;
            let reference = VersionRef {
                template_slug: template.slug.clone(),
                template_name: template.name.clone(),
                ordinal: version.ordinal,
                label: version.label.clone(),
            };
            let supersedes = row
                .supersedes_id
                .and_then(|id| superseded.get(&id).copied());
            Ok(RevisionSummary::of(row, &reference, supersedes))
        })
        .collect()
}

/// The project's name and its newest revision — what the page shows before a checklist exists.
///
/// # Errors
/// The storage's failure.
pub(crate) async fn context(
    ctx: &Context<'_>,
    project: Project,
    template: Option<&str>,
) -> Outcome<ProjectContext> {
    let mut templates = Vec::new();
    for id in store::templates_of_project(ctx.db, project.id).await? {
        let (Some(row), Some(latest)) = (
            store::template_by_id(ctx.db, id).await?,
            store::latest_of_template(ctx.db, project.id, id).await?,
        ) else {
            continue;
        };
        templates.push(TemplateLatest {
            template_slug: row.slug,
            template_name: row.name,
            revision: latest.revision,
            edition: latest.edition,
            status: latest.status.as_str().into(),
        });
    }
    // Named, the template's own newest revision (decision 0051 §2); omitted, the project's newest — what a
    // client written before several templates could be open reads, unchanged while the project has one.
    let latest = match template
        .map(vectispire_kernel::text::java_strip)
        .filter(|s| !s.is_empty())
    {
        Some(slug) => {
            let row = store::template(ctx.db, slug).await?.ok_or_else(|| {
                Failure::not_found(vectispire_domain::checklists::template::no_template(slug))
            })?;
            store::latest_of_template(ctx.db, project.id, row.id).await?
        }
        None => store::latest(ctx.db, project.id).await?,
    };
    Ok(ProjectContext {
        project_id: project.id,
        project_name: project.name,
        latest_revision: latest.as_ref().map(|c| c.revision),
        latest_edition: latest.as_ref().map(|c| c.edition),
        templates,
    })
}

/// The published versions a checklist may be opened on, by slug then number, each one no sign-off could fill
/// in flagged with the trial's reason — the versions read in one statement, not one per template.
///
/// # Errors
/// The storage's failure; a defect when a version's layout or workbook no longer reads.
pub(crate) async fn offered(ctx: &Context<'_>, only: Option<&str>) -> Outcome<Vec<OfferedVersion>> {
    let only = only
        .map(vectispire_kernel::text::java_strip)
        .filter(|s| !s.is_empty());
    let mut published: BTreeMap<i64, Vec<_>> = BTreeMap::new();
    for version in store::published_versions(ctx.db).await? {
        published
            .entry(version.template_id)
            .or_default()
            .push(version);
    }
    let mut offered = Vec::new();
    for template in store::templates(ctx.db).await? {
        if only.is_some_and(|slug| slug != template.slug) {
            continue;
        }
        for version in published.remove(&template.id).unwrap_or_default() {
            let unrenderable =
                checks::unrenderable(ctx, &template, &version, Cause::VersionUnrenderable)
                    .await?
                    .map(|refused| Unrenderable {
                        detail: refused.detail,
                        cells: match refused.members {
                            Members::Cells(cells) => cells,
                            _ => Vec::new(),
                        },
                    });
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
    Ok(offered)
}

/// A revision whole.
///
/// # Errors
/// "no revision" (404), a revision number that is not one (400); the storage's failure.
pub(crate) async fn read(
    ctx: &Context<'_>,
    project: &Project,
    number: &str,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    view(ctx, project, &checklist).await
}

/// Every answer and proof of one line, oldest first.
///
/// # Errors
/// As [`read`]; "no line" (404).
pub(crate) async fn history(
    ctx: &Context<'_>,
    project: &Project,
    number: &str,
    line: &str,
) -> Outcome<LineHistory> {
    let checklist = require_revision(ctx, project, number).await?;
    let item = require_line(ctx, &checklist, line).await?;
    let today = ctx.today();
    Ok(LineHistory {
        project_id: project.id,
        revision: checklist.revision,
        item_id: item.id,
        answers: store::answers(ctx.db, checklist.id)
            .await?
            .iter()
            .filter(|a| a.item_id == item.id)
            .map(AnswerView::from)
            .collect(),
        evidence: store::evidence(ctx.db, checklist.id)
            .await?
            .iter()
            .filter(|e| e.item_id == item.id)
            .map(|e| EvidenceView::of(e, today))
            .collect(),
    })
}

/// An uploaded proof's file: its name as uploaded, and its bytes.
#[derive(Debug)]
pub(crate) struct Download {
    pub name: String,
    pub content: Vec<u8>,
}

/// A proof's file, withdrawn or not.
///
/// # Errors
/// As [`read`]; "no proof" (404), a link (404).
pub(crate) async fn download(
    ctx: &Context<'_>,
    project: &Project,
    number: &str,
    evidence: &str,
) -> Outcome<Download> {
    let checklist = require_revision(ctx, project, number).await?;
    let id = decisions::path_id(evidence, "proof")?;
    let proof = store::evidence(ctx.db, checklist.id)
        .await?
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(|| Failure::not_found(revision::no_proof(checklist.revision, id)))?;
    let Some(file_id) = proof.file_id else {
        return Err(Failure::not_found(format!(
            "Proof {id} is a link, not a file: it has nothing to download."
        )));
    };
    let (_, content) = store::file(ctx.db, file_id)
        .await?
        .ok_or_else(|| Failure::Defect(format!("The file of proof {id} is gone.")))?;
    Ok(Download {
        name: proof.file_name.unwrap_or_else(|| "proof".to_owned()),
        content,
    })
}

/// The newest stored measurement of each line.
fn newest(rows: Vec<MeasurementRow>) -> BTreeMap<i64, MeasurementRow> {
    rows.into_iter().map(|r| (r.item_id, r)).collect()
}

/// The measured lines beside their answers — what a signed-off or superseded revision stored; for a draft or a
/// submitted one, what the rules find now, measured for this read and stored nowhere. A stored measurement
/// citing a repository the reader no longer sees answers the revision as absent.
///
/// # Errors
/// As [`read`]; a defect for a status this version does not know.
#[expect(clippy::too_many_lines)]
pub(crate) async fn measurements(
    ctx: &Context<'_>,
    actor: &Actor,
    allowance: &Allowance,
    project: &Project,
    number: &str,
) -> Outcome<MeasurementsView> {
    let checklist = require_revision(ctx, project, number).await?;
    let status = checklist.status().map_err(Failure::defect)?;
    let bound: Vec<ItemRow> = store::items(ctx.db, checklist.template_version_id)
        .await?
        .into_iter()
        .filter(|i| i.bound_rule.is_some())
        .collect();
    let live = matches!(status, ChecklistStatus::Draft | ChecklistStatus::Submitted);
    let at_submission = if matches!(
        status,
        ChecklistStatus::Submitted | ChecklistStatus::SignedOff
    ) {
        newest(store::measurements(ctx.db, checklist.id, MeasurementPurpose::Submission).await?)
    } else {
        BTreeMap::new()
    };
    let mut stored = BTreeMap::new();
    if !live {
        stored.extend(newest(
            store::measurements(ctx.db, checklist.id, MeasurementPurpose::Submission).await?,
        ));
        stored.extend(newest(
            store::measurements(ctx.db, checklist.id, MeasurementPurpose::SignOff).await?,
        ));
    }
    // What was stored carries the repositories of its day: one taken out of the project since handed its
    // figures to a reader never shown it. Such a reader is told the revision is absent.
    let cited = at_submission
        .values()
        .chain(stored.values())
        .flat_map(MeasurementRow::repositories);
    for repository in cited {
        if !allowance
            .visibility
            .permits(ScanTarget::Repository(RepositoryId(repository)))
        {
            return Err(Failure::not_found(revision::no_revision(
                &project.name,
                checklist.revision,
            )));
        }
    }
    let answers_rows = store::answers(ctx.db, checklist.id).await?;
    let current = current_answers(&answers_rows);
    let now = ctx.now();
    if live {
        for line in measure(ctx, project, &bound).await? {
            let answer = current.get(&line.item.id).copied();
            let value = answer.and_then(|a| a.value.known());
            let row = line.stored(MeasurementPurpose::Read, &actor.username, answer, value);
            stored.insert(
                line.item.id,
                MeasurementRow {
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
    let evidence = store::evidence(ctx.db, checklist.id).await?;
    let today = ctx.today();
    let lines = bound
        .iter()
        .map(|item| {
            let answer = current.get(&item.id);
            let measurement = stored.get(&item.id);
            let outcome = measurement.and_then(|m| MeasurementOutcome::from_wire(&m.outcome));
            let value = answer.and_then(|a| a.value.known());
            MeasuredLineView {
                item_id: item.id,
                position: item.position,
                item_key: item.item_key.clone(),
                rule: item.rule_view(),
                answer: answer.map(|a| a.value.to_string()),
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
                        value: a.value.known().unwrap_or(ChecklistAnswer::Yes),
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
    let names = vectispire_storage::solutions::project(ctx.db, project.id)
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
    Ok(MeasurementsView {
        project_id: project.id,
        revision: checklist.revision,
        status: checklist.status.clone(),
        live,
        computed_at: live.then(|| ctx.now()),
        lines,
        repository_names: names,
    })
}
