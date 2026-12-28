//! A checklist's measured lines — Java's `ChecklistMeasurer` and `ProjectChecklistService`'s automatic
//! answers (decision 0032 §6, and the amendment "the scans answer the lines they measure").
//!
//! **Each owner answers its own question** (`storage::checklist_facts`), the domain applies the rule
//! (`checklists::measurement::evaluate`), and nothing here writes but Vectispire's own answers: a
//! measurement is stored by whoever relies on it.
//!
//! **Vectispire never replaces a person's answer.** It answers a draft's measured lines from what the
//! rules find — yes on a pass, no with the measurement as its comment on a failure, and withdraws its own
//! answer when the data is gone — after a repository's scan or import (the outbox's `checklist_answer`)
//! and after a revision is opened, moved or reopened; only when the setting is on.
//!
//! [`service`] is the application layer the checklist routes call: the reads and writes around the domain's
//! decisions, behind a context and an actor, with no request in sight.

pub(crate) mod bundle;
pub(crate) mod progress;
pub mod service;
pub mod suggestions;

use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::{
    ChecklistAnswer, ChecklistStatus, GivenAnswer, MeasurementOutcome, MeasurementPurpose,
    Reconciliation, SYSTEM_NAME,
};
use vectispire_domain::checklists::layout::AnswerWords;
use vectispire_domain::checklists::measurement::{Measurement, evaluate};
use vectispire_domain::checklists::rule::Rule;
use vectispire_domain::checklists::text::clip;
use vectispire_domain::checklists::views::{AnswerRow, ChecklistRow, ItemRow, current_answers};
use vectispire_kernel::instant::Instant;
use vectispire_storage::audit::Record;
use vectispire_storage::checklists::{self as store, MeasuredAnswer, NewMeasurement};
use vectispire_storage::{Database, Result, StorageError};

/// The bound comment length (`ProjectChecklistService.MAX_REASON`).
const MAX_REASON: usize = 4_000;

/// What one bound line's rule found.
#[derive(Debug, Clone)]
pub(crate) struct LineMeasurement {
    pub item: ItemRow,
    pub rule: Rule,
    pub measurement: Measurement,
}

impl LineMeasurement {
    /// The row a measurement is stored as, with the answer it was reconciled with.
    #[must_use]
    pub(crate) fn stored(
        &self,
        purpose: MeasurementPurpose,
        computed_by: &str,
        answer: Option<&AnswerRow>,
        value: Option<ChecklistAnswer>,
    ) -> NewMeasurement {
        NewMeasurement {
            item_id: self.item.id,
            purpose,
            rule_kind: self.rule.kind().wire_name().to_owned(),
            rule_digest: self.rule.digest(),
            bound_rule: self.rule.canonical(),
            outcome: self.measurement.outcome.wire_name().to_owned(),
            reason: self.measurement.reason.map(|r| r.wire_name().to_owned()),
            as_of: self.measurement.as_of,
            computed_by: computed_by.to_owned(),
            answer_id: answer.map(|a| a.id),
            answer_value: value.map(|v| v.wire_name().to_owned()),
            reconciliation: Reconciliation::of(value, Some(self.measurement.outcome))
                .wire_name()
                .to_owned(),
            evidence_digest: self.measurement.evidence_digest(),
            evidence: self.measurement.evidence_json(),
        }
    }
}

/// Every bound line of `items`, measured over these repositories at `now`, in their order.
pub(crate) async fn measure(
    db: &Database,
    repositories: &[i64],
    items: &[ItemRow],
    now: Instant,
) -> Result<Vec<LineMeasurement>> {
    let mut measured = Vec::new();
    for item in items {
        let Some(canonical) = &item.bound_rule else {
            continue;
        };
        let rule =
            Rule::from_canonical(canonical).map_err(|refused| StorageError::Corrupt(refused.0))?;
        let facts =
            vectispire_storage::checklist_facts::gather(db, &rule, repositories, now).await?;
        let measurement = evaluate(&rule, &facts, now);
        measured.push(LineMeasurement {
            item: item.clone(),
            rule,
            measurement,
        });
    }
    Ok(measured)
}

/// `checklist_auto_answer`: no row is the catalogue's "on"; `isEnabled` is exactly `"true"`.
pub(crate) async fn auto_answer_on(db: &Database) -> Result<bool> {
    let (key, default) = vectispire_domain::reactions::CHECKLIST_AUTO_ANSWER;
    Ok(vectispire_storage::settings::get(db, key)
        .await?
        .map_or(default, |v| v == "true"))
}

/// One line Vectispire writes.
struct Automatic {
    line: LineMeasurement,
    value: ChecklistAnswer,
    comment: Option<String>,
    withdrawal: bool,
}

/// The comment of a "no" Vectispire gives: the rule and what the measurement found.
#[must_use]
pub(crate) fn generated_comment(line: &LineMeasurement) -> String {
    clip(
        &format!(
            "Measured by Vectispire ({}): {}",
            line.rule.kind(),
            line.measurement.summary
        ),
        MAX_REASON,
    )
}

/// What the act writes on each line: a person's answer is never replaced; Vectispire's own only when what
/// it states changes.
fn plan(
    measured: Vec<LineMeasurement>,
    answers: &[AnswerRow],
    words: &AnswerWords,
) -> Vec<Automatic> {
    let current = current_answers(answers);
    let mut planned = Vec::new();
    for line in measured {
        let answer = current.get(&line.item.id).copied();
        if answer.is_some_and(|a| !a.by_system()) {
            continue;
        }
        let automatic = match line.measurement.outcome {
            MeasurementOutcome::Pass => Some((ChecklistAnswer::Yes, None, false)),
            MeasurementOutcome::Fail => {
                let comment = generated_comment(&line);
                GivenAnswer::new(ChecklistAnswer::No, Some(&comment), words)
                    .ok()
                    .map(|no| (no.value, no.comment, false))
            }
            MeasurementOutcome::NoData => answer.map(|a| {
                (
                    a.value.known().unwrap_or(ChecklistAnswer::Yes),
                    Some(clip(
                        &format!(
                            "Withdrawn by Vectispire: the measurement this answer rested on has no data any more — {}",
                            line.measurement.summary
                        ),
                        MAX_REASON,
                    )),
                    true,
                )
            }),
        };
        let Some((value, comment, withdrawal)) = automatic else {
            continue;
        };
        // The same value and the same generated comment, written in this revision: nothing to write.
        let states_the_same = answer.is_some_and(|a| {
            a.carried_from_id.is_none()
                && !a.needs_confirmation
                && a.value.is(value)
                && a.comment == comment
        });
        if !states_the_same {
            planned.push(Automatic {
                line,
                value,
                comment,
                withdrawal,
            });
        }
    }
    planned
}

fn described(project: &str, revision: i64, automatic: &Automatic) -> String {
    let item = &automatic.line.item;
    let found = &automatic.line.measurement;
    let line = format!(
        "Checklist of project \"{project}\", revision {revision}, line {} (row {}): ",
        item.position, item.sheet_row
    );
    if automatic.withdrawal {
        format!(
            "{line}the automatic answer {} withdrawn by Vectispire, its measurement having no data any more — {}.",
            automatic.value,
            found.described()
        )
    } else {
        format!(
            "{line}answered {} automatically by Vectispire, resting on its measurement — {}, evidence sha256 {}.{}",
            automatic.value,
            found.described(),
            &found.evidence_digest()[..12],
            if automatic.comment.is_some() {
                " The comment is the measurement's summary."
            } else {
                ""
            }
        )
    }
}

/// Vectispire answers one draft's measured lines from what the rules find over `repositories` — behind the
/// conditional statement on the edition read before measuring, read again a few times when a person wrote
/// meanwhile. How many lines were written.
pub(crate) async fn answer_automatically(
    ctx: &service::Context<'_>,
    project: (i64, &str),
    repositories: &[i64],
    read: &ChecklistRow,
) -> Result<usize> {
    let mut checklist = read.clone();
    for _ in 0..vectispire_domain::checklists::revision::ATTEMPTS {
        if !checklist.status.is(ChecklistStatus::Draft) {
            return Ok(0);
        }
        let now = ctx.now();
        let items = store::items(ctx.db, checklist.template_version_id).await?;
        let measured = measure(ctx.db, repositories, &items, now).await?;
        let Some(layout) = store::version_by_id(ctx.db, checklist.template_version_id)
            .await?
            .and_then(|v| v.read_layout().ok().flatten())
        else {
            return Ok(0);
        };
        let answers = store::answers(ctx.db, checklist.id).await?;
        let planned = plan(measured, &answers, layout.answers());
        if planned.is_empty() {
            return Ok(0);
        }
        let rows: Vec<MeasuredAnswer<'_>> = planned
            .iter()
            .map(|a| MeasuredAnswer {
                measurement: a.line.stored(
                    MeasurementPurpose::Answer,
                    SYSTEM_NAME,
                    None,
                    Some(a.value),
                ),
                value: a.value.wire_name(),
                comment: a.comment.clone(),
                withdrawn: a.withdrawal,
                by: None,
            })
            .collect();
        if store::answer_measured(ctx.db, &checklist, checklist.edition, &rows, now)
            .await?
            .is_some()
        {
            for automatic in &planned {
                ctx.record(Record::new(
                    AuditOperation::ChecklistAnswered,
                    format!("{}/{}", project.0, checklist.revision),
                    described(project.1, checklist.revision, automatic),
                ))
                .await;
            }
            return Ok(planned.len());
        }
        match store::checklist(ctx.db, checklist.id).await? {
            Some(again) => checklist = again,
            None => return Ok(0),
        }
    }
    Err(StorageError::Corrupt(format!(
        "revision {} kept changing while Vectispire answered its measured lines; the next scan answers them",
        read.revision
    )))
}

/// `answerFromEvidence`: the draft checklist of the project a repository is filed in, answered from the new
/// evidence — nothing when the setting is off, the repository is in no project, or no template's newest
/// revision is a draft. Vectispire's own allowance is everything: the rules measure the whole project.
pub(crate) async fn answer_from_evidence(
    ctx: &service::Context<'_>,
    repository: i64,
) -> Result<usize> {
    if !auto_answer_on(ctx.db).await? {
        return Ok(0);
    }
    let Some(project) = store::project_of_repository(ctx.db, repository).await? else {
        return Ok(0);
    };
    let Some(members) = vectispire_storage::solutions::project(ctx.db, project).await? else {
        return Ok(0);
    };
    let repositories: Vec<i64> = members
        .filed
        .iter()
        .filter_map(|t| match t.target {
            vectispire_domain::target::ScanTarget::Repository(r) => Some(r.0),
            vectispire_domain::target::ScanTarget::Container(_) => None,
        })
        .collect();
    // One draft per template (decision 0051 §2): each template's newest revision, answered if a draft.
    let mut answered = 0;
    for template in store::templates_of_project(ctx.db, project).await? {
        let Some(latest) = store::latest_of_template(ctx.db, project, template).await? else {
            continue;
        };
        if latest.status.is(ChecklistStatus::Draft) {
            answered +=
                answer_automatically(ctx, (project, &members.row.name), &repositories, &latest)
                    .await?;
        }
    }
    Ok(answered)
}
