//! A draft's line writes: an answer, the one-act answer of the measured lines, a carried answer confirmed, a
//! proof attached or withdrawn.

use super::{
    Context, Failure, Outcome, Project, measure, measured_line, person, require_line,
    require_revision, reread, version_of, view, view_again, words,
};
use crate::auth::Actor;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::{
    self, ChecklistAnswer, ChecklistStatus, GivenAnswer, MeasurementPurpose, ProofKind,
};
use vectispire_domain::checklists::requests::{
    AnswerRequest, AsMeasuredRequest, AsMeasuredView, EditionRequest, FileQuery, LinkRequest,
    MeasuredAnswered, MeasuredSkipped,
};
use vectispire_domain::checklists::revision::{self, ATTEMPTS};
use vectispire_domain::checklists::views::{
    AnswerRow, ChecklistRow, ChecklistView, ItemRow, current_answers,
};
use vectispire_domain::checklists::{Cause, Conflict, Members, Refusal, decisions};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_storage::checklists::{self as store, LineWrite, NewAnswer, NewProof, Written};

/// One write on one line of a draft, if the line is as the person read it — read again and decided again
/// a few times when another write came first. `prepare` decides the write from the revision as it is.
async fn write_line<'a, F>(
    ctx: &Context<'_>,
    read: &ChecklistRow,
    item_id: i64,
    seen: i64,
    mut prepare: F,
) -> Outcome<ChecklistRow>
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
        let answers_rows = store::answers(ctx.db, current.id).await?;
        let evidence = store::evidence(ctx.db, current.id).await?;
        revision::require_line_seen(
            &current,
            seen,
            revision::line_edition(&answers_rows, &evidence, item_id),
        )?;
        let write = prepare(&answers_rows)?;
        match store::write_line(ctx.db, &current, &write, ctx.now()).await? {
            Written::Done => return reread(ctx, &current).await,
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
        current = reread(ctx, &current).await?;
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

/// A new row of the line's history, the actor its author — resting on the line's measurement when the person
/// names the one they read (`measurementDigest`): applied again now, the answer is refused unless it judged
/// the same evidence.
///
/// # Errors
/// As a revision's read; 400 for an answer the version does not offer or a digest on an unmeasured line; 409
/// for a line changed since the edition read, a revision no longer a draft, a measurement changed.
pub(crate) async fn answer(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    (number, line): (&str, &str),
    request: &AnswerRequest,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    let item = require_line(ctx, &checklist, line).await?;
    let version = version_of(ctx, &checklist).await?;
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
                return Err(Failure::invalid(format!(
                    "Line {} is measured by no rule: an answer cannot rest on a measurement it does not have.",
                    item.position
                )));
            }
            let measured = measure(ctx, project, std::slice::from_ref(&item))
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| Failure::defect("A bound line measured nothing."))?;
            if measured.measurement.evidence_digest() != digest {
                let answers_rows = store::answers(ctx.db, checklist.id).await?;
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
            &actor.username,
            None,
            Some(given.value),
        )
    });
    let from = from_suggestion(ctx, &checklist, &item, request, &given).await?;
    let me = person(actor);
    let written = write_line(ctx, &checklist, item.id, seen, |_| {
        Ok(LineWrite::Answer(NewAnswer {
            item_id: item.id,
            value: given.value.wire_name(),
            comment: given.comment.clone(),
            by: me,
            confirmed_from: None,
            measurement: stored.as_ref(),
            suggestion: from.as_ref().map(|(s, _)| s.id),
        }))
    })
    .await?;
    ctx.record(actor.record(
        AuditOperation::ChecklistAnswered,
        project.resource(checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {}, line {} (row {}): answered {}{}{}{}.",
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
            )),
            from.as_ref().map_or_else(String::new, |(s, r)| format!(
                ", written by the person from the model's suggestion {} ({} {}, prompt sha256 {}){}",
                s.id,
                r.provider,
                r.model_identity.as_deref().unwrap_or(&r.model),
                &r.prompt_version[..12.min(r.prompt_version.len())],
                if crate::checklists::suggestions::as_suggested(
                    s,
                    Some(given.value),
                    given.comment.as_deref(),
                ) {
                    ", unchanged"
                } else {
                    ", edited"
                }
            ))
        ),
    ))
    .await;
    view(ctx, project, &written).await
}

/// The model's suggestion an answer is written from (decision 0051 §3), when the request names one: of this
/// revision and line, not dismissed, on a line no rule measures. **The answer stays the person's**: this only
/// names what it was written from. An unsupported suggestion offers no one-click acceptance — the person's
/// own comment is required, never the model's rationale taken as it is.
async fn from_suggestion(
    ctx: &Context<'_>,
    checklist: &ChecklistRow,
    item: &ItemRow,
    request: &AnswerRequest,
    given: &GivenAnswer,
) -> Outcome<
    Option<(
        vectispire_domain::checklists::suggestions::SuggestionRow,
        vectispire_domain::checklists::suggestions::RequestRow,
    )>,
> {
    let Some(id) = request.suggestion_id else {
        return Ok(None);
    };
    if request
        .measurement_digest
        .as_deref()
        .is_some_and(|d| !d.trim().is_empty())
    {
        return Err(Failure::invalid(
            "An answer rests on a measurement or is written from a suggestion, not both.",
        ));
    }
    let not_found = || {
        Failure::not_found(crate::checklists::suggestions::no_suggestion(
            checklist.revision,
            id,
        ))
    };
    let suggestion = vectispire_storage::checklist_suggestions::suggestion(ctx.db, id)
        .await?
        .filter(|s| s.checklist_id == checklist.id && s.item_id == item.id)
        .ok_or_else(not_found)?;
    if item.bound_rule.is_some() {
        return Err(Failure::invalid(format!(
            "Line {} is measured by a rule: its measurement answers it, not a model.",
            item.position
        )));
    }
    if suggestion.dismissed_at.is_some() {
        return Err(Conflict::new(
            Cause::SuggestionDismissed,
            format!("Suggestion {id} was dismissed: an answer is not written from it."),
        )
        .into());
    }
    let as_suggested = suggestion.value.known().and_then(|v| v.answer()) == Some(given.value)
        && given.comment.as_deref().map(str::trim).unwrap_or("") == suggestion.rationale.trim();
    if !suggestion.one_click() && as_suggested {
        return Err(Conflict::new(
            Cause::SuggestionUnsupported,
            format!(
                "Suggestion {id} rests on no citation that could be checked: write your own comment to answer from it."
            ),
        )
        .into());
    }
    let request_row =
        vectispire_storage::checklist_suggestions::request(ctx.db, suggestion.request_id)
            .await?
            .ok_or_else(not_found)?;
    Ok(Some((suggestion, request_row)))
}

/// The measurements the person was shown, by line: refused unless each names a measured line of the revision
/// once, with the digest read.
fn shown(lines: &[ItemRow], request: &AsMeasuredRequest) -> Outcome<BTreeMap<i64, String>> {
    let Some(shown) = &request.lines else {
        return Err(Failure::invalid(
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
            return Err(Failure::invalid(
                "Each shown measurement names its line (\"itemId\") and the digest you read (\"measurementDigest\").",
            ));
        };
        let line = lines
            .iter()
            .find(|l| l.id == id)
            .ok_or_else(|| Failure::invalid(format!("This revision has no line {id}.")))?;
        if line.bound_rule.is_none() {
            return Err(Failure::invalid(format!(
                "Line {} is measured by no rule: an answer cannot rest on a measurement it does not have.",
                line.position
            )));
        }
        if read.insert(id, digest.to_owned()).is_some() {
            return Err(Failure::invalid(format!(
                "Line {} is named twice.",
                line.position
            )));
        }
    }
    Ok(read)
}

/// Every measured line the person was shown, answered "yes" as measured in one act — a line only when it is
/// named, still unanswered, and its evidence is still the one read and passes; each other line named with
/// why it was left alone.
///
/// # Errors
/// As a revision's read; 400 for a malformed list; 409 for a revision no longer a draft or changed since the
/// edition read.
pub(crate) async fn answer_as_measured(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    number: &str,
    request: &AsMeasuredRequest,
) -> Outcome<AsMeasuredView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    let lines = store::items(ctx.db, checklist.template_version_id).await?;
    let read = shown(&lines, request)?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Draft,
        Cause::NotDraft,
        "answered",
    )?;
    revision::require_seen(&checklist, seen, "answering its measured lines")?;
    let words = words(&version_of(ctx, &checklist).await?)?;
    let yes = GivenAnswer::new(ChecklistAnswer::Yes, None, &words)?;
    let measured = measure(ctx, project, &lines).await?;
    let answers_rows = store::answers(ctx.db, checklist.id).await?;
    let current = current_answers(&answers_rows);
    let mut passing = Vec::new();
    let mut skipped = Vec::new();
    for line in &measured {
        let answer = current.get(&line.item.id);
        let found = &line.measurement;
        let digest = found.evidence_digest();
        match decisions::left_alone(
            answer.is_some(),
            read.get(&line.item.id).map(String::as_str),
            &digest,
            found.outcome,
        ) {
            None => passing.push(line),
            Some(reason) => skipped.push(MeasuredSkipped {
                item_id: line.item.id,
                position: line.item.position,
                reason,
                outcome: found.outcome.wire_name().to_owned(),
                no_data_reason: found.reason.map(|r| r.wire_name().to_owned()),
                evidence_digest: digest,
                answer: answer.map(|a| a.value.to_string()),
            }),
        }
    }
    if passing.is_empty() {
        return Ok(AsMeasuredView {
            checklist: view(ctx, project, &checklist).await?,
            answered: Vec::new(),
            skipped,
        });
    }
    let me = person(actor);
    let rows: Vec<store::MeasuredAnswer<'_>> = passing
        .iter()
        .map(|line| store::MeasuredAnswer {
            measurement: line.stored(
                MeasurementPurpose::Answer,
                &actor.username,
                None,
                Some(yes.value),
            ),
            value: yes.value.wire_name(),
            comment: None,
            withdrawn: false,
            by: Some(me),
        })
        .collect();
    let Some(written) = store::answer_measured(ctx.db, &checklist, seen, &rows, ctx.now()).await?
    else {
        return Err(revision::changed_meanwhile(checklist.revision).into());
    };
    let mut answered = Vec::new();
    for (line, (answer_id, measurement_id)) in passing.iter().zip(&written) {
        answered.push(MeasuredAnswered {
            item_id: line.item.id,
            position: line.item.position,
            value: yes.value.wire_name().to_owned(),
            answer_id: *answer_id,
            measurement_id: *measurement_id,
            evidence_digest: line.measurement.evidence_digest(),
        });
        ctx.record(actor.record(
            AuditOperation::ChecklistAnswered,
            project.resource(checklist.revision),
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
    Ok(AsMeasuredView {
        checklist: view_again(ctx, project, &checklist).await?,
        answered,
        skipped,
    })
}

/// An answer carried onto a line that changed, stated to still hold — a new row under the confirmer's name.
///
/// # Errors
/// As [`answer`]; 409 when the line has no carried answer awaiting confirmation.
pub(crate) async fn confirm(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    (number, line): (&str, &str),
    request: &EditionRequest,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    let item = require_line(ctx, &checklist, line).await?;
    let words = words(&version_of(ctx, &checklist).await?)?;
    let me = person(actor);
    let mut confirmed: Option<(AnswerRow, GivenAnswer)> = None;
    let written = write_line(ctx, &checklist, item.id, seen, |rows| {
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
            ChecklistAnswer::parse(Some(carried.value.as_str()))?,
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
            suggestion: None,
        });
        confirmed = Some((carried, given));
        Ok(write)
    })
    .await?;
    let (carried, given) =
        confirmed.ok_or_else(|| Failure::defect("A confirmation wrote nothing."))?;
    ctx.record(actor.record(
        AuditOperation::ChecklistAnswered,
        project.resource(checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {}, line {} (row {}): the answer {} carried from {} confirmed.",
            project.name, checklist.revision, item.position, item.sheet_row, given.value, carried.answered_by
        ),
    ))
    .await;
    view(ctx, project, &written).await
}

/// The proof's dates: the day the work was done, and the last day it holds by the line's validity.
fn dated(performed: time::Date, item: &ItemRow) -> (Instant, Option<Instant>) {
    (
        answers::start_of(performed),
        answers::valid_until(performed, item.evidence_validity_months).map(answers::start_of),
    )
}

/// A link attached as a line's proof.
///
/// # Errors
/// As [`answer`]; 400 for a link or a day that is not one.
pub(crate) async fn attach_link(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    (number, line): (&str, &str),
    request: &LinkRequest,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    let item = require_line(ctx, &checklist, line).await?;
    let link = answers::require_link(request.link.as_deref())?;
    let performed = answers::require_day(request.performed_on.as_deref(), ctx.today())?;
    let (performed_on, valid_until) = dated(performed, &item);
    let me = person(actor);
    let written = write_line(ctx, &checklist, item.id, seen, |_| {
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
    ctx.record(actor.record(
        AuditOperation::ChecklistEvidenceAdded,
        project.resource(checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {}, line {}: a link attached as proof, performed on {performed} — {}",
            project.name,
            checklist.revision,
            item.position,
            vectispire_domain::checklists::text::clip(&link, 200)
        ),
    ))
    .await;
    view(ctx, project, &written).await
}

/// An uploaded proof as the route received it: the query, the declared media type, the bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FileProof<'a> {
    pub query: &'a FileQuery,
    pub declared_type: Option<&'a str>,
    pub content: &'a [u8],
}

/// An upload every check but the antivirus has let through: what the route screens, then attaches.
#[derive(Debug)]
pub(crate) struct PreparedFile<'a> {
    checklist: ChecklistRow,
    seen: i64,
    item: ItemRow,
    name: String,
    media_type: String,
    performed: time::Date,
    content: &'a [u8],
}

impl PreparedFile<'_> {
    /// The upload's file name, as the antivirus names it in a refusal.
    #[must_use]
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// What the antivirus's audit entry names: `project/revision`.
    #[must_use]
    pub(crate) fn resource(&self, project: &Project) -> String {
        project.resource(self.checklist.revision)
    }
}

/// Everything an uploaded proof is refused for before its bytes are read, in Java's order.
///
/// # Errors
/// As [`answer`]; 400 for a name, a media type or a day that is not one, and for an empty file.
pub(crate) async fn prepare_file<'a>(
    ctx: &Context<'_>,
    project: &Project,
    (number, line): (&str, &str),
    upload: FileProof<'a>,
) -> Outcome<PreparedFile<'a>> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(upload.query.edition)?;
    let item = require_line(ctx, &checklist, line).await?;
    let name = answers::require_file_name(upload.query.name.as_deref())?;
    let media_type = answers::optional(
        upload.declared_type,
        answers::MAX_MEDIA_TYPE,
        "The media type",
    )?
    .unwrap_or_else(|| "application/octet-stream".to_owned());
    let performed = answers::require_day(upload.query.performed_on.as_deref(), ctx.today())?;
    if upload.content.is_empty() {
        return Err(Failure::invalid(
            "The body is the proof's file, and it is empty.",
        ));
    }
    Ok(PreparedFile {
        checklist,
        seen,
        item,
        name,
        media_type,
        performed,
        content: upload.content,
    })
}

/// The file stored apart and attached as the line's proof — once the antivirus has screened it.
///
/// # Errors
/// 409 for a line changed since the edition read, a revision no longer a draft.
pub(crate) async fn attach_file(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    prepared: PreparedFile<'_>,
) -> Outcome<ChecklistView> {
    let PreparedFile {
        checklist,
        seen,
        item,
        name,
        media_type,
        performed,
        content,
    } = prepared;
    let sha256 = sha256_hex(content);
    let (performed_on, valid_until) = dated(performed, &item);
    let me = person(actor);
    let written = write_line(ctx, &checklist, item.id, seen, |_| {
        Ok(LineWrite::Proof(NewProof {
            item_id: item.id,
            kind: ProofKind::File,
            link: None,
            file: Some(store::ProofFile {
                name: name.clone(),
                media_type: media_type.clone(),
                bytes: content,
                sha256: sha256.clone(),
            }),
            performed_on,
            valid_until,
            by: me,
        }))
    })
    .await?;
    ctx.record(actor.record(
        AuditOperation::ChecklistEvidenceAdded,
        project.resource(checklist.revision),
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
    view(ctx, project, &written).await
}

/// A proof withdrawn from a draft's line — the row stays, dated and attributed.
///
/// # Errors
/// As a revision's read; "no proof" (404); 409 for a proof already withdrawn, a line changed since the edition
/// read, a revision no longer a draft.
pub(crate) async fn withdraw(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    (number, evidence): (&str, &str),
    request: &EditionRequest,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    let id = decisions::path_id(evidence, "proof")?;
    let proof = store::evidence(ctx.db, checklist.id)
        .await?
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(|| Failure::not_found(revision::no_proof(checklist.revision, id)))?;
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
    let me = person(actor);
    let written = write_line(ctx, &checklist, proof.item_id, seen, |_| {
        Ok(LineWrite::Withdrawal {
            evidence_id: id,
            by: me,
        })
    })
    .await?;
    ctx.record(actor.record(
        AuditOperation::ChecklistEvidenceWithdrawn,
        project.resource(checklist.revision),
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
    view(ctx, project, &written).await
}
