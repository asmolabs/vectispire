//! A revision's transitions: submitted for sign-off, returned to its authors, signed off.

use super::{
    Context, Outcome, Project, checks, measure, measured_line, outcomes, person, require_revision,
    tally, view_again,
};
use crate::auth::Actor;
use crate::checklists::LineMeasurement;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::{
    self, ChecklistAnswer, ChecklistStatus, MeasurementPurpose,
};
use vectispire_domain::checklists::decisions::{self, SignOffRefused};
use vectispire_domain::checklists::requests::{EditionRequest, ReturnRequest};
use vectispire_domain::checklists::revision::{self, Author};
use vectispire_domain::checklists::statement::Measured;
use vectispire_domain::checklists::views::{
    AnswerRow, ChecklistRow, ChecklistView, MeasurementRow, current_answers,
};
use vectispire_domain::checklists::{Cause, IncompleteLine, MeasuredLine};
use vectispire_storage::checklists::{self as store, Transition};

/// The revision judged now, with the outcome of each line measured for it: the lines it keeps, and those
/// answered yes where their measurement fails.
async fn incomplete_lines(
    ctx: &Context<'_>,
    checklist: &ChecklistRow,
    measured: &[LineMeasurement],
) -> Outcome<(Vec<IncompleteLine>, Vec<i64>)> {
    let items = store::items(ctx.db, checklist.template_version_id).await?;
    let answers_rows = store::answers(ctx.db, checklist.id).await?;
    let evidence = store::evidence(ctx.db, checklist.id).await?;
    let judged = decisions::judged(
        &items,
        &answers_rows,
        &evidence,
        ctx.today(),
        &outcomes(measured),
    );
    Ok((
        revision::incomplete_lines(&judged),
        decisions::contradicted_ids(&judged),
    ))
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

/// For sign-off — refused while a line is unanswered, a negative answer uncommented, a proof missing or out of
/// date, a carried answer awaiting confirmation; the measured lines measured again and a "yes" against a
/// failure refused. The measurements are stored with the submission, each with the answer it was reconciled
/// with.
///
/// # Errors
/// As a revision's read; 400 without an edition; 409 for a revision not a draft, changed since the edition
/// read, incomplete or contradicted by its measurements.
pub async fn submit(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    number: &str,
    request: &EditionRequest,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Draft,
        Cause::NotDraft,
        "submitted",
    )?;
    revision::require_seen(&checklist, seen, "submitting it")?;
    let items = store::items(ctx.db, checklist.template_version_id).await?;
    let measured = measure(ctx, project, &items).await?;
    let (incomplete, contradicted) = incomplete_lines(ctx, &checklist, &measured).await?;
    if !incomplete.is_empty() {
        return Err(decisions::not_submittable(checklist.revision, incomplete).into());
    }
    let answers_rows = store::answers(ctx.db, checklist.id).await?;
    let current = current_answers(&answers_rows);
    let contradicted: Vec<MeasuredLine> = measured
        .iter()
        .filter(|l| contradicted.contains(&l.item.id))
        .map(|l| measured_line(l, current.get(&l.item.id).copied(), None))
        .collect();
    if !contradicted.is_empty() {
        return Err(decisions::contradicted(checklist.revision, contradicted).into());
    }
    let stored = stored_with_answers(
        &measured,
        MeasurementPurpose::Submission,
        &actor.username,
        &answers_rows,
    );
    let done = store::transition(
        ctx.db,
        &checklist,
        seen,
        &Transition::Submit { by: person(actor) },
        &stored,
        ctx.now(),
    )
    .await?;
    if !done {
        return Err(revision::changed_meanwhile(checklist.revision).into());
    }
    ctx.record(actor.record(
        AuditOperation::ChecklistSubmitted,
        project.resource(checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {} submitted for sign-off at edition {seen}{}.",
            project.name,
            checklist.revision,
            tally(&measured)
        ),
    ))
    .await;
    view_again(ctx, project, &checklist).await
}

/// A submitted revision back to its authors, with the reason — a draft again.
///
/// # Errors
/// As a revision's read; 400 without an edition or a reason; 409 for a revision not submitted or changed since
/// the edition read.
pub async fn return_to_authors(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    number: &str,
    request: &ReturnRequest,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    let why = answers::optional(request.reason.as_deref(), answers::MAX_REASON, "The reason")?
        .ok_or_else(|| {
            super::Failure::invalid(
                "Say why the checklist is returned: its authors read the reason.",
            )
        })?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Submitted,
        Cause::NotSubmitted,
        "returned",
    )?;
    revision::require_seen(&checklist, seen, "returning it")?;
    let done = store::transition(
        ctx.db,
        &checklist,
        seen,
        &Transition::Return {
            by: &actor.username,
            reason: &why,
        },
        &[],
        ctx.now(),
    )
    .await?;
    if !done {
        return Err(revision::changed_meanwhile(checklist.revision).into());
    }
    ctx.record(actor.record(
        AuditOperation::ChecklistReturned,
        project.resource(checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {} returned to its authors: {}",
            project.name,
            checklist.revision,
            vectispire_domain::checklists::text::clip(&why, 300)
        ),
    ))
    .await;
    view_again(ctx, project, &checklist).await
}

/// A sign-off refused after the revision was read: audited — "sign-off refused, …" — then answered.
async fn refuse(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    checklist: &ChecklistRow,
    refused: SignOffRefused,
) -> super::Failure {
    ctx.record(actor.record(
        AuditOperation::ChecklistSignOffRefused,
        project.resource(checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {}: sign-off refused, {}",
            project.name, checklist.revision, refused.audited
        ),
    ))
    .await;
    refused.refusal.into()
}

/// The release attestation — an approver's, with four-eyes not one of the revision's authors. Every refusal
/// Java makes before the document is made here, in Java's order, audited where Java audits it; then the
/// revision is signed off with its document rendered and signed for it, both stored by one transaction
/// (`crate::checklist_document`).
///
/// The role is decided by [`decisions::may_sign_off`] before the project is read — the caller's to ask first,
/// so the answer depends on nothing but the role.
///
/// # Errors
/// As a revision's read; 400 without an edition; 409 for a revision not submitted, changed since the edition
/// read, written by the signer under four-eyes, approved by a signer not independent of its authors, no longer
/// complete, or measured otherwise than at its submission; the signing key's and the rendering's failures.
pub async fn sign_off(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    number: &str,
    request: &EditionRequest,
) -> Outcome<ChecklistView> {
    let checklist = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    revision::require_status(
        &checklist,
        ChecklistStatus::Submitted,
        Cause::NotSubmitted,
        "signed off",
    )?;
    revision::require_seen(&checklist, seen, "signing it off")?;
    let four_eyes = vectispire_storage::triage::four_eyes(ctx.db).await?;
    let answers_rows = store::answers(ctx.db, checklist.id).await?;
    let evidence = store::evidence(ctx.db, checklist.id).await?;
    let authors: Vec<Author> = revision::authors_of(&checklist, &answers_rows, &evidence);
    let signer = (actor.id, actor.username.as_str());
    if let Err(refused) =
        decisions::require_another_signer(four_eyes.required, signer, &authors, checklist.revision)
    {
        return Err(refuse(ctx, actor, project, &checklist, refused).await);
    }
    let pairs: Vec<(i64, String)> = authors
        .iter()
        .map(|a| (a.account_id, a.username.clone()))
        .collect();
    if let Err(not_independent) =
        checks::require_independent(ctx, &pairs, actor.id, four_eyes).await
    {
        let super::Failure::Refused(refusal) = not_independent else {
            return Err(not_independent);
        };
        let refused = SignOffRefused {
            refusal,
            audited: decisions::not_independent_audited(&authors),
        };
        return Err(refuse(ctx, actor, project, &checklist, refused).await);
    }
    let items = store::items(ctx.db, checklist.template_version_id).await?;
    let measured = measure(ctx, project, &items).await?;
    let (lapsed, _) = incomplete_lines(ctx, &checklist, &measured).await?;
    if !lapsed.is_empty() {
        let refused = decisions::lapsed(checklist.revision, lapsed);
        return Err(refuse(ctx, actor, project, &checklist, refused).await);
    }
    let submitted: BTreeMap<i64, MeasurementRow> =
        store::measurements(ctx.db, checklist.id, MeasurementPurpose::Submission)
            .await?
            .into_iter()
            .map(|m| (m.item_id, m))
            .collect();
    let current = current_answers(&answers_rows);
    let changed: Vec<MeasuredLine> = measured
        .iter()
        .filter(|line| {
            !decisions::unchanged_since_submission(
                submitted.get(&line.item.id),
                line.measurement.outcome,
                line.measurement.reason,
                &line.rule.digest(),
            )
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
        let refused = decisions::measurements_changed(checklist.revision, changed);
        return Err(refuse(ctx, actor, project, &checklist, refused).await);
    }
    // The revision as the transaction will leave it, and its document rendered and signed from that: the
    // sign-off's measurements over the submission's. At the precision the columns keep: the statement signed
    // now states the instant the row will hold.
    let now = ctx.now().truncated_to_micros();
    let stored = stored_with_answers(
        &measured,
        MeasurementPurpose::SignOff,
        &actor.username,
        &answers_rows,
    );
    let mut rendered_with: BTreeMap<i64, Measured> = submitted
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
    let signed_off = decisions::as_signed_off(&checklist, signer, four_eyes.required, now);
    let document = crate::checklist_document::produce_signed(
        ctx,
        project.document(),
        &signed_off,
        &rendered_with,
    )
    .await?;
    let done = store::transition(
        ctx.db,
        &checklist,
        seen,
        &Transition::SignOff {
            by: person(actor),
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
    ctx.record(actor.record(
        AuditOperation::ChecklistSignedOff,
        project.resource(checklist.revision),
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
    view_again(ctx, project, &checklist).await
}
