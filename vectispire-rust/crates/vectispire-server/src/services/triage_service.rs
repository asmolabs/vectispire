//! A person's triage decision on one issue, or the same decision on several — what `routes::triage` calls
//! (Java's `IssueDecisionService`, `IssueTriageService`). The maintenance that returns lapsed decisions under
//! review is [`crate::triage`]'s.
//!
//! **Who may decide is two questions.** The route's extractor says the role may cause effects; which issues
//! the caller may decide on is the [`Allowance`] the request was admitted with, passed to the write, which
//! answers an issue outside it as absent — 404, never 403. Whether the decision settles or waits for a second
//! person is the four-eyes rule, read from the settings at each decision.
//!
//! **The order is the handlers'**: the decision judged (400) before anything is read, then the four-eyes
//! setting, then the write — every issue checked against the visibility before the first is written — with
//! its audit entries held in the decision's transaction and chained once it has committed.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::triage::{
    self, BulkTriageRequest, Decision, InvalidTriage, Refusal, TriageRequest,
};
use vectispire_storage::audit::{Audited, Record};
use vectispire_storage::issues;
use vectispire_storage::triage::{self as store, Approver, TriageFailure, Triaged};
use vectispire_storage::visibility::Allowance;

impl From<InvalidTriage> for ApiError {
    fn from(error: InvalidTriage) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Invalid(_) | Refusal::SamePerson { .. } | Refusal::NotAnApprover => {
                Self::bad_request(refusal.to_string())
            }
            Refusal::NotFound => Self::not_found(refusal.to_string()),
            // A 409 naming its cause, so a screen offers what the server accepts rather than parse a
            // sentence: the request is well formed, and the same body succeeds elsewhere or later.
            Refusal::NotIndependent { .. }
            | Refusal::AdministeredTheRequester { .. }
            | Refusal::ApproverOutOfScope { .. }
            | Refusal::AlreadyEndorsed { .. }
            | Refusal::ApprovalDiffers { .. }
            | Refusal::ChangedMeanwhile => Self {
                code: refusal.code().to_owned(),
                ..Self::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    refusal.to_string(),
                )
            },
        }
    }
}

impl From<TriageFailure> for ApiError {
    fn from(failure: TriageFailure) -> Self {
        match failure {
            TriageFailure::Refused(refusal) => refusal.into(),
            TriageFailure::Storage(error) => error.into(),
        }
    }
}

/// One issue decided: the issue as the decision left it.
pub(crate) async fn decide(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
    request: &TriageRequest,
) -> ApiResult<IssueView> {
    let decision = Decision::decide(request, &actor.recorded_as, state.clock.now())?;
    // One id, one issue decided: `decide` answers every id or refuses. A triage can dismiss a finding: a
    // security decision, recorded with what it asked for — in the decision's transaction.
    let audit = |triaged: &[Triaged]| {
        triaged
            .iter()
            .map(|issue| {
                let record = actor.record(
                    AuditOperation::IssueTriaged,
                    issue.id.to_string(),
                    triage::decided_description(
                        issue.status,
                        issue.requested,
                        issue.justification,
                        issue.endorsed,
                    ),
                );
                match triage::signal([issue.previous.as_str()], issue.status) {
                    Some(event) => record.signalling(event),
                    None => record,
                }
            })
            .collect()
    };
    let written = written(state, actor, allowance, &[id], decision, audit).await?;
    state.chain(&written.held).await;
    let mut views = issues::find_all(&state.db, &[vectispire_kernel::ids::IssueId(id)]).await?;
    views
        .pop()
        .ok_or_else(|| ApiError::not_found(Refusal::NotFound.to_string()))
}

/// The same decision on every issue named, or on none — each checked before the first is written. One audit
/// entry for the action; each issue's history holds its transition.
pub(crate) async fn decide_many(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    request: &BulkTriageRequest,
) -> ApiResult<Vec<IssueView>> {
    let ids = triage::selection(&request.ids)?;
    let decision = Decision::decide(&request.decision, &actor.recorded_as, state.clock.now())?;
    let (asked, justification) = (decision.status, decision.justification);
    let audit = |triaged: &[Triaged]| {
        let endorsed = triaged.iter().filter(|t| t.endorsed).count();
        let mut record = actor.record(
            AuditOperation::IssueTriaged,
            format!("{} issues", ids.len()),
            triage::bulk_decided_description(asked, ids.len(), justification, endorsed),
        );
        if let Some(result) = triaged.first().map(|t| t.status)
            && let Some(event) = triage::signal(triaged.iter().map(|t| t.previous.as_str()), result)
        {
            record = record.signalling(event);
        }
        vec![record]
    };
    let written = written(state, actor, allowance, &ids, decision, audit).await?;
    state.chain(&written.held).await;
    let issue_ids: Vec<vectispire_kernel::ids::IssueId> = ids
        .into_iter()
        .map(vectispire_kernel::ids::IssueId)
        .collect();
    Ok(issues::find_all(&state.db, &issue_ids).await?)
}

/// The decision written on `ids`, queued for approval when the caller cannot settle it alone — an exception
/// always, unless it approves a request somebody else made (lot I §4); a `fixed` when four-eyes says so — in
/// one transaction, every issue checked against the caller's visibility before the first
/// is written.
async fn written(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    ids: &[i64],
    decision: Decision,
    audit: impl Fn(&[Triaged]) -> Vec<Record>,
) -> ApiResult<Audited<Vec<Triaged>>> {
    let four_eyes = store::four_eyes(&state.db).await?;
    let authority = triage::Authority::of(actor.role, four_eyes);
    let approver = Approver {
        id: actor.id,
        username: &actor.username,
        role: actor.role,
    };
    Ok(store::decide(
        &state.db,
        ids,
        &allowance.visibility,
        &decision,
        authority,
        approver,
        four_eyes,
        audit,
    )
    .await?)
}
