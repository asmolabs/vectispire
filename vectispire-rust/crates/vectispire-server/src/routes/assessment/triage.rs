//! Triage — a person's decision about one issue, or the same decision on several. **A screen's
//! routes**: the body in camelCase, an unknown status or justification named in the refusal; the rules,
//! the four-eyes queue, the refusals' sentences, the audit entry and the SOC's signal are Java's
//! (`IssuesController.triage`/`triageMany`, `IssueDecisionService`, `IssueTriageService`).
//!
//! **Who may decide is two questions.** `Caller<Writer>` says the role may cause effects; which issues
//! the caller may decide on is the caller's visibility, resolved per request and passed to the write,
//! which answers an issue outside it as absent — 404, never 403. Whether the decision settles or waits
//! for a second person is the four-eyes rule, read from the settings at each decision.

use crate::auth::{Caller, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::triage::{
    self, BulkTriageRequest, Decision, InvalidTriage, Refusal, TriageRequest,
};
use vectispire_storage::audit::{Audited, Record};
use vectispire_storage::issues;
use vectispire_storage::triage::{self as store, Approver, TriageFailure, Triaged};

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

/// `POST /api/v1/issues/{id}/triage`: the issue as the decision left it.
pub(in crate::routes) async fn decide(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(id): Path<segment::Id>,
    Body(request): Body<TriageRequest>,
) -> ApiResult<Json<IssueView>> {
    let id = query_param::path_id(&id)?;
    let decision = Decision::decide(&request, &caller.actor(), state.clock.now())?;
    // One id, one issue decided: `decide` answers every id or refuses. A triage can dismiss a finding: a
    // security decision, recorded with what it asked for — in the decision's transaction.
    let audit = |triaged: &[Triaged]| {
        triaged
            .iter()
            .map(|issue| {
                let description = match issue.requested {
                    Some(requested) if issue.endorsed => triage::endorsement_description(requested),
                    _ => triage::audit_description(
                        issue.status,
                        issue.requested,
                        issue.justification,
                    ),
                };
                let record = caller.record(
                    AuditOperation::IssueTriaged,
                    issue.id.to_string(),
                    description,
                );
                match triage::signal([issue.previous.as_str()], issue.status) {
                    Some(event) => record.signalling(event),
                    None => record,
                }
            })
            .collect()
    };
    let written = written(&state, &caller, &[id], decision, audit).await?;
    state.chain(&written.held).await;
    let mut views = issues::find_all(&state.db, &[vectispire_kernel::ids::IssueId(id)]).await?;
    views
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::not_found(Refusal::NotFound.to_string()))
}

/// `POST /api/v1/issues/triage`: the same decision on every issue named, or on none — each checked before
/// the first is written. One audit entry for the action; each issue's history holds its transition.
pub(in crate::routes) async fn decide_many(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Body(request): Body<BulkTriageRequest>,
) -> ApiResult<Json<Vec<IssueView>>> {
    let ids = triage::selection(&request.ids)?;
    let decision = Decision::decide(&request.decision, &caller.actor(), state.clock.now())?;
    let (asked, justification) = (decision.status, decision.justification);
    let audit = |triaged: &[Triaged]| {
        let mut description = triage::bulk_audit_description(asked, ids.len(), justification);
        let endorsed = triaged.iter().filter(|t| t.endorsed).count();
        if endorsed > 0 {
            // A bulk approval by a champion held to endorsing grants nothing it endorsed: said, not left implied.
            description.push_str(&format!(
                "; {endorsed} endorsed, waiting for a CISO or an administrator to grant them"
            ));
        }
        let mut record = caller.record(
            AuditOperation::IssueTriaged,
            format!("{} issues", ids.len()),
            description,
        );
        if let Some(result) = triaged.first().map(|t| t.status)
            && let Some(event) = triage::signal(triaged.iter().map(|t| t.previous.as_str()), result)
        {
            record = record.signalling(event);
        }
        vec![record]
    };
    let written = written(&state, &caller, &ids, decision, audit).await?;
    state.chain(&written.held).await;
    let issue_ids: Vec<vectispire_kernel::ids::IssueId> = ids
        .into_iter()
        .map(vectispire_kernel::ids::IssueId)
        .collect();
    Ok(Json(issues::find_all(&state.db, &issue_ids).await?))
}

/// The decision written on `ids`, queued for approval when the caller cannot settle it alone — an exception
/// always, unless it approves a request somebody else made (lot I §4); a `fixed` when four-eyes says so — in
/// one transaction, every issue checked against the caller's visibility before the first
/// is written.
async fn written(
    state: &AppState,
    caller: &Caller<Writer>,
    ids: &[i64],
    decision: Decision,
    audit: impl Fn(&[Triaged]) -> Vec<Record>,
) -> ApiResult<Audited<Vec<Triaged>>> {
    let four_eyes = store::four_eyes(&state.db).await?;
    let authority = triage::Authority::of(caller.account.role, four_eyes);
    let visible = caller.allowance(state).await?.visibility;
    let approver = Approver {
        id: caller.account.id,
        username: &caller.account.username,
        role: caller.account.role,
    };
    Ok(store::decide(
        &state.db, ids, &visible, &decision, authority, approver, four_eyes, audit,
    )
    .await?)
}
