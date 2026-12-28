//! Triage — a person's decision about one issue, or the same decision on several. **A screen's
//! routes**: the body in camelCase, an unknown status or justification named in the refusal; the rules,
//! the four-eyes queue, the refusals' sentences, the audit entry and the SOC's signal are Java's
//! (`IssuesController.triage`/`triageMany`, `IssueDecisionService`, `IssueTriageService`).
//!
//! **Who may decide is two questions.** `Caller<Writer>` says the role may cause effects; which issues
//! the caller may decide on is the caller's visibility, resolved per request and passed to the write,
//! which answers an issue outside it as absent — 404, never 403. Whether the decision settles or waits
//! for a second person is the four-eyes rule, read from the settings at each decision.
//!
//! **Extract, call, answer**: the decision, its refusals in order, the write and its audit entries are
//! [`crate::triage_service`]'s; the sentences are `vectispire_domain::triage`'s. The caller comes as
//! [`Scoped`], its visibility handed on.

use crate::auth::{Actor, Scoped, Writer};
use crate::error::ApiResult;
use crate::extract::Body;
use crate::segment;
use crate::state::AppState;
use crate::triage_service as service;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::query_param;
use vectispire_domain::triage::{BulkTriageRequest, TriageRequest};

/// `POST /api/v1/issues/{id}/triage`: the issue as the decision left it.
pub(in crate::routes) async fn decide(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(id): Path<segment::Id>,
    Body(request): Body<TriageRequest>,
) -> ApiResult<Json<IssueView>> {
    let id = query_param::path_id(&id)?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::decide(&state, &actor, &allowance, id, &request).await?,
    ))
}

/// `POST /api/v1/issues/triage`: the same decision on every issue named, or on none — each checked before
/// the first is written. One audit entry for the action; each issue's history holds its transition.
pub(in crate::routes) async fn decide_many(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Body(request): Body<BulkTriageRequest>,
) -> ApiResult<Json<Vec<IssueView>>> {
    let actor = Actor::from(&caller);
    Ok(Json(
        service::decide_many(&state, &actor, &allowance, &request).await?,
    ))
}
