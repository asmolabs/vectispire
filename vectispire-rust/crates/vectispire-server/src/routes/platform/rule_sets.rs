//! `/api/v1/rule-sets` — uploading Semgrep rule sets and choosing which one runs beside the bundled
//! rules (Java's `RuleSetsController`). Read by the governance readers, changed by the security leads,
//! audited as Java audits it. **A screen's routes**: camelCase, `ListWindow` paging; the rules, the
//! sentences and the content hash — a stored, agent-visible value — are Java's.
//!
//! **Upload and activation are two calls**: activation is the destructive one, refused unless it carries
//! back the number of open issues it resolves (409 `rule-set-activation-loses-issues`, the count read
//! again in the activation's own transaction).
//!
//! **The upstream catalogue** is previewed and imported through the outbound door (`crate::rule_catalogue`):
//! the acceptance is bound to the licence's digest, and the import lands as a set beside an uploaded one,
//! audited alike and never activated. An upstream that cannot be reached answers 502 with its reason.
//!
//! **The audit and low-confidence rules are left out by default**, rule by rule, from an import as Java leaves
//! them out (`e1df7550e`) — and from an upload, which Java keeps whole: the answer says how many were left out,
//! and `includeAuditRules` / `includeLowConfidenceRules` keep them.
//!
//! All of it is [`crate::rule_sets_service`]'s: a handler parses the path's id, calls it and answers.

use crate::auth::{Caller, GovernanceReader, SecurityLead};
use crate::error::ApiResult;
use crate::extract::{Body, OptionalBody, Params};
use crate::routes::accounts::{ListQuery, path_id};
use crate::rule_sets_service as service;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Serialize;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::rule_catalogue::{CataloguePreview, CatalogueRequest};
use vectispire_domain::rule_set::{
    ActivateRequest, Activated, Coverage, DeactivateRequest, RuleSetSummary, TriageImpact,
    UploadRequest, Uploaded,
};

/// `GET /api/v1/rule-sets`: newest first, without their rules.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RuleSetSummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `POST /api/v1/rule-sets`: stored, never activated — the audit and low-confidence rules left out unless
/// the request keeps them.
pub(in crate::routes) async fn upload(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<UploadRequest>,
) -> ApiResult<(StatusCode, Json<Uploaded>)> {
    let uploaded = service::upload(&state, &caller, body).await?;
    Ok((StatusCode::CREATED, Json(uploaded)))
}

/// `GET /api/v1/rule-sets/coverage`: whether the installed rules reach the ecosystems in the estate.
pub(in crate::routes) async fn coverage(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Coverage>> {
    Ok(Json(service::coverage(&state).await?))
}

/// `GET /api/v1/rule-sets/{id}/impact`: what activating the set would cost — said before the button.
pub(in crate::routes) async fn impact(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<TriageImpact>> {
    let id = path_id(&raw, "rule set")?;
    Ok(Json(service::impact(&state, id).await?))
}

/// `GET /api/v1/rule-sets/deactivate/impact`: what returning to the bundled rules alone would cost.
pub(in crate::routes) async fn deactivation_impact(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<TriageImpact>> {
    Ok(Json(service::deactivation_impact(&state).await?))
}

/// `POST /api/v1/rule-sets/{id}/activate`: refused unless the loss it causes is the one accepted.
pub(in crate::routes) async fn activate(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<ActivateRequest>,
) -> ApiResult<Json<Activated>> {
    let id = path_id(&raw, "rule set")?;
    let request = body.unwrap_or_default();
    Ok(Json(
        service::activate(&state, &caller, id, &request).await?,
    ))
}

/// `POST /api/v1/rule-sets/deactivate`'s answer: no set is active.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub(in crate::routes) struct Deactivated {
    active: Option<i64>,
}

/// `POST /api/v1/rule-sets/deactivate`: back to the bundled rules alone, refused like an activation.
pub(in crate::routes) async fn deactivate(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    OptionalBody(body): OptionalBody<DeactivateRequest>,
) -> ApiResult<Json<Deactivated>> {
    let request = body.unwrap_or_default();
    service::deactivate(&state, &caller, &request).await?;
    Ok(Json(Deactivated { active: None }))
}

/// `GET /api/v1/rule-sets/catalogue`: what the upstream holds at the head of `main`, and under what terms —
/// fetched, not remembered: the licence is read from the archive, kept ten minutes. A security lead's, as the
/// import is: answering costs a download.
pub(in crate::routes) async fn catalogue(
    State(state): State<AppState>,
    _caller: Caller<SecurityLead>,
) -> ApiResult<Json<CataloguePreview>> {
    Ok(Json(service::catalogue(&state).await?))
}

/// `POST /api/v1/rule-sets/catalogue`: fetches again, refuses unless the commit and the licence are still the
/// ones read, and stores the chosen languages as a set. Does not activate: a fetched set destroys triage
/// exactly as an uploaded one can, and goes through the same impact preview.
pub(in crate::routes) async fn import_catalogue(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<CatalogueRequest>,
) -> ApiResult<(StatusCode, Json<Uploaded>)> {
    let uploaded = service::import_catalogue(&state, &caller, &body).await?;
    Ok((StatusCode::CREATED, Json(uploaded)))
}
