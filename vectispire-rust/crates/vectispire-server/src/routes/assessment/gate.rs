//! `/api/v1/gate` (a CI contract, kept as Java answers it) and `/api/v1/gate/policies` (the
//! policies screen's).
//!
//! **A verdict is recorded, not only answered**: it joins the register the evidence bundle reads.
//! The only function here that evaluates is the one that records, so no route consults the gate
//! without its answer being kept.
//!
//! **Extract, call, answer**: the verdict's reads, its recording, and the policies' writes with their audit
//! entries are [`crate::gate_service`]'s; the caller of the verdict comes as [`Scoped`], its visibility
//! handed on.

use crate::auth::{Actor, Caller, GovernanceReader, ScanScope, Scoped, SecurityLead, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::gate_service as service;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::api::{
    GatePolicyView, GateRequest, GateResponse, PoliciesResponse, PolicyRequest,
};
use vectispire_domain::gate::{PolicyScope, VerdictQuery};
use vectispire_domain::target::{ScanTarget, TargetKind};

/// `POST /api/v1/gate`. A write account: the auditor, who changes nothing, and the governor, who
/// acts under no rule, write no verdict — nor does a pipeline's key acting for either. A key with the
/// `scan` scope is how a pipeline asks.
pub(in crate::routes) async fn evaluate(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer, ScanScope>,
    Body(body): Body<GateRequest>,
) -> ApiResult<Json<GateResponse>> {
    let query = VerdictQuery::try_from(&body)?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::evaluate(&state, &actor, &allowance, query).await?,
    ))
}

/// `GET /api/v1/gate/policies`: the active versions by kind then target name, and the built-in one.
pub(in crate::routes) async fn policies(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<PoliciesResponse>> {
    Ok(Json(service::policies(&state).await?))
}

/// `repository` or `container` with its id.
fn target_scope(kind: &str, id: &str) -> ApiResult<PolicyScope> {
    let id: i64 = id.parse().map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid id: \"{}\".",
            id.chars().take(64).collect::<String>()
        ))
    })?;
    let kind = TargetKind::from_wire(kind).ok_or_else(|| {
        ApiError::bad_request(format!(
            "Unknown target kind: \"{}\". Use repository or container.",
            kind.chars().take(64).collect::<String>()
        ))
    })?;
    Ok(PolicyScope::Target(ScanTarget::of(kind, id)))
}

/// `PUT /api/v1/gate/policies/global`.
pub(in crate::routes) async fn store_global(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<PolicyRequest>,
) -> ApiResult<Json<GatePolicyView>> {
    let actor = Actor::from(&caller);
    Ok(Json(
        service::store_policy(&state, &actor, PolicyScope::Global, &body).await?,
    ))
}

/// `PUT /api/v1/gate/policies/{kind}/{id}`.
pub(in crate::routes) async fn store_for_target(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Body(body): Body<PolicyRequest>,
) -> ApiResult<Json<GatePolicyView>> {
    let scope = target_scope(&kind, &id)?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::store_policy(&state, &actor, scope, &body).await?,
    ))
}

/// `DELETE /api/v1/gate/policies/{kind}/{id}`: the target inherits again.
pub(in crate::routes) async fn clear(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((kind, id)): Path<(String, segment::Id)>,
) -> ApiResult<StatusCode> {
    let scope = target_scope(&kind, &id)?;
    service::clear(&state, &Actor::from(&caller), scope).await?;
    Ok(StatusCode::NO_CONTENT)
}
