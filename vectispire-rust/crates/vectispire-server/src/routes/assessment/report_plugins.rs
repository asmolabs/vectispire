//! `/api/v1/report-plugins` — the report plugins' registry (decision 0035 §4; Java's
//! `ReportPluginsController`). **Reading it is governance**: a report plugin's manifests, approvals and
//! withdrawals are how the platform decides which code may produce documents under its key. Writing it
//! is the platform governor's; approving a digest is any governance writer's but its registrant's — and
//! not an account the registrant administered, or that administered the registrant, within the window.
//!
//! **A screen's routes**: camelCase views, `ListWindow` paging, 201 on a registration; the manifest keeps
//! its own spelling — the document the governor writes, whose digest an approval and a document's
//! provenance name. The refusals carry their cause as the problem's code (`report-plugin-four-eyes`…);
//! each change signals `REPORT_PLUGIN_CHANGED` to the SIEM by its operation.
//!
//! The registry's reads and writes, the project's refusal and the audit entries are
//! `report_plugins_service`'s.

use crate::auth::{
    Actor, AnyAccount, Caller, GovernanceReader, PlatformGovernor, Scoped, SecurityLead,
};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params};
use crate::report_plugins_service as service;
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::report_plugins::{
    EnabledRequest, ReportPluginActivationView, ReportPluginManifest, ReportPluginView,
    WithdrawalRequest, withdrawal_justification,
};

/// `GET /api/v1/report-plugins`: by id, each with its manifests' history.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ReportPluginView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `GET /api/v1/report-plugins/{id}`.
pub(in crate::routes) async fn get(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(id): Path<String>,
) -> ApiResult<Json<ReportPluginView>> {
    Ok(Json(service::get(&state, id).await?))
}

/// `POST /api/v1/report-plugins`: a new id; approved at once with four-eyes off, pending otherwise.
pub(in crate::routes) async fn register(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Body(manifest): Body<ReportPluginManifest>,
) -> ApiResult<(StatusCode, Json<ReportPluginView>)> {
    let view = service::register(&state, &Actor::from(&caller), &manifest).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `PUT /api/v1/report-plugins/{id}`: a new manifest under the same id. The pending or approved manifest
/// again changes nothing and records nothing.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
    Body(manifest): Body<ReportPluginManifest>,
) -> ApiResult<Json<ReportPluginView>> {
    Ok(Json(
        service::update(&state, &Actor::from(&caller), id, &manifest).await?,
    ))
}

/// `POST /api/v1/report-plugins/{id}/manifests/{digest}/approval`.
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((id, digest)): Path<(String, String)>,
) -> ApiResult<Json<ReportPluginView>> {
    Ok(Json(
        service::approve(&state, &Actor::from(&caller), &id, &digest).await?,
    ))
}

/// `POST /api/v1/report-plugins/{id}/manifests/{digest}/withdrawal`: the digest never runs again and
/// cannot be registered again; its documents stay, served as withdrawn.
pub(in crate::routes) async fn withdraw(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path((id, digest)): Path<(String, String)>,
    OptionalBody(body): OptionalBody<WithdrawalRequest>,
) -> ApiResult<Json<ReportPluginView>> {
    let reason = withdrawal_justification(body.and_then(|b| b.justification).as_deref())?;
    Ok(Json(
        service::withdraw(&state, &Actor::from(&caller), &id, &digest, &reason).await?,
    ))
}

/// `PUT /api/v1/report-plugins/{id}/enabled`: disabling stops every activation from rendering without
/// forgetting them. Repeating it records nothing.
pub(in crate::routes) async fn set_enabled(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
    OptionalBody(body): OptionalBody<EnabledRequest>,
) -> ApiResult<Json<ReportPluginView>> {
    let enabled = body
        .and_then(|b| b.enabled)
        .ok_or_else(|| ApiError::bad_request("Say whether the report plugin is enabled."))?;
    Ok(Json(
        service::set_enabled(&state, &Actor::from(&caller), &id, enabled).await?,
    ))
}

// ------------------------------------------------------------------ `/api/v1/projects/{id}/report-plugins`

/// `GET /api/v1/projects/{id}/report-plugins`.
pub(in crate::routes) async fn project_plugins(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ReportPluginActivationView>>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    Ok(Json(
        service::project_plugins(&state, &allowance, project, query.limit, query.offset).await?,
    ))
}

/// `PUT /api/v1/projects/{id}/report-plugins/{pluginId}`: refused for a plugin with no approved manifest.
pub(in crate::routes) async fn activate_for_project(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<Json<ReportPluginActivationView>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::activate_for_project(&state, &actor, &allowance, project, &plugin).await?,
    ))
}

/// `DELETE /api/v1/projects/{id}/report-plugins/{pluginId}`: 404 when it was not on.
pub(in crate::routes) async fn deactivate_for_project(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<StatusCode> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    let actor = Actor::from(&caller);
    service::deactivate_for_project(&state, &actor, &allowance, project, &plugin).await?;
    Ok(StatusCode::NO_CONTENT)
}
