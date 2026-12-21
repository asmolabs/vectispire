//! `/api/v1/plugins` — the scanner plugins' registry (decision 0017, amended; Java's `PluginsController`).
//! **Registering and changing a plugin is the platform governor's alone**: a plugin is third-party code
//! that reads the source of every project it is switched on for, and deciding that such code may exist
//! here is a rule. Reading the registry is any account's; which projects a plugin reads is governance.
//! There is no delete: an id names every issue the plugin ever opened.
//!
//! **A screen's routes**: camelCase views, `ListWindow` paging, 201 on a registration; the manifest keeps
//! its own spelling — it is the document the governor writes and the agent fetches, hashed into its
//! digest. The rules, the refusals and the audit sentences are Java's, each change signalled to the SIEM
//! as `PLUGIN_CHANGED` by its operation — all of it [`crate::plugins_service`]'s, which holds the reads and
//! the writes; a handler parses, calls it and answers.

use crate::auth::{Actor, AnyAccount, Caller, GovernanceReader, PlatformGovernor};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params};
use crate::plugins_service as service;
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::plugins::{
    EnabledRequest, PluginActivationView, PluginManifest, PluginView, WaiverRequest,
    waiver_justification,
};

/// `GET /api/v1/plugins`: by id, all of them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<PluginView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `GET /api/v1/plugins/{id}`.
pub(in crate::routes) async fn get(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
    Path(id): Path<String>,
) -> ApiResult<Json<PluginView>> {
    Ok(Json(service::get(&state, &id).await?))
}

/// `POST /api/v1/plugins`: a new id, enabled; an id is never reused.
pub(in crate::routes) async fn register(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Body(manifest): Body<PluginManifest>,
) -> ApiResult<(StatusCode, Json<PluginView>)> {
    let plugin = service::register(&state, &Actor::from(&caller), manifest).await?;
    Ok((StatusCode::CREATED, Json(plugin)))
}

/// `PUT /api/v1/plugins/{id}`: a new manifest under the same id — a new image keeps the id, and with it
/// every issue's triage. The same manifest again records nothing.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
    Body(manifest): Body<PluginManifest>,
) -> ApiResult<Json<PluginView>> {
    Ok(Json(
        service::update(&state, &Actor::from(&caller), id, manifest).await?,
    ))
}

/// `PUT /api/v1/plugins/{id}/enabled`: disabling stops every activation from the next scan without
/// forgetting them. Repeating it records nothing.
pub(in crate::routes) async fn set_enabled(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
    Body(body): Body<EnabledRequest>,
) -> ApiResult<Json<PluginView>> {
    let enabled = body
        .enabled
        .ok_or_else(|| ApiError::bad_request("Say whether the plugin is enabled."))?;
    Ok(Json(
        service::set_enabled(&state, &Actor::from(&caller), id, enabled).await?,
    ))
}

/// `PUT /api/v1/plugins/{id}/unsigned-waiver`: the plugin runs unsigned from the next scan on every
/// executor requiring a signer; a declared signer is verified all the same. Signalled to the SIEM.
pub(in crate::routes) async fn waive_signature(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
    OptionalBody(body): OptionalBody<WaiverRequest>,
) -> ApiResult<Json<PluginView>> {
    let reason = waiver_justification(body.and_then(|b| b.justification).as_deref())?;
    Ok(Json(
        service::waive_signature(&state, &Actor::from(&caller), id, &reason).await?,
    ))
}

/// `DELETE /api/v1/plugins/{id}/unsigned-waiver`: 404 when there is none to withdraw.
pub(in crate::routes) async fn revoke_signature_waiver(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
) -> ApiResult<Json<PluginView>> {
    Ok(Json(
        service::revoke_signature_waiver(&state, &Actor::from(&caller), id).await?,
    ))
}

/// `GET /api/v1/plugins/{id}/projects`: governance — 404 for a plugin that does not exist, before the
/// window is read (so the service is handed the window as asked).
pub(in crate::routes) async fn projects(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(id): Path<String>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<PluginActivationView>>> {
    Ok(Json(
        service::projects(&state, &id, query.limit, query.offset).await?,
    ))
}

// ------------------------------------------------------------------ `/api/v1/projects/{id}/plugins`

/// `GET /api/v1/projects/{id}/plugins`: governance — the plugins switched on for the project, by id.
pub(in crate::routes) async fn project_plugins(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<PluginActivationView>>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    Ok(Json(
        service::project_plugins(&state, project, query.limit, query.offset).await?,
    ))
}

/// `PUT /api/v1/projects/{id}/plugins/{pluginId}`: the security lead's — the same decision as activating
/// a rule set, scoped to one project. A disabled plugin may be switched on: it runs once enabled.
pub(in crate::routes) async fn activate_for_project(
    State(state): State<AppState>,
    caller: Caller<crate::auth::SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<Json<PluginActivationView>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    Ok(Json(
        service::activate_for_project(&state, &Actor::from(&caller), project, &plugin).await?,
    ))
}

/// `DELETE /api/v1/projects/{id}/plugins/{pluginId}`: 404 when it was not on; its issues stay.
pub(in crate::routes) async fn deactivate_for_project(
    State(state): State<AppState>,
    caller: Caller<crate::auth::SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<StatusCode> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    service::deactivate_for_project(&state, &Actor::from(&caller), project, &plugin).await?;
    Ok(StatusCode::NO_CONTENT)
}
