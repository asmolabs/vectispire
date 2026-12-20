//! `/api/v1/plugins` — the scanner plugins' registry (decision 0017, amended; Java's `PluginsController`).
//! **Registering and changing a plugin is the platform governor's alone**: a plugin is third-party code
//! that reads the source of every project it is switched on for, and deciding that such code may exist
//! here is a rule. Reading the registry is any account's; which projects a plugin reads is governance.
//! There is no delete: an id names every issue the plugin ever opened.
//!
//! **A screen's routes**: camelCase views, `ListWindow` paging, 201 on a registration; the manifest keeps
//! its own spelling — it is the document the governor writes and the agent fetches, hashed into its
//! digest. The rules, the refusals and the audit sentences are Java's, each change signalled to the SIEM
//! as `PLUGIN_CHANGED` by its operation.

use crate::auth::{AnyAccount, Caller, GovernanceReader, PlatformGovernor};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params};
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::plugins::PluginManifestRegistryExt;
use vectispire_domain::plugins::{
    EnabledRequest, InvalidPlugin, PluginActivationView, PluginManifest, PluginView,
    RegistryRefusal, UnsignedWaiver, WaiverRequest, short_digest, waiver_justification,
};
use vectispire_domain::problem::ProblemCode;
use vectispire_storage::plugins::{self as store, Gesture, NewManifest, PluginRow};

impl From<InvalidPlugin> for ApiError {
    fn from(error: InvalidPlugin) -> Self {
        Self::bad_request(error.0)
    }
}

impl From<RegistryRefusal> for ApiError {
    fn from(refusal: RegistryRefusal) -> Self {
        match refusal {
            RegistryRefusal::Taken(_) => Self::new(
                StatusCode::CONFLICT,
                ProblemCode::PluginConflict,
                refusal.to_string(),
            ),
            RegistryRefusal::IdChanged { .. } => Self::bad_request(refusal.to_string()),
            RegistryRefusal::Unknown(_) | RegistryRefusal::NoWaiver(_) => {
                Self::not_found(refusal.to_string())
            }
        }
    }
}

fn unknown(id: &str) -> ApiError {
    RegistryRefusal::Unknown(id.to_owned()).into()
}

/// The views of `rows`, their manifests read in one statement.
async fn views(state: &AppState, rows: Vec<PluginRow>) -> ApiResult<Vec<PluginView>> {
    let digests: Vec<&str> = rows.iter().map(|r| r.manifest_digest.as_str()).collect();
    let manifests: BTreeMap<String, String> = store::manifests(&state.db, &digests)
        .await?
        .into_iter()
        .collect();
    rows.into_iter()
        .map(|row| {
            let manifest = manifests
                .get(&row.manifest_digest)
                .map(|json| PluginManifest::read(json))
                .transpose()
                .map_err(|e| ApiError::internal(&e))?;
            Ok(PluginView {
                id: row.id,
                name: row.name,
                manifest,
                manifest_digest: row.manifest_digest,
                enabled: row.enabled,
                created_at: row.created_at,
                created_by: row.created_by,
                updated_at: row.updated_at,
                updated_by: row.updated_by,
                unsigned_waiver: row.unsigned_waiver.map(|justification| UnsignedWaiver {
                    justification,
                    waived_by: row.unsigned_waived_by,
                    waived_at: row.unsigned_waived_at,
                }),
            })
        })
        .collect()
}

async fn view(state: &AppState, row: PluginRow) -> ApiResult<PluginView> {
    views(state, vec![row])
        .await?
        .pop()
        .ok_or_else(|| ApiError::internal(&"a plugin's view went missing"))
}

/// `GET /api/v1/plugins`: by id, all of them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<PluginView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::list(&state.db).await?;
    let rows = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    Ok(Json(views(&state, rows).await?))
}

/// `GET /api/v1/plugins/{id}`.
pub(in crate::routes) async fn get(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
    Path(id): Path<String>,
) -> ApiResult<Json<PluginView>> {
    let row = store::find(&state.db, &id)
        .await?
        .ok_or_else(|| unknown(&id))?;
    Ok(Json(view(&state, row).await?))
}

/// The manifest as stored: its digest, its id and name, and the JSON as Jackson writes it.
fn stored(manifest: &PluginManifest) -> ApiResult<(String, String)> {
    let json = vectispire_kernel::jackson_json::to_jackson_string(manifest);
    Ok((manifest.digest().as_str().to_owned(), json))
}

/// `POST /api/v1/plugins`: a new id, enabled; an id is never reused.
pub(in crate::routes) async fn register(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Body(manifest): Body<PluginManifest>,
) -> ApiResult<(StatusCode, Json<PluginView>)> {
    manifest.validated_for_registration()?;
    let id = manifest.id().unwrap_or_default().to_owned();
    let (digest, json) = stored(&manifest)?;
    let row = store::register(
        &state.db,
        NewManifest {
            digest: &digest,
            plugin_id: &id,
            name: manifest.name().unwrap_or_default(),
            json: &json,
        },
        &caller.account.username,
        state.clock.now(),
    )
    .await?
    .map_err(|_| RegistryRefusal::Taken(id.clone()))?;
    state
        .audit(caller.record(
            AuditOperation::PluginRegistered,
            id.clone(),
            format!("Plugin \"{id}\" registered: {}", manifest.audit_summary()),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(view(&state, row).await?)))
}

/// `PUT /api/v1/plugins/{id}`: a new manifest under the same id — a new image keeps the id, and with it
/// every issue's triage. The same manifest again records nothing.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
    Body(manifest): Body<PluginManifest>,
) -> ApiResult<Json<PluginView>> {
    manifest.validated_for_registration()?;
    let manifest_id = manifest.id().unwrap_or_default();
    if manifest_id != id {
        return Err(RegistryRefusal::IdChanged {
            manifest: manifest_id.to_owned(),
            path: id,
        }
        .into());
    }
    let (digest, json) = stored(&manifest)?;
    let (row, previous) = store::update(
        &state.db,
        NewManifest {
            digest: &digest,
            plugin_id: &id,
            name: manifest.name().unwrap_or_default(),
            json: &json,
        },
        &caller.account.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    if let Some(previous) = previous {
        state
            .audit(caller.record(
                AuditOperation::PluginUpdated,
                id.clone(),
                format!(
                    "Plugin \"{id}\" updated from manifest {}: {}",
                    short_digest(Some(&previous)),
                    manifest.audit_summary()
                ),
            ))
            .await;
    }
    Ok(Json(view(&state, row).await?))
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
    let (row, changed) = store::apply(
        &state.db,
        &id,
        Gesture::Enabled(enabled),
        &caller.account.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    if changed {
        state
            .audit(caller.record(
                AuditOperation::PluginEnabledChanged,
                id.clone(),
                format!(
                    "Plugin \"{id}\" {}: its activations {} from the next scan.",
                    if enabled { "enabled" } else { "disabled" },
                    if enabled { "run again" } else { "stop" }
                ),
            ))
            .await;
    }
    Ok(Json(view(&state, row).await?))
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
    let (row, changed) = store::apply(
        &state.db,
        &id,
        Gesture::Waive(&reason),
        &caller.account.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    let plugin = view(&state, row).await?;
    if changed {
        let declares_signer = plugin
            .manifest
            .as_ref()
            .is_some_and(|m| m.signature().is_some());
        state
            .audit(caller.record(
                AuditOperation::PluginSignatureWaived,
                id.clone(),
                format!(
                    "Plugin \"{id}\" may run unsigned from the next scan (manifest {}, {}), justified as: {reason}",
                    short_digest(Some(&plugin.manifest_digest)),
                    if declares_signer {
                        "which declares a signer, still verified"
                    } else {
                        "no signer declared"
                    }
                ),
            ))
            .await;
    }
    Ok(Json(plugin))
}

/// `DELETE /api/v1/plugins/{id}/unsigned-waiver`: 404 when there is none to withdraw.
pub(in crate::routes) async fn revoke_signature_waiver(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
) -> ApiResult<Json<PluginView>> {
    let (row, changed) = store::apply(
        &state.db,
        &id,
        Gesture::Revoke,
        &caller.account.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    if !changed {
        return Err(RegistryRefusal::NoWaiver(id).into());
    }
    state
        .audit(caller.record(
            AuditOperation::PluginSignatureWaiverRevoked,
            id.clone(),
            format!(
                "Plugin \"{id}\" no longer runs unsigned: from the next scan an executor requiring a signer refuses it until its manifest declares one."
            ),
        ))
        .await;
    Ok(Json(view(&state, row).await?))
}

/// `GET /api/v1/plugins/{id}/projects`: governance — 404 for a plugin that does not exist, before the
/// window is read.
pub(in crate::routes) async fn projects(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(id): Path<String>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<PluginActivationView>>> {
    if store::find(&state.db, &id).await?.is_none() {
        return Err(unknown(&id));
    }
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::activations_of(&state.db, &id).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

// ------------------------------------------------------------------ `/api/v1/projects/{id}/plugins`

/// The project a path names, or Java's 404.
async fn require_project(state: &AppState, id: i64) -> ApiResult<String> {
    vectispire_storage::sarif_sources::project_name(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("No project {id}.")))
}

/// `GET /api/v1/projects/{id}/plugins`: governance — the plugins switched on for the project, by id.
pub(in crate::routes) async fn project_plugins(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<PluginActivationView>>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    require_project(&state, project).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::activations_for(&state.db, project).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

/// `PUT /api/v1/projects/{id}/plugins/{pluginId}`: the security lead's — the same decision as activating
/// a rule set, scoped to one project. A disabled plugin may be switched on: it runs once enabled.
pub(in crate::routes) async fn activate_for_project(
    State(state): State<AppState>,
    caller: Caller<crate::auth::SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<Json<PluginActivationView>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    let name = require_project(&state, project).await?;
    let (view, created) = store::activate(
        &state.db,
        &plugin,
        project,
        &caller.account.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&plugin))?;
    if created {
        state
            .audit(caller.record(
                AuditOperation::PluginActivated,
                format!("{plugin}@{project}"),
                format!(
                    "Plugin \"{plugin}\" switched on for project \"{name}\" ({project}): it reads that project's repositories from the next scan."
                ),
            ))
            .await;
    }
    Ok(Json(view))
}

/// `DELETE /api/v1/projects/{id}/plugins/{pluginId}`: 404 when it was not on; its issues stay.
pub(in crate::routes) async fn deactivate_for_project(
    State(state): State<AppState>,
    caller: Caller<crate::auth::SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<StatusCode> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    let name = require_project(&state, project).await?;
    if !store::deactivate(&state.db, &plugin, project).await? {
        return Err(ApiError::not_found(format!(
            "Plugin \"{plugin}\" is not switched on for project {project}."
        )));
    }
    state
        .audit(caller.record(
            AuditOperation::PluginDeactivated,
            format!("{plugin}@{project}"),
            format!(
                "Plugin \"{plugin}\" switched off for project \"{name}\" ({project}); its open issues are left as they are."
            ),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
