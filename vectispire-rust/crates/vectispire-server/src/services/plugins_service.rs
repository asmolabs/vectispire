//! The scanner plugins' registry (decision 0017, amended) — what `routes::plugins` and the agent's plugin
//! fetch (`routes::agent_plugins`) call. The rules, the refusals and the audit sentences are Java's
//! (`PluginsController`), each change signalled to the SIEM as `PLUGIN_CHANGED` by its operation.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::plugins::PluginManifestRegistryExt;
use vectispire_domain::plugins::{
    InvalidPlugin, PluginActivationView, PluginManifest, PluginView, RegistryRefusal,
    UnreadableManifest, UnsignedWaiver, short_digest,
};
use vectispire_domain::problem::ProblemCode;
use vectispire_storage::plugins::{self as store, Gesture, NewManifest, PluginRow};

/// A stored row that is not a manifest at all was written by no Vectispire: Java answers it with
/// a 500 (`IllegalStateException`), and so does this — the cause in the log, not in the answer.
impl From<UnreadableManifest> for ApiError {
    fn from(error: UnreadableManifest) -> Self {
        Self::internal(&error)
    }
}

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

/// The registry by id, all of it or one page.
pub(crate) async fn list(
    state: &AppState,
    window: Option<ListWindow>,
) -> ApiResult<Vec<PluginView>> {
    let every = store::list(&state.db).await?;
    let rows = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    views(state, rows).await
}

/// One plugin, or the registry's 404.
pub(crate) async fn get(state: &AppState, id: &str) -> ApiResult<PluginView> {
    let row = store::find(&state.db, id)
        .await?
        .ok_or_else(|| unknown(id))?;
    view(state, row).await
}

/// The manifest `id` and `digest` name together — the current one or an older one a queued task still
/// names. A reference no plugin ever had, or a row edited in the database, is a 404: the agent then
/// reports the plugin absent, and never runs something else in its place.
pub(crate) async fn manifest(
    state: &AppState,
    id: &str,
    digest: &str,
) -> ApiResult<PluginManifest> {
    let stored = store::manifest(&state.db, id, digest).await?;
    let manifest = match stored {
        Some(stored) => PluginManifest::named_by(&stored, digest)?,
        None => None,
    };
    manifest.ok_or_else(|| ApiError::not_found(format!("No plugin {id} with manifest {digest}.")))
}

/// The manifest as stored: its digest, its id and name, and the JSON as Jackson writes it.
fn stored(manifest: &PluginManifest) -> ApiResult<(String, String)> {
    let json = vectispire_kernel::jackson_json::to_jackson_string(manifest);
    Ok((manifest.digest().as_str().to_owned(), json))
}

/// A new id, enabled; an id is never reused.
pub(crate) async fn register(
    state: &AppState,
    actor: &Actor,
    manifest: PluginManifest,
) -> ApiResult<PluginView> {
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
        &actor.username,
        state.clock.now(),
    )
    .await?
    .map_err(|_| RegistryRefusal::Taken(id.clone()))?;
    state
        .audit(actor.record(
            AuditOperation::PluginRegistered,
            id.clone(),
            format!("Plugin \"{id}\" registered: {}", manifest.audit_summary()),
        ))
        .await;
    view(state, row).await
}

/// A new manifest under the same id — a new image keeps the id, and with it every issue's triage. The
/// same manifest again records nothing.
pub(crate) async fn update(
    state: &AppState,
    actor: &Actor,
    id: String,
    manifest: PluginManifest,
) -> ApiResult<PluginView> {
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
        &actor.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    if let Some(previous) = previous {
        state
            .audit(actor.record(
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
    view(state, row).await
}

/// Disabling stops every activation from the next scan without forgetting them. Repeating it records
/// nothing.
pub(crate) async fn set_enabled(
    state: &AppState,
    actor: &Actor,
    id: String,
    enabled: bool,
) -> ApiResult<PluginView> {
    let (row, changed) = store::apply(
        &state.db,
        &id,
        Gesture::Enabled(enabled),
        &actor.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    if changed {
        state
            .audit(actor.record(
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
    view(state, row).await
}

/// The plugin runs unsigned from the next scan on every executor requiring a signer; a declared signer is
/// verified all the same. Signalled to the SIEM. `reason` is the justification, already judged
/// (`plugins::waiver_justification`).
pub(crate) async fn waive_signature(
    state: &AppState,
    actor: &Actor,
    id: String,
    reason: &str,
) -> ApiResult<PluginView> {
    let (row, changed) = store::apply(
        &state.db,
        &id,
        Gesture::Waive(reason),
        &actor.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    let plugin = view(state, row).await?;
    if changed {
        let declares_signer = plugin
            .manifest
            .as_ref()
            .is_some_and(|m| m.signature().is_some());
        state
            .audit(actor.record(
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
    Ok(plugin)
}

/// Withdraws the waiver: 404 when there is none to withdraw.
pub(crate) async fn revoke_signature_waiver(
    state: &AppState,
    actor: &Actor,
    id: String,
) -> ApiResult<PluginView> {
    let (row, changed) = store::apply(
        &state.db,
        &id,
        Gesture::Revoke,
        &actor.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(&id))?;
    if !changed {
        return Err(RegistryRefusal::NoWaiver(id).into());
    }
    state
        .audit(actor.record(
            AuditOperation::PluginSignatureWaiverRevoked,
            id.clone(),
            format!(
                "Plugin \"{id}\" no longer runs unsigned: from the next scan an executor requiring a signer refuses it until its manifest declares one."
            ),
        ))
        .await;
    view(state, row).await
}

/// The projects a plugin is switched on for — 404 for a plugin that does not exist, **before the window is
/// read**: that is why the window comes as asked (`limit`, `offset`) and is judged here.
pub(crate) async fn projects(
    state: &AppState,
    id: &str,
    limit: Option<i64>,
    offset: Option<i64>,
) -> ApiResult<Vec<PluginActivationView>> {
    if store::find(&state.db, id).await?.is_none() {
        return Err(unknown(id));
    }
    let window = ListWindow::requested(limit, offset)?;
    let every = store::activations_of(&state.db, id).await?;
    Ok(match window {
        Some(window) => window.cut(&every),
        None => every,
    })
}

// ------------------------------------------------------------------ `/api/v1/projects/{id}/plugins`

/// The project a path names, or Java's 404.
async fn require_project(state: &AppState, id: i64) -> ApiResult<String> {
    vectispire_storage::sarif_sources::project_name(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("No project {id}.")))
}

/// The plugins switched on for the project, by id — the project's 404 before the window is read, as
/// [`projects`].
pub(crate) async fn project_plugins(
    state: &AppState,
    project: i64,
    limit: Option<i64>,
    offset: Option<i64>,
) -> ApiResult<Vec<PluginActivationView>> {
    require_project(state, project).await?;
    let window = ListWindow::requested(limit, offset)?;
    let every = store::activations_for(&state.db, project).await?;
    Ok(match window {
        Some(window) => window.cut(&every),
        None => every,
    })
}

/// Switches a plugin on for a project — the same decision as activating a rule set, scoped to one project.
/// A disabled plugin may be switched on: it runs once enabled.
pub(crate) async fn activate_for_project(
    state: &AppState,
    actor: &Actor,
    project: i64,
    plugin: &str,
) -> ApiResult<PluginActivationView> {
    let name = require_project(state, project).await?;
    let (view, created) = store::activate(
        &state.db,
        plugin,
        project,
        &actor.username,
        state.clock.now(),
    )
    .await?
    .ok_or_else(|| unknown(plugin))?;
    if created {
        state
            .audit(actor.record(
                AuditOperation::PluginActivated,
                format!("{plugin}@{project}"),
                format!(
                    "Plugin \"{plugin}\" switched on for project \"{name}\" ({project}): it reads that project's repositories from the next scan."
                ),
            ))
            .await;
    }
    Ok(view)
}

/// Switches a plugin off for a project: 404 when it was not on; its issues stay.
pub(crate) async fn deactivate_for_project(
    state: &AppState,
    actor: &Actor,
    project: i64,
    plugin: &str,
) -> ApiResult<()> {
    let name = require_project(state, project).await?;
    if !store::deactivate(&state.db, plugin, project).await? {
        return Err(ApiError::not_found(format!(
            "Plugin \"{plugin}\" is not switched on for project {project}."
        )));
    }
    state
        .audit(actor.record(
            AuditOperation::PluginDeactivated,
            format!("{plugin}@{project}"),
            format!(
                "Plugin \"{plugin}\" switched off for project \"{name}\" ({project}); its open issues are left as they are."
            ),
        ))
        .await;
    Ok(())
}
