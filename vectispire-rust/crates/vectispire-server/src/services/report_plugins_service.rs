//! The report plugins' registry and a project's activations — what `routes::report_plugins` calls (decision
//! 0035 §4; Java's `ReportPluginsService`). **Reading it is governance**: a report plugin's manifests,
//! approvals and withdrawals are how the platform decides which code may produce documents under its key.
//! Writing it is the platform governor's; approving a digest is any governance writer's but its
//! registrant's — and not an account the registrant administered, or that administered the registrant,
//! within the window.
//!
//! The refusals carry their cause as the problem's code (`report-plugin-four-eyes`…); each change is audited
//! after its write, and signals `REPORT_PLUGIN_CHANGED` to the SIEM by its operation. **A project's
//! activations are reached through the caller's [`Allowance`]**: a project the caller does not see whole is
//! the 404 of an absent one, judged before the page or the plugin.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::project_scope::require_whole_project;
use crate::state::AppState;
use axum::http::StatusCode;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::report_plugins::ReportPluginManifestExt;
use vectispire_domain::report_plugins::{
    ReportPluginActivationView, ReportPluginManifest, ReportPluginManifestView,
    ReportPluginRefusal, ReportPluginView, not_independent, update_description,
};
use vectispire_storage::report_plugins::{
    self as store, ApprovalRefused, NewManifest, Person, PluginRow,
};
use vectispire_storage::triage as four_eyes_store;
use vectispire_storage::visibility::Allowance;

impl From<ReportPluginRefusal> for ApiError {
    fn from(refusal: ReportPluginRefusal) -> Self {
        let status = StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::CONFLICT);
        let base = ProblemCode::for_status(refusal.status()).unwrap_or(ProblemCode::Conflict);
        Self {
            code: refusal.code().to_owned(),
            ..Self::new(status, base, refusal.to_string())
        }
    }
}

/// The views of `rows`, their manifests' history read in one statement.
async fn views(state: &AppState, rows: Vec<PluginRow>) -> ApiResult<Vec<ReportPluginView>> {
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let mut history: BTreeMap<String, Vec<ReportPluginManifestView>> = BTreeMap::new();
    for (plugin, manifest) in store::history(&state.db, &ids).await? {
        history.entry(plugin).or_default().push(manifest);
    }
    Ok(rows
        .into_iter()
        .map(|row| ReportPluginView {
            manifests: history.remove(&row.id).unwrap_or_default(),
            id: row.id,
            name: row.name,
            approved_digest: row.approved_digest,
            pending_digest: row.pending_digest,
            enabled: row.enabled,
            created_at: row.created_at,
            created_by: row.created_by,
            updated_at: row.updated_at,
            updated_by: row.updated_by,
        })
        .collect())
}

async fn view(state: &AppState, row: PluginRow) -> ApiResult<ReportPluginView> {
    views(state, vec![row])
        .await?
        .pop()
        .ok_or_else(|| ApiError::internal(&"a report plugin's view went missing"))
}

fn person(actor: &Actor) -> Person<'_> {
    Person {
        id: actor.id,
        username: &actor.username,
    }
}

/// The registry by id, each plugin with its manifests' history — whole, or one page of it.
pub(crate) async fn list(
    state: &AppState,
    window: Option<ListWindow>,
) -> ApiResult<Vec<ReportPluginView>> {
    let every = store::list(&state.db).await?;
    let rows = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    views(state, rows).await
}

/// One plugin, or the refusal of an unknown id.
pub(crate) async fn get(state: &AppState, id: String) -> ApiResult<ReportPluginView> {
    let row = store::find(&state.db, &id)
        .await?
        .ok_or(ReportPluginRefusal::Unknown(id))?;
    view(state, row).await
}

/// Whether four-eyes is on now: a registration made under it waits for a second person.
async fn four_eyes(state: &AppState) -> ApiResult<bool> {
    Ok(four_eyes_store::four_eyes(&state.db).await?.required)
}

fn stored(manifest: &ReportPluginManifest) -> ApiResult<(String, String)> {
    let json = serde_json::to_string(manifest).map_err(|e| ApiError::internal(&e))?;
    Ok((manifest.digest(), json))
}

/// A new id registered; approved at once with four-eyes off, pending otherwise.
pub(crate) async fn register(
    state: &AppState,
    actor: &Actor,
    manifest: &ReportPluginManifest,
) -> ApiResult<ReportPluginView> {
    manifest.validated_for_registration()?;
    let (digest, json) = stored(manifest)?;
    let four_eyes = four_eyes(state).await?;
    let row = store::register(
        &state.db,
        NewManifest {
            digest: &digest,
            plugin_id: manifest.id(),
            name: manifest.name(),
            json: &json,
        },
        person(actor),
        four_eyes,
        state.clock.now(),
    )
    .await??;
    state
        .audit(actor.record(
            AuditOperation::ReportPluginRegistered,
            manifest.id(),
            format!(
                "Report plugin \"{}\" registered, manifest {digest} {}: {}",
                manifest.id(),
                if four_eyes {
                    "pending a second person's approval (four-eyes)"
                } else {
                    "in effect at once (four-eyes off)"
                },
                manifest.audit_summary()
            ),
        ))
        .await;
    view(state, row).await
}

/// A new manifest under the same id. The pending or approved manifest again changes nothing and records
/// nothing.
pub(crate) async fn update(
    state: &AppState,
    actor: &Actor,
    id: String,
    manifest: &ReportPluginManifest,
) -> ApiResult<ReportPluginView> {
    manifest.validated_for_registration()?;
    if manifest.id() != id {
        return Err(ReportPluginRefusal::IdChanged {
            manifest: manifest.id().to_owned(),
            path: id,
        }
        .into());
    }
    let (digest, json) = stored(manifest)?;
    let four_eyes = four_eyes(state).await?;
    let updated = store::update(
        &state.db,
        NewManifest {
            digest: &digest,
            plugin_id: &id,
            name: manifest.name(),
            json: &json,
        },
        person(actor),
        four_eyes,
        state.clock.now(),
    )
    .await??;
    if let Some(outcome) = &updated.outcome {
        state
            .audit(actor.record(
                AuditOperation::ReportPluginUpdated,
                id.clone(),
                update_description(
                    &id,
                    &digest,
                    outcome,
                    updated.set_aside.as_deref(),
                    manifest,
                ),
            ))
            .await;
    }
    view(state, updated.plugin).await
}

/// A pending manifest approved by a second person, independent of its registrant within the window.
pub(crate) async fn approve(
    state: &AppState,
    actor: &Actor,
    id: &str,
    digest: &str,
) -> ApiResult<ReportPluginView> {
    let settings = four_eyes_store::four_eyes(&state.db).await?;
    let approved = store::approve(
        &state.db,
        id,
        digest,
        person(actor),
        settings.independence_window(),
        state.clock.now(),
    )
    .await?;
    let (row, registrant) = match approved {
        Ok(approved) => approved,
        Err(ApprovalRefused::NotIndependent {
            author,
            gesture,
            by_approver,
        }) => {
            let mut error = ApiError {
                code: "approver-not-independent".to_owned(),
                ..ApiError::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    not_independent(&author, gesture, settings.independence_days, by_approver),
                )
            };
            error
                .members
                .insert("gesture".to_owned(), gesture.wire_name().into());
            error
                .members
                .insert("windowDays".to_owned(), settings.independence_days.into());
            return Err(error);
        }
        Err(ApprovalRefused::Registry(refusal)) => return Err(refusal.into()),
    };
    state
        .audit(actor.record(
            AuditOperation::ReportPluginApproved,
            id.to_owned(),
            format!(
                "Report plugin \"{id}\" manifest {digest} approved by a second person (registered by {registrant}): its runs use it from now on."
            ),
        ))
        .await;
    view(state, row).await
}

/// A digest withdrawn for `reason`: it never runs again and cannot be registered again; its documents stay,
/// served as withdrawn.
pub(crate) async fn withdraw(
    state: &AppState,
    actor: &Actor,
    id: &str,
    digest: &str,
    reason: &str,
) -> ApiResult<ReportPluginView> {
    let withdrawn = store::withdraw(
        &state.db,
        id,
        digest,
        reason,
        &actor.username,
        state.clock.now(),
    )
    .await??;
    state
        .audit(actor.record(
            AuditOperation::ReportPluginWithdrawn,
            id.to_owned(),
            format!(
                "Report plugin \"{id}\" manifest {digest} withdrawn (was {}, {} document(s) withdrawn with it): {reason}",
                withdrawn.was, withdrawn.documents
            ),
        ))
        .await;
    view(state, withdrawn.plugin).await
}

/// A plugin enabled or disabled: disabling stops every activation from rendering without forgetting them.
/// Repeating it records nothing.
pub(crate) async fn set_enabled(
    state: &AppState,
    actor: &Actor,
    id: &str,
    enabled: bool,
) -> ApiResult<ReportPluginView> {
    let (row, changed) =
        store::set_enabled(&state.db, id, enabled, &actor.username, state.clock.now()).await??;
    if changed {
        state
            .audit(actor.record(
                AuditOperation::ReportPluginEnabledChanged,
                id.to_owned(),
                format!(
                    "Report plugin \"{id}\" {}",
                    if enabled {
                        "enabled: its activations may be asked for reports again."
                    } else {
                        "disabled: no report is rendered with it; its activations are kept."
                    }
                ),
            ))
            .await;
    }
    view(state, row).await
}

// ------------------------------------------------------------------ a project's activations

/// The plugins switched on for a project the caller sees whole. **The project is judged before the page**:
/// a hidden project is a 404 whatever window came with it, so `limit` and `offset` come as sent.
pub(crate) async fn project_plugins(
    state: &AppState,
    allowance: &Allowance,
    project: i64,
    limit: Option<i64>,
    offset: Option<i64>,
) -> ApiResult<Vec<ReportPluginActivationView>> {
    require_whole_project(state, allowance, project).await?;
    let window = ListWindow::requested(limit, offset)?;
    let every = store::activations_for(&state.db, project).await?;
    Ok(match window {
        Some(window) => window.cut(&every),
        None => every,
    })
}

/// A plugin switched on for a project: refused for a plugin with no approved manifest; audited when the
/// activation is new.
pub(crate) async fn activate_for_project(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project: i64,
    plugin: &str,
) -> ApiResult<ReportPluginActivationView> {
    let name = require_whole_project(state, allowance, project).await?;
    let (view, created) = store::activate(
        &state.db,
        plugin,
        project,
        &actor.username,
        state.clock.now(),
    )
    .await??;
    if created {
        state
            .audit(actor.record(
                AuditOperation::ReportPluginActivated,
                format!("{plugin}@{project}"),
                format!(
                    "Report plugin \"{plugin}\" switched on for project \"{name}\" ({project}): it may be given that project's whole export to render."
                ),
            ))
            .await;
    }
    Ok(view)
}

/// A plugin switched off for a project: 404 when it was not on.
pub(crate) async fn deactivate_for_project(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project: i64,
    plugin: &str,
) -> ApiResult<()> {
    let name = require_whole_project(state, allowance, project).await?;
    if !store::deactivate(&state.db, plugin, project).await? {
        return Err(ApiError::not_found(format!(
            "Report plugin \"{plugin}\" is not switched on for project {project}."
        )));
    }
    state
        .audit(actor.record(
            AuditOperation::ReportPluginDeactivated,
            format!("{plugin}@{project}"),
            format!(
                "Report plugin \"{plugin}\" switched off for project \"{name}\" ({project}): it is given that project's export no more."
            ),
        ))
        .await;
    Ok(())
}
