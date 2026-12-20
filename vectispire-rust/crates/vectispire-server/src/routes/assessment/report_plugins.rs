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

use crate::auth::{Caller, GovernanceReader, PlatformGovernor, SecurityLead};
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
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::report_plugins::ReportPluginManifestExt;
use vectispire_domain::report_plugins::{
    self as report_plugins, EnabledRequest, ReportPluginManifest, ReportPluginManifestView,
    ReportPluginRefusal, ReportPluginView, WithdrawalRequest, not_independent, update_description,
    withdrawal_justification,
};
use vectispire_storage::report_plugins::{
    self as store, ApprovalRefused, NewManifest, Person, PluginRow,
};
use vectispire_storage::triage as four_eyes_store;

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

/// `GET /api/v1/report-plugins`: by id, each with its manifests' history.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ReportPluginView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::list(&state.db).await?;
    let rows = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    Ok(Json(views(&state, rows).await?))
}

/// `GET /api/v1/report-plugins/{id}`.
pub(in crate::routes) async fn get(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(id): Path<String>,
) -> ApiResult<Json<ReportPluginView>> {
    let row = store::find(&state.db, &id)
        .await?
        .ok_or(ReportPluginRefusal::Unknown(id))?;
    Ok(Json(view(&state, row).await?))
}

/// Whether four-eyes is on now: a registration made under it waits for a second person.
async fn four_eyes(state: &AppState) -> ApiResult<bool> {
    Ok(four_eyes_store::four_eyes(&state.db).await?.required)
}

fn stored(manifest: &ReportPluginManifest) -> ApiResult<(String, String)> {
    let json = serde_json::to_string(manifest).map_err(|e| ApiError::internal(&e))?;
    Ok((manifest.digest(), json))
}

/// `POST /api/v1/report-plugins`: a new id; approved at once with four-eyes off, pending otherwise.
pub(in crate::routes) async fn register(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Body(manifest): Body<ReportPluginManifest>,
) -> ApiResult<(StatusCode, Json<ReportPluginView>)> {
    manifest.validated_for_registration()?;
    let (digest, json) = stored(&manifest)?;
    let four_eyes = four_eyes(&state).await?;
    let row = store::register(
        &state.db,
        NewManifest {
            digest: &digest,
            plugin_id: manifest.id(),
            name: manifest.name(),
            json: &json,
        },
        Person {
            id: caller.account.id,
            username: &caller.account.username,
        },
        four_eyes,
        state.clock.now(),
    )
    .await??;
    state
        .audit(caller.record(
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
    Ok((StatusCode::CREATED, Json(view(&state, row).await?)))
}

/// `PUT /api/v1/report-plugins/{id}`: a new manifest under the same id. The pending or approved manifest
/// again changes nothing and records nothing.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(id): Path<String>,
    Body(manifest): Body<ReportPluginManifest>,
) -> ApiResult<Json<ReportPluginView>> {
    manifest.validated_for_registration()?;
    if manifest.id() != id {
        return Err(ReportPluginRefusal::IdChanged {
            manifest: manifest.id().to_owned(),
            path: id,
        }
        .into());
    }
    let (digest, json) = stored(&manifest)?;
    let four_eyes = four_eyes(&state).await?;
    let updated = store::update(
        &state.db,
        NewManifest {
            digest: &digest,
            plugin_id: &id,
            name: manifest.name(),
            json: &json,
        },
        Person {
            id: caller.account.id,
            username: &caller.account.username,
        },
        four_eyes,
        state.clock.now(),
    )
    .await??;
    if let Some(outcome) = &updated.outcome {
        state
            .audit(caller.record(
                AuditOperation::ReportPluginUpdated,
                id.clone(),
                update_description(
                    &id,
                    &digest,
                    outcome,
                    updated.set_aside.as_deref(),
                    &manifest,
                ),
            ))
            .await;
    }
    Ok(Json(view(&state, updated.plugin).await?))
}

/// `POST /api/v1/report-plugins/{id}/manifests/{digest}/approval`.
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((id, digest)): Path<(String, String)>,
) -> ApiResult<Json<ReportPluginView>> {
    let settings = four_eyes_store::four_eyes(&state.db).await?;
    let approved = store::approve(
        &state.db,
        &id,
        &digest,
        Person {
            id: caller.account.id,
            username: &caller.account.username,
        },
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
        .audit(caller.record(
            AuditOperation::ReportPluginApproved,
            id.clone(),
            format!(
                "Report plugin \"{id}\" manifest {digest} approved by a second person (registered by {registrant}): its runs use it from now on."
            ),
        ))
        .await;
    Ok(Json(view(&state, row).await?))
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
    let withdrawn = store::withdraw(
        &state.db,
        &id,
        &digest,
        &reason,
        &caller.account.username,
        state.clock.now(),
    )
    .await??;
    state
        .audit(caller.record(
            AuditOperation::ReportPluginWithdrawn,
            id.clone(),
            format!(
                "Report plugin \"{id}\" manifest {digest} withdrawn (was {}, {} document(s) withdrawn with it): {reason}",
                withdrawn.was, withdrawn.documents
            ),
        ))
        .await;
    Ok(Json(view(&state, withdrawn.plugin).await?))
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
    let (row, changed) = store::set_enabled(
        &state.db,
        &id,
        enabled,
        &caller.account.username,
        state.clock.now(),
    )
    .await??;
    if changed {
        state
            .audit(caller.record(
                AuditOperation::ReportPluginEnabledChanged,
                id.clone(),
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
    Ok(Json(view(&state, row).await?))
}

// ------------------------------------------------------------------ `/api/v1/projects/{id}/report-plugins`

/// The project's name for a caller who sees every target filed in it — a report renders the whole
/// project, images included (`RowVisibility.requireEveryTargetOfProject`) — or the 404 of an absent one.
pub(in crate::routes) async fn require_whole_project(
    state: &AppState,
    allowance: &vectispire_storage::visibility::Allowance,
    project: i64,
) -> ApiResult<String> {
    use vectispire_domain::solution_tree::Reader;
    use vectispire_domain::target::ScanTarget;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};
    let not_found = || ApiError::not_found("Project not found.");
    let name = vectispire_storage::sarif_sources::project_name(&state.db, project)
        .await?
        .ok_or_else(not_found)?;
    let (repositories, containers) = store::project_targets(&state.db, project).await?;
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        // Session-only routes: no credential narrows the account's grants.
        narrowed_by_credential: false,
    };
    let every_filed = repositories
        .iter()
        .map(|id| ScanTarget::Repository(RepositoryId(*id)))
        .chain(
            containers
                .iter()
                .map(|id| ScanTarget::Container(ContainerId(*id))),
        )
        .all(|target| allowance.visibility.permits(target));
    if !reader.sees_whole_project(project, &repositories) || !every_filed {
        return Err(not_found());
    }
    Ok(name)
}

/// `GET /api/v1/projects/{id}/report-plugins`.
pub(in crate::routes) async fn project_plugins(
    State(state): State<AppState>,
    caller: Caller<crate::auth::AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<report_plugins::ReportPluginActivationView>>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    let allowance = caller.allowance(&state).await?;
    require_whole_project(&state, &allowance, project).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::activations_for(&state.db, project).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&every),
        None => every,
    }))
}

/// `PUT /api/v1/projects/{id}/report-plugins/{pluginId}`: refused for a plugin with no approved manifest.
pub(in crate::routes) async fn activate_for_project(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<Json<report_plugins::ReportPluginActivationView>> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    let allowance = caller.allowance(&state).await?;
    let name = require_whole_project(&state, &allowance, project).await?;
    let (view, created) = store::activate(
        &state.db,
        &plugin,
        project,
        &caller.account.username,
        state.clock.now(),
    )
    .await??;
    if created {
        state
            .audit(caller.record(
                AuditOperation::ReportPluginActivated,
                format!("{plugin}@{project}"),
                format!(
                    "Report plugin \"{plugin}\" switched on for project \"{name}\" ({project}): it may be given that project's whole export to render."
                ),
            ))
            .await;
    }
    Ok(Json(view))
}

/// `DELETE /api/v1/projects/{id}/report-plugins/{pluginId}`: 404 when it was not on.
pub(in crate::routes) async fn deactivate_for_project(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((raw, plugin)): Path<(segment::Id, String)>,
) -> ApiResult<StatusCode> {
    let project = crate::routes::accounts::path_id(&raw, "project")?;
    let allowance = caller.allowance(&state).await?;
    let name = require_whole_project(&state, &allowance, project).await?;
    if !store::deactivate(&state.db, &plugin, project).await? {
        return Err(ApiError::not_found(format!(
            "Report plugin \"{plugin}\" is not switched on for project {project}."
        )));
    }
    state
        .audit(caller.record(
            AuditOperation::ReportPluginDeactivated,
            format!("{plugin}@{project}"),
            format!(
                "Report plugin \"{plugin}\" switched off for project \"{name}\" ({project}): it is given that project's export no more."
            ),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
