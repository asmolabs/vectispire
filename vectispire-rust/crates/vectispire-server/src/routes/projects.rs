//! Filing a repository or an image into a project, and out of it — administrators (Java's
//! `ProjectsController`, decision 0023 and its amendment of 2026-09-30 for images). **Screen routes**: the
//! paths, the 204s, the refusals and the audit sentences are Java's; `GET /api/v1/projects` is this
//! interface's own, the list the targets screen offers.
//!
//! **Filing is an access change.** A project grant resolves at each request into what is filed in the
//! project, so each of these routes moves visibility for that project's grantees at once — audited in those
//! words, under an operation the SIEM reads as an access change.

use super::accounts::path_id;
use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget};
use vectispire_domain::target_admin::ProjectChoice;
use vectispire_domain::visibility::NotVisible;
use vectispire_storage::projects::{self as store, Filing, Unfiling};

fn project_not_found() -> ApiError {
    ApiError::not_found("Project not found.")
}

/// The words a sentence names the target's kind with, and its audit operation.
fn spoken(target: ScanTarget) -> (&'static str, &'static str, AuditOperation) {
    match target {
        ScanTarget::Repository(_) => (
            "Repository",
            "repository",
            AuditOperation::ProjectRepositoriesChanged,
        ),
        ScanTarget::Container(_) => ("Image", "image", AuditOperation::ProjectContainersChanged),
    }
}

/// `GET /api/v1/projects`: every project, by solution, as `Solution / Project`.
pub async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<Vec<ProjectChoice>>> {
    Ok(Json(store::choices(&state.db).await?))
}

async fn file(
    state: &AppState,
    caller: &Caller<Administrator>,
    project: i64,
    target: ScanTarget,
) -> ApiResult<StatusCode> {
    let visible = caller.allowance(state).await?.visibility;
    let (kind, _, operation) = spoken(target);
    let description = match store::file(&state.db, &visible, project, target).await? {
        Filing::NoProject => return Err(project_not_found()),
        Filing::NoTarget => return Err(NotVisible.into()),
        // Filed where it already is: nothing changed, nothing recorded.
        Filing::Unchanged => return Ok(StatusCode::NO_CONTENT),
        Filing::Filed {
            target: name,
            project: into,
            previous: None,
        } => format!(
            "{kind} {name} filed into project {into}: holders of that project's grant now see it"
        ),
        Filing::Filed {
            target: name,
            project: into,
            previous: Some(from),
        } => format!(
            "{kind} {name} moved from project {from} to {into}: visibility moves with it — holders of the first project's grant no longer see it through that grant, holders of the second now do"
        ),
    };
    state
        .audit(caller.record(operation, target.id().to_string(), description))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn unfile(
    state: &AppState,
    caller: &Caller<Administrator>,
    project: i64,
    target: ScanTarget,
) -> ApiResult<StatusCode> {
    let visible = caller.allowance(state).await?.visibility;
    let (kind, noun, operation) = spoken(target);
    let description = match store::unfile(&state.db, &visible, project, target).await? {
        Unfiling::NoProject => return Err(project_not_found()),
        Unfiling::NoTarget => return Err(NotVisible.into()),
        Unfiling::NotInProject => {
            return Err(ApiError::not_found(format!(
                "This {noun} is not in that project."
            )));
        }
        Unfiling::Removed {
            target: name,
            project: from,
        } => format!(
            "{kind} {name} removed from project {from}: holders of that project's grant no longer see it through that grant"
        ),
    };
    state
        .audit(caller.record(operation, target.id().to_string(), description))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

fn repository(raw: &str) -> ApiResult<ScanTarget> {
    Ok(ScanTarget::Repository(RepositoryId(path_id(
        raw,
        "repository",
    )?)))
}

fn image(raw: &str) -> ApiResult<ScanTarget> {
    Ok(ScanTarget::Container(ContainerId(path_id(raw, "image")?)))
}

/// `PUT /api/v1/projects/{id}/repositories/{repositoryId}`: files it here, out of any other project;
/// repeating it changes nothing.
pub async fn file_repository(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    file(&state, &caller, project, repository(&target)?).await
}

/// `DELETE /api/v1/projects/{id}/repositories/{repositoryId}`: back to no project; 404 when it is not in
/// this one.
pub async fn unfile_repository(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    unfile(&state, &caller, project, repository(&target)?).await
}

/// `PUT /api/v1/projects/{id}/containers/{containerId}`.
pub async fn file_container(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    file(&state, &caller, project, image(&target)?).await
}

/// `DELETE /api/v1/projects/{id}/containers/{containerId}`.
pub async fn unfile_container(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    unfile(&state, &caller, project, image(&target)?).await
}
