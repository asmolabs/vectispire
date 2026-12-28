//! A project — read on its own, changed, deleted — and filing a repository or an image into it and out
//! of it (Java's `ProjectsController` and `ProjectInventoryController`, decision 0023 and its amendment of
//! 2026-09-30 for images).
//!
//! `GET /api/v1/projects/{id}` and `GET /api/v1/projects/{id}/components` are **external contracts** (a
//! read key's — a reporting plugin asks about the project it reports on): Java's fields and `null`s, and
//! the tree's rule — a project absent and one the caller sees nothing of both answer 404, "Project not
//! found.". The rest are **screen routes**, administrators only: the paths, the 204s, the refusals and the
//! audit sentences are Java's; `GET /api/v1/projects` is this interface's own, the list the targets screen
//! offers.
//!
//! The reads, the writes and the audit entries are `projects_service`'s.
//!
//! **Filing is an access change.** A project grant resolves at each request into what is filed in the
//! project, so each of these routes moves visibility for that project's grantees at once — audited in those
//! words, under an operation the SIEM reads as an access change.

use crate::auth::{Actor, Administrator, AnyAccount, Caller, ReadScope, Scoped};
use crate::error::ApiResult;
use crate::extract::Body;
use crate::projects_service as service;
use crate::routes::accounts::path_id;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::query_param::{self, Unconvertible};
use vectispire_domain::solution_tree::{ProjectComponents, ProjectDetail};
use vectispire_domain::solutions::{ProjectChange, ProjectChangeRequest, ProjectView};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_admin::ProjectChoice;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// An external route's path variable, refused as Spring refuses a `long` it cannot convert.
fn path_long(value: &str) -> Result<i64, Unconvertible> {
    query_param::long("id", Some(value))?.ok_or_else(|| Unconvertible {
        name: "id",
        value: value.chars().take(256).collect(),
    })
}

/// `GET /api/v1/projects/{id}`: the project as its node in the tree describes it — the same rule, the same
/// figures, over the project's targets only — with its solution named.
pub(in crate::routes) async fn get_one(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ProjectDetail>> {
    let id = path_long(&raw)?;
    Ok(Json(
        service::detail(&state, &Actor::from(&caller), &allowance, id).await?,
    ))
}

/// `GET /api/v1/projects/{id}/components`: the components of the newest completed scan of each target of
/// the project the caller sees, merged by package URL and version, each naming its carriers; every visible
/// target listed with what was read of it.
pub(in crate::routes) async fn components(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ProjectComponents>> {
    let id = path_long(&raw)?;
    Ok(Json(service::components(&state, &allowance, id).await?))
}

/// `PATCH /api/v1/projects/{id}`: renames, describes, or moves it to another solution — its repositories,
/// images, grants, checklists, plugin activations and SARIF sources follow it.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<ProjectChangeRequest>,
) -> ApiResult<Json<ProjectView>> {
    let id = path_id(&raw, "project")?;
    let change = ProjectChange::try_from(&body)?;
    Ok(Json(
        service::update(&state, &Actor::from(&caller), &allowance, id, &change).await?,
    ))
}

/// `DELETE /api/v1/projects/{id}`: its repositories and images return to no project and its grants are
/// revoked; no repository, image or finding is deleted.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "project")?;
    service::remove(&state, &Actor::from(&caller), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/projects`: every project, by solution, as `Solution / Project`.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<Vec<ProjectChoice>>> {
    Ok(Json(service::choices(&state).await?))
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
pub(in crate::routes) async fn file_repository(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    let target = repository(&target)?;
    service::file(&state, &Actor::from(&caller), &allowance, project, target).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/projects/{id}/repositories/{repositoryId}`: back to no project; 404 when it is not in
/// this one.
pub(in crate::routes) async fn unfile_repository(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    let target = repository(&target)?;
    service::unfile(&state, &Actor::from(&caller), &allowance, project, target).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /api/v1/projects/{id}/containers/{containerId}`.
pub(in crate::routes) async fn file_container(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    let target = image(&target)?;
    service::file(&state, &Actor::from(&caller), &allowance, project, target).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/projects/{id}/containers/{containerId}`.
pub(in crate::routes) async fn unfile_container(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    let target = image(&target)?;
    service::unfile(&state, &Actor::from(&caller), &allowance, project, target).await?;
    Ok(StatusCode::NO_CONTENT)
}
