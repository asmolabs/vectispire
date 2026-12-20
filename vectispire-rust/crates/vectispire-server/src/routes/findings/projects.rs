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
//! **Filing is an access change.** A project grant resolves at each request into what is filed in the
//! project, so each of these routes moves visibility for that project's grantees at once — audited in those
//! words, under an operation the SIEM reads as an access change.

use crate::auth::{Administrator, AnyAccount, Caller, Held, ReadScope};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::routes::accounts::path_id;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::exports::cyclonedx::{ConsolidatedInventory, ProjectNotFound, VisibleScope};
use vectispire_domain::query_param::{self, Unconvertible};
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::solution_tree::ProjectComponentsExt;
use vectispire_domain::solution_tree::{
    Figures, ProjectComponents, ProjectDetail, Reader, project_detail,
};
use vectispire_domain::solutions::{ProjectChange, ProjectChangeRequest, ProjectView};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_admin::ProjectChoice;
use vectispire_domain::visibility::{NotVisible, Visibility};
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::exports as inventory;
use vectispire_storage::projects::{self as store, Filing, Unfiling};
use vectispire_storage::solutions::{self as tree, ProjectMembers};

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

/// An external route's path variable, refused as Spring refuses a `long` it cannot convert.
fn path_long(value: &str) -> Result<i64, Unconvertible> {
    query_param::long("id", Some(value))?.ok_or_else(|| Unconvertible {
        name: "id",
        value: value.chars().take(256).collect(),
    })
}

/// The project as far as `caller` sees it — the tree's rule (`SolutionQueryService.visibleProject`): seen
/// when the caller sees everything, holds the project granted as such, or sees one target filed in it.
/// Absent and wholly hidden answer alike.
async fn visible_project<A: crate::auth::Admission>(
    state: &AppState,
    caller: &Caller<AnyAccount, A>,
    raw: &str,
) -> ApiResult<(
    ProjectMembers,
    VisibleScope,
    vectispire_storage::visibility::Allowance,
)> {
    let id = path_long(raw)?;
    let allowance = caller.allowance(state).await?;
    let members = tree::project(&state.db, id).await?.ok_or(ProjectNotFound)?;
    let scope = VisibleScope::require(
        id,
        Some(members.row.name.clone()),
        &members.targets(),
        &allowance.visibility,
        allowance.granted_projects.contains(&id),
    )?;
    Ok((members, scope, allowance))
}

/// `GET /api/v1/projects/{id}`: the project as its node in the tree describes it — the same rule, the same
/// figures, over the project's targets only — with its solution named.
pub(in crate::routes) async fn get_one(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ProjectDetail>> {
    let (members, scope, allowance) = visible_project(&state, &caller, &raw).await?;
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: caller.credential.restriction() != Visibility::Everything,
    };
    // The backlog is asked about this project's visible targets alone, never the estate's.
    let repositories: Vec<i64> = scope
        .targets
        .iter()
        .filter_map(|target| match target {
            ScanTarget::Repository(id) => Some(id.0),
            ScanTarget::Container(_) => None,
        })
        .collect();
    let figures = Figures {
        open: tree::open_by_target(&state.db, &scope.visibility()).await?,
        languages: tree::languages(&state.db, &repositories).await?,
    };
    Ok(Json(project_detail(
        &members.row,
        members.solution_name.clone(),
        &members.filed,
        &scope,
        &reader,
        &figures,
    )))
}

/// `GET /api/v1/projects/{id}/components`: the components of the newest completed scan of each target of
/// the project the caller sees, merged by package URL and version, each naming its carriers; every visible
/// target listed with what was read of it.
pub(in crate::routes) async fn components(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ProjectComponents>> {
    let (members, scope, _) = visible_project(&state, &caller, &raw).await?;
    let newest = inventory::newest_completed(&state.db, &scope.targets).await?;
    let scans: Vec<i64> = newest.values().map(|scan| scan.scan_id).collect();
    let listed = inventory::components_of(&state.db, &scans).await?;
    let merged = ConsolidatedInventory::of(&scope, &newest, &listed);
    Ok(Json(ProjectComponents::of(
        &scope,
        &merged,
        &members.names(),
    )))
}

/// `PATCH /api/v1/projects/{id}`: renames, describes, or moves it to another solution — its repositories,
/// images, grants, checklists, plugin activations and SARIF sources follow it.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<ProjectChangeRequest>,
) -> ApiResult<Json<ProjectView>> {
    let id = path_id(&raw, "project")?;
    let change = ProjectChange::try_from(&body)?;
    let visibility = caller.allowance(&state).await?.visibility;
    let updated = tree::update_project(&state.db, id, &change, &visibility).await??;
    state
        .audit(caller.record(
            AuditOperation::ProjectUpdated,
            id.to_string(),
            updated.audit_description(),
        ))
        .await;
    Ok(Json(updated.view))
}

/// `DELETE /api/v1/projects/{id}`: its repositories and images return to no project and its grants are
/// revoked; no repository, image or finding is deleted.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "project")?;
    let deleted = tree::delete_project(&state.db, id).await??;
    let entry = caller.record(
        AuditOperation::ProjectUpdated,
        id.to_string(),
        deleted.audit_description(),
    );
    state
        .audit(if deleted.revoked_access() {
            entry.signalling(SecurityEventType::AccessGrantChanged)
        } else {
            entry
        })
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/projects`: every project, by solution, as `Solution / Project`.
pub(in crate::routes) async fn list(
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
    let description = match store::file(
        &state.db,
        &visible,
        vectispire_kernel::ids::ProjectId(project),
        target,
    )
    .await?
    {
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
    let description = match store::unfile(
        &state.db,
        &visible,
        vectispire_kernel::ids::ProjectId(project),
        target,
    )
    .await?
    {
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
pub(in crate::routes) async fn file_repository(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    file(&state, &caller, project, repository(&target)?).await
}

/// `DELETE /api/v1/projects/{id}/repositories/{repositoryId}`: back to no project; 404 when it is not in
/// this one.
pub(in crate::routes) async fn unfile_repository(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    unfile(&state, &caller, project, repository(&target)?).await
}

/// `PUT /api/v1/projects/{id}/containers/{containerId}`.
pub(in crate::routes) async fn file_container(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    file(&state, &caller, project, image(&target)?).await
}

/// `DELETE /api/v1/projects/{id}/containers/{containerId}`.
pub(in crate::routes) async fn unfile_container(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path((project, target)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<StatusCode> {
    let project = path_id(&project, "project")?;
    unfile(&state, &caller, project, image(&target)?).await
}
