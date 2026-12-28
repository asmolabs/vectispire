//! A project — read on its own, changed, deleted — and filing a repository or an image into it and out of
//! it: what `routes::projects` calls (Java's `SolutionQueryService`, `SolutionAdministrationService` and
//! `ProjectInventoryService`, decision 0023 and its amendment of 2026-09-30 for images).
//!
//! **Filing is an access change.** A project grant resolves at each request into what is filed in the
//! project, so filing and unfiling move visibility for that project's grantees at once — audited in those
//! words, under an operation the SIEM reads as an access change.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::exports::cyclonedx::{ConsolidatedInventory, ProjectNotFound, VisibleScope};
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::solution_tree::ProjectComponentsExt;
use vectispire_domain::solution_tree::{
    Figures, ProjectComponents, ProjectDetail, Reader, project_detail,
};
use vectispire_domain::solutions::{ProjectChange, ProjectView};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_admin::ProjectChoice;
use vectispire_domain::visibility::NotVisible;
use vectispire_kernel::ids::ProjectId;
use vectispire_storage::exports as inventory;
use vectispire_storage::projects::{self as store, Filing, Unfiling};
use vectispire_storage::solutions::{self as tree, ProjectMembers};
use vectispire_storage::visibility::Allowance;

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

/// The project as far as the caller sees it — the tree's rule (`SolutionQueryService.visibleProject`): seen
/// when the caller sees everything, holds the project granted as such, or sees one target filed in it.
/// Absent and wholly hidden answer alike.
async fn visible_project(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<(ProjectMembers, VisibleScope)> {
    let members = tree::project(&state.db, id).await?.ok_or(ProjectNotFound)?;
    let scope = VisibleScope::require(
        id,
        Some(members.row.name.clone()),
        &members.targets(),
        &allowance.visibility,
        allowance.granted_projects.contains(&id),
    )?;
    Ok((members, scope))
}

/// The project as its node in the tree describes it — the same rule, the same figures, over the project's
/// targets only — with its solution named.
pub(crate) async fn detail(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<ProjectDetail> {
    let (members, scope) = visible_project(state, allowance, id).await?;
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: actor.narrowed_by_credential(),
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
    Ok(project_detail(
        &members.row,
        members.solution_name.clone(),
        &members.filed,
        &scope,
        &reader,
        &figures,
    ))
}

/// The components of the newest completed scan of each target of the project the caller sees, merged by
/// package URL and version, each naming its carriers; every visible target listed with what was read of it.
pub(crate) async fn components(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<ProjectComponents> {
    let (members, scope) = visible_project(state, allowance, id).await?;
    let newest = inventory::newest_completed(&state.db, &scope.targets).await?;
    let scans: Vec<i64> = newest.values().map(|scan| scan.scan_id).collect();
    let listed = inventory::components_of(&state.db, &scans).await?;
    let merged = ConsolidatedInventory::of(&scope, &newest, &listed);
    Ok(ProjectComponents::of(&scope, &merged, &members.names()))
}

/// A project renamed, described, or moved to another solution — its repositories, images, grants,
/// checklists, plugin activations and SARIF sources follow it.
pub(crate) async fn update(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    id: i64,
    change: &ProjectChange,
) -> ApiResult<ProjectView> {
    let updated = tree::update_project(&state.db, id, change, &allowance.visibility).await??;
    state
        .audit(actor.record(
            AuditOperation::ProjectUpdated,
            id.to_string(),
            updated.audit_description(),
        ))
        .await;
    Ok(updated.view)
}

/// A project deleted: its repositories and images return to no project and its grants are revoked; no
/// repository, image or finding is deleted.
pub(crate) async fn remove(state: &AppState, actor: &Actor, id: i64) -> ApiResult<()> {
    let deleted = tree::delete_project(&state.db, id).await??;
    let entry = actor.record(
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
    Ok(())
}

/// Every project, by solution, as `Solution / Project`.
pub(crate) async fn choices(state: &AppState) -> ApiResult<Vec<ProjectChoice>> {
    Ok(store::choices(&state.db).await?)
}

/// `target` filed into `project`, out of any other; repeating it changes nothing and records nothing.
pub(crate) async fn file(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project: i64,
    target: ScanTarget,
) -> ApiResult<()> {
    let (kind, _, operation) = spoken(target);
    let description = match store::file(
        &state.db,
        &allowance.visibility,
        ProjectId(project),
        target,
    )
    .await?
    {
        Filing::NoProject => return Err(project_not_found()),
        Filing::NoTarget => return Err(NotVisible.into()),
        // Filed where it already is: nothing changed, nothing recorded.
        Filing::Unchanged => return Ok(()),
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
        .audit(actor.record(operation, target.id().to_string(), description))
        .await;
    Ok(())
}

/// `target` back to no project; 404 when it is not in this one.
pub(crate) async fn unfile(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project: i64,
    target: ScanTarget,
) -> ApiResult<()> {
    let (kind, noun, operation) = spoken(target);
    let description = match store::unfile(
        &state.db,
        &allowance.visibility,
        ProjectId(project),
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
        .audit(actor.record(operation, target.id().to_string(), description))
        .await;
    Ok(())
}
