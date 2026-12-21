//! A project as a scope: what a caller must see of it before a gesture that speaks for the whole project —
//! a report, a standing triage rule — is theirs to make.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::visibility::Allowance;

/// The project's name for a caller who sees every target filed in it — a report renders the whole
/// project, images included (`RowVisibility.requireEveryTargetOfProject`) — or the 404 of an absent one.
pub(crate) async fn require_whole_project(
    state: &AppState,
    allowance: &Allowance,
    project: i64,
) -> ApiResult<String> {
    let not_found = || ApiError::not_found("Project not found.");
    let name = vectispire_storage::sarif_sources::project_name(&state.db, project)
        .await?
        .ok_or_else(not_found)?;
    let (repositories, containers) =
        vectispire_storage::report_plugins::project_targets(&state.db, project).await?;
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

/// The targets filed in a project now, repositories then images.
pub(crate) async fn targets(state: &AppState, project: i64) -> ApiResult<Vec<ScanTarget>> {
    let (repositories, containers) =
        vectispire_storage::report_plugins::project_targets(&state.db, project).await?;
    Ok(repositories
        .into_iter()
        .map(|id| ScanTarget::Repository(RepositoryId(id)))
        .chain(
            containers
                .into_iter()
                .map(|id| ScanTarget::Container(ContainerId(id))),
        )
        .collect())
}
