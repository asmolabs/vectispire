//! The solutions tree, read over a caller's visibility and written by administrators — what
//! `routes::solutions` calls (Java's `SolutionQueryService` and `SolutionAdministrationService`, decision
//! 0023). The refusals are the tree's own (`TreeRefusal`, answered by the storage inside the write's
//! transaction); each write is audited once it is committed.

use crate::auth::Actor;
use crate::error::ApiResult;
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::solution_tree::{Figures, Reader, SolutionTree};
use vectispire_domain::solutions::{NewNode, NodeChange, ProjectView, SolutionView};
use vectispire_domain::visibility::Visibility;
use vectispire_storage::solutions as store;
use vectispire_storage::visibility::Allowance;

/// The tree as far as the caller may see it. A read key sees its account's tree; one narrowed to a target
/// sees the projects holding it, partial, and none through the account's project grants.
pub(crate) async fn tree(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
) -> ApiResult<SolutionTree> {
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: actor.narrowed_by_credential(),
    };
    let estate = store::estate(&state.db).await?;
    // Asked about the visible targets only, written into the statement: never the estate's figures,
    // filtered afterwards. An unrestricted reader is not narrowed at all.
    let narrowed = match reader.visibility {
        Visibility::Everything => Visibility::Everything,
        Visibility::Only(_) => Visibility::Only(estate.visible_targets(&reader)),
    };
    let figures = Figures {
        open: store::open_by_target(&state.db, &narrowed).await?,
        languages: store::languages(&state.db, &estate.languages_asked(&reader)).await?,
    };
    Ok(estate.tree(&reader, &figures))
}

/// A new solution, its name free.
pub(crate) async fn create(
    state: &AppState,
    actor: &Actor,
    node: &NewNode,
) -> ApiResult<SolutionView> {
    let created = store::create_solution(&state.db, node, state.clock.now()).await??;
    state
        .audit(actor.record(
            AuditOperation::SolutionUpdated,
            created.id.to_string(),
            format!("Solution created: {}", created.name),
        ))
        .await;
    Ok(created)
}

/// A solution renamed or described: an absent field is left as it is; an empty description clears it.
pub(crate) async fn update(
    state: &AppState,
    actor: &Actor,
    id: i64,
    change: &NodeChange,
) -> ApiResult<SolutionView> {
    let updated = store::update_solution(&state.db, id, change).await??;
    state
        .audit(actor.record(
            AuditOperation::SolutionUpdated,
            id.to_string(),
            updated.audit_description(),
        ))
        .await;
    Ok(updated.view)
}

/// A solution deleted: refused (409) while it holds a project — its projects are moved or deleted first,
/// one audited gesture each.
pub(crate) async fn remove(state: &AppState, actor: &Actor, id: i64) -> ApiResult<()> {
    let name = store::delete_solution(&state.db, id).await??;
    state
        .audit(actor.record(
            AuditOperation::SolutionUpdated,
            id.to_string(),
            format!("Solution deleted: {name}"),
        ))
        .await;
    Ok(())
}

/// A new project in `solution`: 404 when the solution does not exist.
pub(crate) async fn create_project(
    state: &AppState,
    actor: &Actor,
    solution: i64,
    node: &NewNode,
) -> ApiResult<ProjectView> {
    let (created, solution_name) =
        store::create_project(&state.db, solution, node, state.clock.now()).await??;
    state
        .audit(actor.record(
            AuditOperation::ProjectUpdated,
            created.id.to_string(),
            format!("Project created: {solution_name} / {}", created.name),
        ))
        .await;
    Ok(created)
}
