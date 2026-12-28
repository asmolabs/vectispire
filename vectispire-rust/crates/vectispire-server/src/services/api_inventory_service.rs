//! A repository's discovered API surface — what `routes::api_inventory` calls (Java's `ApiInventoryService`).
//!
//! **A map of somebody's attack surface**: a repository the caller does not see is answered as one that
//! does not exist (404), whatever is asked of it — every function here starts with that refusal.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::api_inventory::RepositoryApisExt;
use vectispire_domain::api_inventory::{RepositoryApis, openapi_document};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::api_inventory as store;
use vectispire_storage::visibility::Allowance;

/// The repository, if the caller sees it and it is filed — "Target not found." otherwise, for the hidden
/// and the absent alike.
async fn require_visible(
    state: &AppState,
    allowance: &Allowance,
    repository: RepositoryId,
) -> ApiResult<()> {
    allowance
        .visibility
        .require(ScanTarget::Repository(repository))?;
    if !store::repository_exists(&state.db, repository).await? {
        return Err(ApiError::not_found("Target not found."));
    }
    Ok(())
}

/// The endpoints, the contracts and the counts.
pub(crate) async fn overview(
    state: &AppState,
    allowance: &Allowance,
    repository: RepositoryId,
) -> ApiResult<RepositoryApis> {
    require_visible(state, allowance, repository).await?;
    let endpoints = store::endpoints(&state.db, repository).await?;
    let contracts = store::contracts(&state.db, repository).await?;
    Ok(RepositoryApis::of(repository.0, &endpoints, contracts))
}

/// The endpoints and contracts purged, audited; the next scan whose discovery runs writes them again.
pub(crate) async fn clear(
    state: &AppState,
    actor: &crate::auth::Actor,
    allowance: &Allowance,
    repository: RepositoryId,
) -> ApiResult<()> {
    require_visible(state, allowance, repository).await?;
    store::clear(&state.db, repository).await?;
    state
        .audit(actor.record(
            vectispire_domain::audit::AuditOperation::AttackSurfaceCleared,
            repository.0.to_string(),
            format!(
                "Discovered API inventory cleared for repository {}.",
                repository.0
            ),
        ))
        .await;
    Ok(())
}

/// The synthesized OpenAPI 3.0.3 document — Java's bytes (`api_inventory::openapi_document`, JVM-proven): a
/// pipeline diffs it from one build to the next.
pub(crate) async fn openapi(
    state: &AppState,
    allowance: &Allowance,
    repository: RepositoryId,
) -> ApiResult<String> {
    require_visible(state, allowance, repository).await?;
    Ok(openapi_document(
        &store::endpoints(&state.db, repository).await?,
    ))
}
