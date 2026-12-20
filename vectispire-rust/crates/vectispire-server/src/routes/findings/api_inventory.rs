//! `/api/v1/repositories/{id}/apis…` — a repository's discovered API surface (Java's `ApiInventoryController`).
//!
//! **A map of somebody's attack surface**: paths, methods, and where the contract and the code disagree. A
//! repository the caller does not see is answered as one that does not exist (404), whatever the route.
//! **Reading is a reader's; destroying is not**: the purge is the security lead's, as in Java, where it once
//! carried `@RequiresAccount` alone and let a dashboard viewer erase the inventory.
//!
//! The synthesized document's bytes are Java's (`api_inventory::openapi_document`, JVM-proven): a pipeline
//! diffs it from one build to the next.

use crate::auth::{AnyAccount, Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::api_inventory::RepositoryApisExt;
use vectispire_domain::api_inventory::{RepositoryApis, openapi_document};
use vectispire_domain::query_param;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::api_inventory as store;

/// The repository in the path, if the caller sees it and it is filed — "Target not found." otherwise, for
/// the hidden and the absent alike.
async fn visible_repository<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    raw: &str,
) -> ApiResult<RepositoryId> {
    let repository = RepositoryId(query_param::path_id(raw)?);
    caller
        .allowance(state)
        .await?
        .visibility
        .require(ScanTarget::Repository(repository))?;
    if !store::repository_exists(&state.db, repository).await? {
        return Err(ApiError::not_found("Target not found."));
    }
    Ok(repository)
}

/// `GET /api/v1/repositories/{id}/apis`: the endpoints, the contracts and the counts.
pub(in crate::routes) async fn overview(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<RepositoryApis>> {
    let repository = visible_repository(&state, &caller, &id).await?;
    let endpoints = store::endpoints(&state.db, repository).await?;
    let contracts = store::contracts(&state.db, repository).await?;
    Ok(Json(RepositoryApis::of(
        repository.0,
        &endpoints,
        contracts,
    )))
}

/// `DELETE /api/v1/repositories/{id}/apis`: the endpoints and contracts purged; the next scan whose
/// discovery runs writes them again.
pub(in crate::routes) async fn clear(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(id): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let repository = visible_repository(&state, &caller, &id).await?;
    store::clear(&state.db, repository).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/repositories/{id}/apis/export/openapi`: the synthesized OpenAPI 3.0.3 document, as an
/// attachment named after the repository.
pub(in crate::routes) async fn export_openapi(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Response> {
    let repository = visible_repository(&state, &caller, &id).await?;
    let document = openapi_document(&store::endpoints(&state.db, repository).await?);
    let mut response = (StatusCode::OK, document).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let disposition = format!(
        "attachment; filename=\"openapi-repository-{}.json\"",
        repository.0
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).map_err(|e| ApiError::internal(&e))?,
    );
    Ok(response)
}
