//! `/api/v1/repositories/{id}/apis…` — a repository's discovered API surface (Java's `ApiInventoryController`).
//!
//! **A map of somebody's attack surface**: paths, methods, and where the contract and the code disagree. A
//! repository the caller does not see is answered as one that does not exist (404), whatever the route.
//! **Reading is a reader's; destroying is not**: the purge is the security lead's, as in Java, where it once
//! carried `@RequiresAccount` alone and let a dashboard viewer erase the inventory.
//!
//! The reads and the purge are `api_inventory_service`'s, each behind the repository's 404. The synthesized
//! document's bytes are Java's (`api_inventory::openapi_document`, JVM-proven): a pipeline diffs it from one
//! build to the next.

use crate::api_inventory_service as service;
use crate::auth::{AnyAccount, Scoped, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::api_inventory::RepositoryApis;
use vectispire_domain::query_param;
use vectispire_kernel::ids::RepositoryId;

/// `GET /api/v1/repositories/{id}/apis`: the endpoints, the contracts and the counts.
pub(in crate::routes) async fn overview(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<RepositoryApis>> {
    let repository = RepositoryId(query_param::path_id(&id)?);
    Ok(Json(
        service::overview(&state, &allowance, repository).await?,
    ))
}

/// `DELETE /api/v1/repositories/{id}/apis`: the endpoints and contracts purged; the next scan whose
/// discovery runs writes them again.
pub(in crate::routes) async fn clear(
    State(state): State<AppState>,
    Scoped {
        caller, allowance, ..
    }: Scoped<SecurityLead>,
    Path(id): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let repository = RepositoryId(query_param::path_id(&id)?);
    service::clear(
        &state,
        &crate::auth::Actor::from(&caller),
        &allowance,
        repository,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/repositories/{id}/apis/export/openapi`: the synthesized OpenAPI 3.0.3 document, as an
/// attachment named after the repository.
pub(in crate::routes) async fn export_openapi(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Response> {
    let repository = RepositoryId(query_param::path_id(&id)?);
    let document = service::openapi(&state, &allowance, repository).await?;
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
