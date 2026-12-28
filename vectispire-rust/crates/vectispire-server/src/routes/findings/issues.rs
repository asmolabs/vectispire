//! `/api/v1/issues` — the backlog and one issue. **CI/CD contracts**: Java's parameters, defaults,
//! clamps, ordering (most severe, then most recently seen, then by id) and sentences.
//!
//! The reads are `issues_service`'s: `total` is counted with the same filters as the page and both with
//! the caller's visibility, which a request cannot omit since it does not carry it.

use crate::auth::{AnyAccount, ReadScope, Scoped};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::issues_service as service;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::backlog_query::{BacklogParams, BacklogQuery};
use vectispire_domain::issue_view::{IssueDetail, IssuePage};
use vectispire_domain::query_param;

/// `GET /api/v1/issues`.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Params(params): Params<BacklogParams>,
) -> ApiResult<Json<IssuePage>> {
    let query = BacklogQuery::parse(&params)?;
    Ok(Json(service::page(&state, &allowance, &query).await?))
}

/// `GET /api/v1/issues/tools`: the tools that reported an issue the caller may see — the `tool` filter's
/// choices. Rust's own (2.0.0).
pub(in crate::routes) async fn tools(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
) -> ApiResult<Json<Vec<String>>> {
    Ok(Json(service::tools(&state, &allowance).await?))
}

/// `GET /api/v1/issues/{id}`: the issue, where it was seen and what was decided — or "Issue not found."
/// whether it is absent or hidden.
pub(in crate::routes) async fn detail(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<IssueDetail>> {
    let id = query_param::path_id(&id)?;
    Ok(Json(service::detail(&state, &allowance, id).await?))
}
