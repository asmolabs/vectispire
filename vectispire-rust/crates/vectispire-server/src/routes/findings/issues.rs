//! `/api/v1/issues` — the backlog and one issue. **CI/CD contracts**: Java's parameters, defaults,
//! clamps, ordering (most severe, then most recently seen, then by id) and sentences.
//!
//! `total` is counted with the same filters as the page — one definition, in `storage::issues` — and
//! both with the caller's visibility, which a request cannot omit since it does not carry it.

use crate::auth::{AnyAccount, Caller, ReadScope, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::backlog_query::{BacklogParams, BacklogQuery};
use vectispire_domain::issue_view::BacklogEntryExt;
use vectispire_domain::issue_view::IssueDetailExt;
use vectispire_domain::issue_view::{BacklogEntry, IssueDetail, IssuePage};
use vectispire_domain::query_param;
use vectispire_storage::{issues, targets};

/// `GET /api/v1/issues`.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Params(params): Params<BacklogParams>,
) -> ApiResult<Json<IssuePage>> {
    let query = BacklogQuery::parse(&params)?;
    let visible = allowance.visibility;
    let now = state.clock.now();
    // Read once for the page, not once per row.
    let sla = issues::remediation_sla(&state.db).await?;
    let (rows, total) = issues::page(&state.db, &query, &visible, now, &sla).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(IssuePage {
        items: rows
            .into_iter()
            .map(|issue| BacklogEntry::of(issue, &names, &sla, now))
            .collect(),
        total,
        limit: query.window.limit,
        offset: query.window.offset,
    }))
}

/// `GET /api/v1/issues/tools`: the tools that reported an issue the caller may see — the `tool` filter's
/// choices. Rust's own (2.0.0).
pub(in crate::routes) async fn tools(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
) -> ApiResult<Json<Vec<String>>> {
    let visible = caller.allowance(&state).await?.visibility;
    Ok(Json(issues::tools(&state.db, &visible).await?))
}

/// `GET /api/v1/issues/{id}`: the issue, where it was seen and what was decided — or "Issue not found."
/// whether it is absent or hidden.
pub(in crate::routes) async fn detail(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<IssueDetail>> {
    let id = query_param::path_id(&id)?;
    let visible = allowance.visibility;
    let issue = issues::find(&state.db, vectispire_kernel::ids::IssueId(id))
        .await?
        .filter(|issue| visible.permits_row(issue.target()))
        .ok_or_else(|| ApiError::not_found("Issue not found."))?;
    let sightings = issues::sightings(&state.db, vectispire_kernel::ids::IssueId(id)).await?;
    let decisions = issues::decisions(&state.db, id).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(IssueDetail::of(issue, &names, sightings, decisions)))
}
