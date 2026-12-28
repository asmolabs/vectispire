//! The backlog and one issue, as their reader sees them — what `routes::issues` calls.
//!
//! `total` is counted with the same filters as the page — one definition, in `storage::issues` — and both
//! with the caller's visibility, which a request cannot omit since it does not carry it.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::backlog_query::BacklogQuery;
use vectispire_domain::issue_view::BacklogEntryExt;
use vectispire_domain::issue_view::IssueDetailExt;
use vectispire_domain::issue_view::{BacklogEntry, IssueDetail, IssuePage};
use vectispire_kernel::ids::IssueId;
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{issues, targets};

/// One page of the backlog and its total, among what the caller sees.
pub(crate) async fn page(
    state: &AppState,
    allowance: &Allowance,
    query: &BacklogQuery,
) -> ApiResult<IssuePage> {
    let visible = &allowance.visibility;
    let now = state.clock.now();
    // Read once for the page, not once per row.
    let sla = issues::remediation_sla(&state.db).await?;
    let (rows, total) = issues::page(&state.db, query, visible, now, &sla).await?;
    let names = targets::names(&state.db).await?;
    Ok(IssuePage {
        items: rows
            .into_iter()
            .map(|issue| BacklogEntry::of(issue, &names, &sla, now))
            .collect(),
        total,
        limit: query.window.limit,
        offset: query.window.offset,
    })
}

/// The tools that reported an issue the caller may see.
pub(crate) async fn tools(state: &AppState, allowance: &Allowance) -> ApiResult<Vec<String>> {
    Ok(issues::tools(&state.db, &allowance.visibility).await?)
}

/// The issue, where it was seen and what was decided — or "Issue not found." whether it is absent or
/// hidden.
pub(crate) async fn detail(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<IssueDetail> {
    let issue = issues::find(&state.db, IssueId(id))
        .await?
        .filter(|issue| allowance.visibility.permits_row(issue.target()))
        .ok_or_else(|| ApiError::not_found("Issue not found."))?;
    let sightings = issues::sightings(&state.db, IssueId(id)).await?;
    let decisions = issues::decisions(&state.db, id).await?;
    let names = targets::names(&state.db).await?;
    Ok(IssueDetail::of(issue, &names, sightings, decisions))
}
