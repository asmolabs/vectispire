//! `/api/v1/repositories` — the inventory, narrowed to what the caller sees.

use crate::auth::{AnyAccount, Caller};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use vectispire_domain::api::{LastScan, RepositorySummary};
use vectispire_domain::paging::ListWindow;
use vectispire_storage::targets;

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

/// The whole list when asked nothing, as before paging existed; a page when asked one — cut
/// from what the caller sees, the visibility applied first.
pub async fn list(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RepositorySummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let allowance = caller.allowance(&state).await?;
    let rows = targets::list_repositories(&state.db, &allowance.visibility, window).await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| RepositorySummary {
                id: r.id,
                display_name: r.name.clone(),
                name: r.name.unwrap_or_default(),
                url: r.url,
                branch: Some(r.branch),
                sub_path: r.sub_path,
                tier: Some(r.tier),
                project_id: r.project_id,
                project_name: r.project_name,
                open_issues: u64::try_from(r.open_issues).unwrap_or(0),
                scan_manual_only: r.scan_manual_only,
                scan_cron: r.scan_cron,
                scan_interval_minutes: r.scan_interval_minutes,
                required_agent_label: r.required_agent_label,
                last_scan: r.last_scan.map(|s| LastScan {
                    id: s.id,
                    status: s.status,
                    created_at: s.created_at,
                    error: s.error,
                }),
            })
            .collect(),
    ))
}
