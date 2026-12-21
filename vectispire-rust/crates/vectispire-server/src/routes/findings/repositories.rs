//! `/api/v1/repositories` — the inventory, narrowed to what the caller sees, and a scan of one
//! requested. **CI/CD contracts**: a session and an API key get the same answer.

use crate::auth::{Administrator, AnyAccount, Caller, ReadScope, ScanScope, Scoped};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::scan_trigger;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::api::RepositorySummary;
use vectispire_domain::duplicates::DuplicateTarget;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::scan_view::QueuedScan;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;

/// `limit` and `offset`, read as Spring reads an `Integer` — then held to `ListWindow`'s rule.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct ListQuery {
    limit: Option<String>,
    offset: Option<String>,
}

impl ListQuery {
    pub(in crate::routes) fn window(&self) -> ApiResult<Option<ListWindow>> {
        let limit = query_param::integer("limit", self.limit.as_deref())?;
        let offset = query_param::integer("offset", self.offset.as_deref())?;
        Ok(ListWindow::requested(
            limit.map(i64::from),
            offset.map(i64::from),
        )?)
    }
}

/// The whole list when asked nothing, as before paging existed; a page when asked one — cut from
/// what the caller sees, the visibility applied first.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RepositorySummary>>> {
    let window = query.window()?;
    Ok(Json(
        crate::targets_service::repositories(&state, &allowance, window).await?,
    ))
}

/// `POST /api/v1/repositories/{id}/scan`. An administrator's — a scan costs machine time and the queue
/// is shared — or a key with the `scan` scope whose account is one.
pub(in crate::routes) async fn trigger_scan(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator, ScanScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<QueuedScan>> {
    let id = query_param::path_id(&id)?;
    scan_trigger::queue(
        &state,
        &caller,
        &allowance,
        ScanTarget::Repository(RepositoryId(id)),
    )
    .await
    .map(Json)
}

/// `GET /api/v1/repositories/duplicates`: the repositories filed more than once on one branch and
/// sub-path, grouped — of those the caller sees — each group oldest first; every group, or one page of
/// groups, never a group cut in two, which would read as a target filed once. An administrator's: merging
/// is done by hand.
pub(in crate::routes) async fn duplicates(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Params(query): Params<crate::routes::accounts::ListQuery>,
) -> ApiResult<Json<Vec<DuplicateTarget>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let allowance = caller.allowance(&state).await?;
    Ok(Json(
        crate::targets_service::duplicates(&state, &allowance, window).await?,
    ))
}
