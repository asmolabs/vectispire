//! `/api/v1/containers` — the images under watch, narrowed to what the caller sees, and a scan of one
//! requested. **CI/CD contracts**, as for the repositories.

use crate::auth::{Administrator, AnyAccount, Caller, ReadScope, ScanScope};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::routes::repositories::ListQuery;
use crate::routes::scan_trigger;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::query_param;
use vectispire_domain::scan_view::QueuedScan;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_view::ContainerSummary;
use vectispire_kernel::ids::ContainerId;
use vectispire_storage::targets;

pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ContainerSummary>>> {
    let window = query.window()?;
    let allowance = caller.allowance(&state).await?;
    Ok(Json(
        targets::list_containers(&state.db, &allowance.visibility, window).await?,
    ))
}

/// `POST /api/v1/containers/{id}/scan`, under the repository trigger's rules.
pub(in crate::routes) async fn trigger_scan(
    State(state): State<AppState>,
    caller: Caller<Administrator, ScanScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<QueuedScan>> {
    let id = query_param::path_id(&id)?;
    scan_trigger::queue(&state, &caller, ScanTarget::Container(ContainerId(id)))
        .await
        .map(Json)
}
