//! `/api/v1/account-requests` — the account changes waiting for a second administrator under four-eyes:
//! listed, approved, rejected. Administrators only. **A screen's routes**: camelCase, `ListWindow` paging;
//! the rules, the refusals, their problem codes and the audit sentences are Java's
//! (`AccountRequestService`, `ApproverIndependence`).
//!
//! Each handler parses its path and query and delegates to [`crate::account_requests_service`], which
//! holds the reads, the transaction that decides the request and the audit entries that follow its commit.

use crate::account_requests_service as service;
use crate::auth::{Administrator, Caller};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::routes::accounts::{ListQuery, path_id};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::account_admin::AccountSummary;
use vectispire_domain::account_requests::AccountRequestListing;
use vectispire_domain::paging::ListWindow;

/// `GET /api/v1/account-requests`: the requests waiting, oldest first — all of them or one page — and
/// how many wait. A decided request is in the audit log, not here.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<AccountRequestListing>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `POST /api/v1/account-requests/{id}/approve`: applies the request as the caller and answers the
/// account as it now stands.
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<AccountSummary>> {
    let id = path_id(&raw, "account request")?;
    Ok(Json(service::approve(&state, &caller, id).await?))
}

/// `POST /api/v1/account-requests/{id}/reject`: drops the request, applying nothing; its requester may,
/// which withdraws it.
pub(in crate::routes) async fn reject(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "account request")?;
    service::reject(&state, &caller, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
