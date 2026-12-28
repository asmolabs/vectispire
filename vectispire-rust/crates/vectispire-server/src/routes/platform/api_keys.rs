//! `/api/v1/api-keys` — the integration keys' administration screen, administrators only. **A screen's
//! routes**: camelCase, `ListWindow` paging, 201 on an issue; the rules, the refusals and the audit
//! sentences are Java's (`ApiKeyAdministrationService`, `ApiKeys`).
//!
//! **A key acts for the account that issued it** (decision 0024): its role, its visibility narrowed by
//! the key's restriction, and nothing once the account is deactivated. **Its secret is shown once**, in
//! the answer to its issue; only its Argon2id hash and its prefix are stored.
//!
//! **An agent's key is not this screen's**: it is created with its agent, belongs to it, and is revoked
//! with it by the agents' administration. It is not listed here, and revoking one here is a 404.
//!
//! The reads, the writes and their audit entries are [`crate::api_keys_service`]'s.

use crate::api_keys_service as service;
use crate::auth::{Actor, Administrator, Caller, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::api_key_admin::{
    ApiKeySummary, IssuedKey, KeyIssue, KeyRequest, KeyTargets,
};
use vectispire_domain::paging::ListWindow;

/// `GET /api/v1/api-keys`: the integration keys, newest first, all of them or one page — never a hash.
/// Paged by the statement once the agents' keys are left out, and only the page's targets named.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ApiKeySummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `POST /api/v1/api-keys`: a key acting for the caller — **the only answer that carries its secret**.
pub(in crate::routes) async fn issue(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Body(body): Body<KeyRequest>,
) -> ApiResult<(StatusCode, Json<IssuedKey>)> {
    let request = KeyIssue::try_from(&body)?;
    let issued = service::issue(&state, &Actor::from(&caller), &allowance, request).await?;
    Ok((StatusCode::CREATED, Json(issued)))
}

/// `DELETE /api/v1/api-keys/{id}`: the row goes. **A governor's key is administered by a governor**, as
/// its account is: an administrator could otherwise stop the pipeline of the role that lifts the rules.
pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    let id = uuid::Uuid::parse_str(&raw).map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid key id: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })?;
    service::revoke(&state, &Actor::from(&caller), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/api-keys/targets`: what a key may be restricted to, named, in the order the targets
/// were created.
pub(in crate::routes) async fn restriction_targets(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<KeyTargets>> {
    Ok(Json(service::restriction_targets(&state).await?))
}
