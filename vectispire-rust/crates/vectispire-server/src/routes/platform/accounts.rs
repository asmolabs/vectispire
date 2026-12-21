//! `/api/v1/users` — the accounts' administration screen, administrators only. **A screen's routes**:
//! camelCase, `ListWindow` paging, 201 on a creation; the rules, the refusals and the audit sentences are
//! Java's (`AccountAdministrationService`, `AccountRules`).
//!
//! Each handler extracts its path, query and body, delegates to [`crate::accounts_service`], and maps the
//! outcome to an HTTP status and JSON body.

use crate::accounts_service::{self as service, AccountOutcome};
pub(in crate::routes) use crate::accounts_service::{account_records, require_grantable};
use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::account_admin::{
    AccountListing, AccountSummary, CreateAccountRequest, UpdateAccountRequest,
};
use vectispire_domain::account_requests::AccountRequestView;
use vectispire_domain::grants::{GrantRequest, TargetGrant};
use vectispire_domain::paging::ListWindow;

/// A path's id: a number, or a 400 problem rather than axum's plain text.
pub(in crate::routes) fn path_id(raw: &str, what: &str) -> ApiResult<i64> {
    raw.parse().map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid {what} id: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct ListQuery {
    pub(in crate::routes) limit: Option<i64>,
    pub(in crate::routes) offset: Option<i64>,
}

/// `GET /api/v1/users`: the accounts by username, all of them or one page, with the caller's own id.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<AccountListing>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(
        service::list(&state, caller.account.id, window).await?,
    ))
}

/// What a creation or a change came to: applied — the account — or filed for a second administrator —
/// the request, answered 202.
pub(in crate::routes) enum Outcome {
    Created(AccountSummary),
    Changed(AccountSummary),
    Filed(AccountRequestView),
}

impl From<AccountOutcome> for Outcome {
    fn from(outcome: AccountOutcome) -> Self {
        match outcome {
            AccountOutcome::Created(account) => Self::Created(account),
            AccountOutcome::Changed(account) => Self::Changed(account),
            AccountOutcome::Filed(request) => Self::Filed(request),
        }
    }
}

impl IntoResponse for Outcome {
    fn into_response(self) -> Response {
        match self {
            Self::Created(account) => (StatusCode::CREATED, Json(account)).into_response(),
            Self::Changed(account) => Json(account).into_response(),
            Self::Filed(request) => (StatusCode::ACCEPTED, Json(request)).into_response(),
        }
    }
}

/// The contract's three answers: the account created (201) or changed (200), or the request filed (202).
impl crate::openapi::Responds for Outcome {
    fn describe(
        operation: &mut crate::openapi::Operation,
        schemas: &mut crate::openapi::Generators,
    ) {
        let account = schemas.written::<AccountSummary>();
        operation.respond(
            "200",
            "Changed.",
            Some(("application/json", account.clone())),
        );
        operation.respond("201", "Created.", Some(("application/json", account)));
        let filed = schemas.written::<AccountRequestView>();
        operation.respond(
            "202",
            "Filed for a second administrator.",
            Some(("application/json", filed)),
        );
    }
}

/// `POST /api/v1/users`: an account that must change its password at its first sign-in — or, under
/// four-eyes, the creation of one with an approving role filed for a second administrator.
pub(in crate::routes) async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<CreateAccountRequest>,
) -> ApiResult<Outcome> {
    Ok(service::create(&state, &caller, body).await?.into())
}

/// `PATCH /api/v1/users/{id}`: the role, the activation, a password reset, the address — every member
/// left out left as it is. Under four-eyes, a change that makes an approver is filed; its activation and
/// its address apply at once all the same — stopping an account must not wait for a second person.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<UpdateAccountRequest>,
) -> ApiResult<Outcome> {
    let id = path_id(&raw, "account")?;
    Ok(service::update(&state, &caller, id, body).await?.into())
}

/// `DELETE /api/v1/users/{id}`.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "account")?;
    service::remove(&state, &caller, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/users/{id}/password-change-requirement`: for an account that signs in through the
/// identity provider only.
pub(in crate::routes) async fn lift_password_requirement(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<AccountSummary>> {
    let id = path_id(&raw, "account")?;
    Ok(Json(
        service::lift_password_requirement(&state, &caller, id).await?,
    ))
}

/// `DELETE /api/v1/users/{id}/second-factor`: the way back for an account locked out of its own factor.
pub(in crate::routes) async fn reset_second_factor(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<AccountSummary>> {
    let id = path_id(&raw, "account")?;
    Ok(Json(
        service::reset_second_factor(&state, &caller, id).await?,
    ))
}

/// `GET /api/v1/users/{id}/targets`: what the account is granted itself.
pub(in crate::routes) async fn grants(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let id = path_id(&raw, "account")?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::grants(&state, id, window).await?))
}

/// `PUT /api/v1/users/{id}/targets`: replaces the grants wholesale.
pub(in crate::routes) async fn replace_grants(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<Vec<Option<GrantRequest>>>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let id = path_id(&raw, "account")?;
    Ok(Json(
        service::replace_grants(&state, &caller, id, body).await?,
    ))
}
