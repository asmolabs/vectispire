//! `/api/v1/auth/mfa/*` — the second factor: enrolment (`setup`, then `enable` with the current password
//! and a first code), its removal with a current code (`disable`), its replacement (`replace`), and the
//! second step of a sign-in (`verify`) — Java's `TotpService` and `AuthenticationFlowService.verify`.
//!
//! Each handler extracts its caller and body, delegates to [`crate::mfa_service`], and returns JSON.

use crate::auth::{Caller, Client, Enrolling, Personal};
use crate::error::ApiResult;
use crate::extract::Body;
use crate::mfa_service;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::api::LoginResponse;
use vectispire_domain::mfa::{
    MfaDisableRequest, MfaDisabled, MfaEnableRequest, MfaEnabled, MfaReplaceRequest, MfaReplaced,
    MfaSetup, MfaVerifyRequest,
};

/// `POST /api/v1/auth/mfa/verify`: the second step of a sign-in — anonymous, since it is what issues the
/// session.
pub(in crate::routes) async fn verify(
    State(state): State<AppState>,
    client: Client,
    Body(body): Body<MfaVerifyRequest>,
) -> ApiResult<Json<LoginResponse>> {
    Ok(Json(mfa_service::verify(&state, &client, body).await?))
}

/// `POST /api/v1/auth/mfa/setup`: a new secret and the URI an app scans. Nothing is stored: the secret
/// comes back with `/enable` — or `/replace`, over a factor already on — proved by a code.
pub(in crate::routes) async fn setup(caller: Caller<Enrolling>) -> ApiResult<Json<MfaSetup>> {
    Ok(Json(mfa_service::setup(&caller.account.username)?))
}

/// `POST /api/v1/auth/mfa/enable`: **the password first**, then the secret and code.
pub(in crate::routes) async fn enable(
    State(state): State<AppState>,
    caller: Caller<Enrolling>,
    Body(body): Body<MfaEnableRequest>,
) -> ApiResult<Json<MfaEnabled>> {
    Ok(Json(mfa_service::enable(&state, &caller, body).await?))
}

/// `POST /api/v1/auth/mfa/disable`: a current code or a backup code — **on the sign-in's budget of wrong
/// codes**; never an account whose role requires a second factor.
pub(in crate::routes) async fn disable(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Body(body): Body<MfaDisableRequest>,
) -> ApiResult<Json<MfaDisabled>> {
    Ok(Json(mfa_service::disable(&state, &caller, body).await?))
}

/// `POST /api/v1/auth/mfa/replace`: one's own second factor moved to a new secret **on proof of the current
/// one**.
pub(in crate::routes) async fn replace(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Body(body): Body<MfaReplaceRequest>,
) -> ApiResult<Json<MfaReplaced>> {
    Ok(Json(mfa_service::replace(&state, &caller, body).await?))
}
