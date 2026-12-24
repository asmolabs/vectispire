//! `/api/v1/auth` — sign-in, who am I, sign-out, password change, and the single sign-on hand-off's
//! exchange. The second factor's routes are [`crate::routes::mfa`]'s.
//!
//! **Sign-in is two steps for an account with a second factor**, as Java's: the password opens no
//! session, it answers `mfa_required` with a challenge's token, and `/mfa/verify` trades the token and a
//! code for the session.
//!
//! Every step — the throttle, the refusals and their order, the audit entries, the work that equalises a
//! refusal's timing — is [`crate::auth_service`]'s. A handler hands it the client and the body as they came:
//! nothing is judged here, so nothing is refused before the service's first line.

use crate::auth::{AnyAccount, Caller, Client, OwnAccount, Personal};
use crate::auth_service as service;
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::single_sign_on::HANDOFF_COOKIE;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use vectispire_domain::api::{
    ChangePasswordRequest, LoginRequest, LoginResponse, PasswordChanged, SignInMethods, UserSummary,
};
use vectispire_domain::view::{LanguageChoice, ViewChoice};

pub(in crate::routes) async fn login(
    State(state): State<AppState>,
    client: Client,
    Body(body): Body<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    Ok(Json(service::login(&state, &client, body).await?))
}

/// The hand-off cookie's value, when the request carries a non-blank one.
fn handoff_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == HANDOFF_COOKIE && !value.trim().is_empty())
        .map(|(_, value)| value.to_owned())
}

/// `POST /api/v1/auth/session/exchange`: trades the single sign-on's hand-off cookie for a session of its
/// own, **once** — the hand-off row is consumed, and of two exchanges of one cookie only the one whose
/// delete removed it is answered with a session. The cookie is cleared whatever the outcome: it is worth
/// one attempt. The hand-off is opened by single sign-on's callback ([`crate::single_sign_on`]).
pub(in crate::routes) async fn exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> crate::openapi::WithCookie<ApiResult<Json<LoginResponse>>> {
    let Some(token) = handoff_token(&headers) else {
        return crate::openapi::WithCookie::none(Err(ApiError::unauthorized(
            "No sign-on to complete.",
        )));
    };
    let cleared = if state.access.sign_on.secure() {
        HeaderValue::from_static("zs_handoff=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure")
    } else {
        HeaderValue::from_static("zs_handoff=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
    };
    crate::openapi::WithCookie::new(cleared, service::exchanged(&state, &token).await.map(Json))
}

/// What this deployment accepts as a way in: the password unless it was closed behind a provider, and
/// the provider's button with its label — and the installation's name, as `VECTISPIRE_BRAND_NAME` spells it,
/// which the interface's header shows with that case. Answered to anyone, as Java answers it: a name a
/// signed-out visitor may read.
pub(in crate::routes) async fn methods(State(state): State<AppState>) -> Json<SignInMethods> {
    Json(service::methods(&state).await)
}

pub(in crate::routes) async fn me(caller: Caller<OwnAccount>) -> Json<UserSummary> {
    Json(service::summary(
        &caller.account,
        caller.credential.assurance,
    ))
}

/// The account's own switch between the simplified view and everything, kept for its next sign-in.
///
/// **Nothing is authorized by it**: the answer is the account's summary with the view it now opens on, and no
/// other route reads the column. Not audited for the same reason — the trail records who did what to the
/// estate, and a person rearranging their own menu did nothing to it.
///
/// `AnyAccount`, not `OwnAccount`: a session that still owes a password change or a second factor is for
/// that and for signing out, and the audit reader's two screens leave nothing to shorten — neither is shown
/// the switch, and neither is given one more thing it may write.
pub(in crate::routes) async fn choose_view(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Body(body): Body<ViewChoice>,
) -> ApiResult<Json<UserSummary>> {
    Ok(Json(service::choose_view(&state, &caller, body).await?))
}

/// The account's own choice of language, kept for its next sign-in — the twin of [`choose_view`], neither
/// authorizing nor audited for the same reasons.
///
/// `Personal`, where the view's is `AnyAccount`: the audit reader has no view to shorten, but it reads its two
/// screens in a language as everyone does. A session that owes a password change or a second factor still may
/// not: the browser keeps the choice meanwhile, and the account takes it at the next click once it is free.
pub(in crate::routes) async fn choose_language(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Body(body): Body<LanguageChoice>,
) -> ApiResult<Json<UserSummary>> {
    Ok(Json(service::choose_language(&state, &caller, body).await?))
}

/// The row disappears: signing out is real, a tab left open elsewhere included.
pub(in crate::routes) async fn logout(
    State(state): State<AppState>,
    caller: Caller<OwnAccount>,
) -> ApiResult<StatusCode> {
    service::logout(&state, &caller).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(in crate::routes) async fn change_password(
    State(state): State<AppState>,
    caller: Caller<OwnAccount>,
    Body(body): Body<ChangePasswordRequest>,
) -> ApiResult<Json<PasswordChanged>> {
    Ok(Json(service::change_password(&state, &caller, body).await?))
}
