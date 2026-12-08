//! `/api/v1/auth` — sign-in, who am I, sign-out, password change, and the single sign-on hand-off's
//! exchange. The second factor's routes are [`super::mfa`]'s.
//!
//! **Sign-in is two steps for an account with a second factor**, as Java's: the password opens no
//! session, it answers `mfa_required` with a challenge's token, and `/mfa/verify` trades the token and a
//! code for the session.

use super::mfa::Challenge;
use crate::auth::{Caller, Client, OwnAccount};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::single_sign_on::HANDOFF_COOKIE;
use crate::state::AppState;
use crate::throttle::Keys;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::account::{NewPassword, Username};
use vectispire_domain::api::{
    ChangePasswordRequest, LoginRequest, LoginResponse, PasswordChanged, SignInMethods, UserSummary,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::mfa::sentences as mfa_sentences;
use vectispire_domain::oidc;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::HANDOFF_LIFETIME;
use vectispire_domain::siem::SecurityEventType;
use vectispire_storage::audit::Record;
use vectispire_storage::sessions::{self, Origin, Session};
use vectispire_storage::users::{self, Account};

pub(super) fn summary(account: &Account) -> UserSummary {
    UserSummary {
        username: account.username.clone(),
        display_name: account.display_name.clone(),
        role: account.role.wire_name().to_owned(),
        must_change_password: account.must_change_password,
        mfa_enabled: account.mfa_enabled,
    }
}

pub async fn login(
    State(state): State<AppState>,
    client: Client,
    Body(body): Body<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let username = body.username.unwrap_or_default();
    let password = body.password.unwrap_or_default();
    let db = &state.db;
    let now = state.clock.now();

    // **The password door closed** (`VECTISPIRE_PASSWORD_LOGIN=false` behind a provider): refused before the
    // throttle and before any account is looked up, and audited — single sign-on carries the realm's policy.
    if !state.sign_on.methods().password_allowed() {
        state
            .audit(
                Record::new(
                    AuditOperation::LoginBlocked,
                    username.clone(),
                    oidc::PASSWORD_DISABLED_AUDITED,
                )
                .by(username.clone())
                .from_client(Some(client.address.clone()), client.user_agent.clone()),
            )
            .await;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ProblemCode::Forbidden,
            oidc::PASSWORD_DISABLED,
        ));
    }

    // **A name no account can hold opens no account**: the collation reads past characters no
    // account name contains (U+00AD, U+200B…), so such a name is answered as an unknown one.
    let found = match Username::try_from(username.as_str()) {
        Ok(name) => users::find_by_username(db, &name).await?,
        Err(_) => None,
    };
    let keys = Keys::of(&username, found.as_ref().map(|a| a.id), &client.address);
    let refused = |operation, description: String| {
        Record::new(operation, username.clone(), description)
            .by(username.clone())
            .from_client(Some(client.address.clone()), client.user_agent.clone())
    };

    if let Some(wait) = state.throttle.wait(&keys, now) {
        let seconds = u64::try_from(wait.whole_seconds()).unwrap_or(0).max(1);
        state
            .audit(
                refused(
                    AuditOperation::LoginBlocked,
                    format!("Attempt refused by the throttle ({seconds}s to wait)"),
                )
                .signalling(SecurityEventType::SignInThrottled),
            )
            .await;
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }

    // One derivation whatever the name: an unknown or deactivated account is verified against the
    // stand-in, so the answer's timing says nothing about whether the account exists.
    let active = found.filter(|a| a.active);
    let hash = active.as_ref().and_then(|a| a.password_hash.clone());
    let matches = state.verify_password(password.clone(), hash).await?;
    let Some(account) = active.filter(|_| matches) else {
        state.throttle.failed(&keys, now);
        // Silent on whether the account exists, here too: the log is read by people.
        state
            .audit(refused(
                AuditOperation::LoginFailure,
                "Login failed".to_owned(),
            ))
            .await;
        return Err(ApiError::unauthorized("Invalid credentials."));
    };
    state.throttle.succeeded(&keys);

    if vectispire_crypto::needs_rehash(account.password_hash.as_deref()) {
        let rehashed = state.hash_password(password).await?;
        users::set_password(db, account.id, &rehashed, account.must_change_password, now).await?;
    }

    if account.mfa_enabled {
        // **No session yet**: it is opened when the code is verified, and not before.
        state
            .audit(
                refused(
                    AuditOperation::LoginSuccess,
                    mfa_sentences::PASSWORD_ACCEPTED.to_owned(),
                )
                .by(account.username.clone()),
            )
            .await;
        return match super::mfa::challenge(&state, &account, &client).await? {
            // A locked second factor issues no challenge.
            Challenge::Locked(wait) => Err(ApiError::throttled(ProblemCode::RateLimited, wait)),
            Challenge::Saturated => Err(super::mfa::saturated()),
            Challenge::Issued(token) => Ok(Json(LoginResponse {
                token: None,
                expires_at: None,
                user: None,
                mfa_required: true,
                mfa_token: Some(token),
            })),
        };
    }

    let issued = open_session(
        &state,
        account.id,
        client.user_agent.as_deref(),
        Some(&client.address),
    )
    .await?;
    state
        .audit(
            Record::new(
                AuditOperation::LoginSuccess,
                account.username.clone(),
                "Login succeeded",
            )
            .by(account.username.clone())
            .from_client(Some(client.address.clone()), client.user_agent.clone()),
        )
        .await;
    Ok(Json(LoginResponse {
        token: Some(issued.token),
        expires_at: Some(issued.expires_at),
        user: Some(summary(&account)),
        mfa_required: false,
        mfa_token: None,
    }))
}

/// A session just opened: the token — its only copy, the row holds the hash — and when it ends.
pub(super) struct Issued {
    pub token: String,
    pub expires_at: vectispire_domain::instant::Instant,
}

/// Opens a session for the account, recorded as opened from `user_agent` and `ip_address`.
pub(super) async fn open_session(
    state: &AppState,
    account: i64,
    user_agent: Option<&str>,
    ip_address: Option<&str>,
) -> ApiResult<Issued> {
    let now = state.clock.now();
    let issued = vectispire_crypto::issue_session_token().map_err(|e| ApiError::internal(&e))?;
    let session = Session {
        token_hash: issued.hash.clone(),
        user_id: account,
        created_at: now,
        last_seen_at: now,
        expires_at: now + state.sessions.absolute_lifetime,
    };
    sessions::insert(
        &state.db,
        &session,
        Origin {
            user_agent,
            ip_address,
        },
    )
    .await?;
    Ok(Issued {
        token: issued.token,
        expires_at: session.expires_at,
    })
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
pub async fn exchange(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(token) = handoff_token(&headers) else {
        return ApiError::unauthorized("No sign-on to complete.").into_response();
    };
    let cleared = [(
        header::SET_COOKIE,
        HeaderValue::from_static("zs_handoff=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"),
    )];
    match exchanged(&state, &token).await {
        Ok(answer) => (cleared, Json(answer)).into_response(),
        Err(refusal) => (cleared, refusal).into_response(),
    }
}

async fn exchanged(state: &AppState, token: &str) -> ApiResult<LoginResponse> {
    let expired = || ApiError::unauthorized("This sign-on has expired.");
    let hash = vectispire_crypto::handoff_hash_of(token);
    let Some(handoff) = sessions::handoff(&state.db, &hash).await? else {
        return Err(expired());
    };
    // Its lifetime is the cookie's: a cookie the browser kept, or a value copied out of a log, is worth
    // nothing after it.
    if handoff.created_at + HANDOFF_LIFETIME < state.clock.now() {
        sessions::delete(&state.db, &hash).await?;
        return Err(expired());
    }
    let Some(account) = users::find_by_id(&state.db, handoff.user_id)
        .await?
        .filter(|a| a.active)
    else {
        sessions::delete(&state.db, &hash).await?;
        return Err(ApiError::unauthorized("Account not found."));
    };
    if !sessions::consume(&state.db, &hash).await? {
        return Err(expired());
    }
    let issued = open_session(
        state,
        account.id,
        handoff.user_agent.as_deref(),
        handoff.ip_address.as_deref(),
    )
    .await?;
    Ok(LoginResponse {
        token: Some(issued.token),
        expires_at: Some(issued.expires_at),
        user: Some(summary(&account)),
        mfa_required: false,
        mfa_token: None,
    })
}

/// What this deployment accepts as a way in: the password unless it was closed behind a provider, and
/// the provider's button with its label.
pub async fn methods(State(state): State<AppState>) -> Json<SignInMethods> {
    let methods = state.sign_on.methods();
    Json(SignInMethods {
        password: methods.password_allowed(),
        configured: methods.single_sign_on(),
        label: state.sign_on.label().map(str::to_owned),
        gitlab_url: None,
        brand_name: None,
    })
}

pub async fn me(caller: Caller<OwnAccount>) -> Json<UserSummary> {
    Json(summary(&caller.account))
}

/// The row disappears: signing out is real, a tab left open elsewhere included.
pub async fn logout(
    State(state): State<AppState>,
    caller: Caller<OwnAccount>,
) -> ApiResult<StatusCode> {
    sessions::delete(&state.db, &caller.credential.hash).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn change_password(
    State(state): State<AppState>,
    caller: Caller<OwnAccount>,
    Body(body): Body<ChangePasswordRequest>,
) -> ApiResult<impl IntoResponse> {
    let current = body.current_password.unwrap_or_default();
    let next = body.new_password.unwrap_or_default();
    let account = &caller.account;
    let now = state.clock.now();
    let keys = Keys::of(&account.username, Some(account.id), &caller.client.address);
    let resource = account.id.to_string();

    if let Some(wait) = state.throttle.wait(&keys, now) {
        let seconds = u64::try_from(wait.whole_seconds()).unwrap_or(0).max(1);
        state
            .audit(
                caller
                    .record(
                        AuditOperation::LoginBlocked,
                        &resource,
                        format!("Password change refused by the throttle ({seconds}s to wait)"),
                    )
                    .signalling(SecurityEventType::SignInThrottled),
            )
            .await;
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    // Proving who one is: a stolen session alone does not change the password.
    if !state
        .verify_password(current.clone(), account.password_hash.clone())
        .await?
    {
        state.throttle.failed(&keys, now);
        state
            .audit(caller.record(
                AuditOperation::LoginFailure,
                &resource,
                "Password change refused: the current password was wrong",
            ))
            .await;
        // 401 and not 400: what is missing is proof of identity, not a well-formed field.
        return Err(ApiError::unauthorized("Current password is incorrect."));
    }
    state.throttle.succeeded(&keys);
    let next = NewPassword::replacing(next, &current)?;

    let hash = state.hash_password(next.into_inner()).await?;
    let revoked = users::change_own_password(
        &state.db,
        account.id,
        &hash,
        now,
        Some(&caller.credential.hash),
    )
    .await?;
    let keys_note = match revoked.len() {
        0 => String::new(),
        1 => "; 1 API key revoked".to_owned(),
        n => format!("; {n} API keys revoked"),
    };
    state
        .audit(caller.record(
            AuditOperation::PasswordChanged,
            &resource,
            format!("Password changed by {}{keys_note}", account.username),
        ))
        .await;
    for key in &revoked {
        state
            .audit(caller.record(
                AuditOperation::ApiKeyDeleted,
                key.id.clone(),
                format!(
                    "API key revoked with its account's password change: {} (account {})",
                    key.name, account.username
                ),
            ))
            .await;
    }
    Ok(Json(PasswordChanged {
        must_change_password: false,
        revoked_api_keys: revoked.len() as u64,
    }))
}
