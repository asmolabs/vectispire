//! `/api/v1/auth` — sign-in, who am I, sign-out, password change.

use crate::auth::{Caller, Client, OwnAccount};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::state::AppState;
use crate::throttle::Keys;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use vectispire_domain::api::{
    ChangePasswordRequest, LoginRequest, LoginResponse, PasswordChanged, SignInMethods, UserSummary,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_storage::audit::Record;
use vectispire_storage::sessions::{self, Origin, Session};
use vectispire_storage::users::{self, Account};

/// Java's `AccountRules`: 2 to 64 of letters, digits, `.`, `_`, `-`.
fn is_well_formed_username(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub const MINIMUM_PASSWORD_LENGTH: usize = 12;

fn summary(account: &Account) -> UserSummary {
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

    // **A name no account can hold opens no account**: the collation reads past characters no
    // account name contains (U+00AD, U+200B…), so such a name is answered as an unknown one.
    let found = if is_well_formed_username(&username) {
        users::find_by_username(db, &username).await?
    } else {
        None
    };
    let keys = Keys::of(&username, found.as_ref().map(|a| a.id), &client.address);
    let refused = |operation, description: String| {
        Record::new(operation, username.clone(), description)
            .by(username.clone())
            .from_client(Some(client.address.clone()), client.user_agent.clone())
    };

    if let Some(wait) = state.throttle.wait(&keys, now) {
        let seconds = u64::try_from(wait.num_seconds()).unwrap_or(0).max(1);
        state
            .audit(refused(
                AuditOperation::LoginBlocked,
                format!("Attempt refused by the throttle ({seconds}s to wait)"),
            ))
            .await;
        return Err(ApiError::throttled(ProblemCode::RateLimited, seconds));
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
        // **Fail closed.** The second factor is not ported yet; opening a session here would
        // let a password alone into an account its owner protected with two.
        state
            .audit(
                refused(
                    AuditOperation::LoginSuccess,
                    "Password accepted, second factor required".to_owned(),
                )
                .by(account.username.clone()),
            )
            .await;
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemCode::Unavailable,
            "This account signs in with a second factor, which this control plane does not verify yet.",
        ));
    }

    let issued = vectispire_crypto::issue_session_token().map_err(|e| ApiError::internal(&e))?;
    let session = Session {
        token_hash: issued.hash.clone(),
        user_id: account.id,
        created_at: now,
        last_seen_at: now,
        expires_at: now + state.sessions.absolute_lifetime,
    };
    sessions::insert(
        db,
        &session,
        Origin {
            user_agent: client.user_agent.as_deref(),
            ip_address: Some(&client.address),
        },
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
        expires_at: Some(session.expires_at),
        user: Some(summary(&account)),
        mfa_required: false,
        mfa_token: None,
    }))
}

/// Single sign-on is not ported: password sign-in only, which the screen reads.
pub async fn methods() -> Json<SignInMethods> {
    Json(SignInMethods {
        password: true,
        configured: false,
        label: None,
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
    sessions::delete(&state.db, &caller.session_hash).await?;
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
        let seconds = u64::try_from(wait.num_seconds()).unwrap_or(0).max(1);
        state
            .audit(caller.record(
                AuditOperation::LoginBlocked,
                &resource,
                format!("Password change refused by the throttle ({seconds}s to wait)"),
            ))
            .await;
        return Err(ApiError::throttled(ProblemCode::RateLimited, seconds));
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
    if next.is_empty() {
        return Err(ApiError::bad_request("A password is required."));
    }
    // Java's `String.length()`: UTF-16 units.
    if next.encode_utf16().count() < MINIMUM_PASSWORD_LENGTH {
        return Err(ApiError::bad_request(format!(
            "The password must be at least {MINIMUM_PASSWORD_LENGTH} characters."
        )));
    }
    if next == current {
        return Err(ApiError::bad_request(
            "The new password is the same as the old one.",
        ));
    }

    let hash = state.hash_password(next).await?;
    let revoked = users::change_own_password(
        &state.db,
        account.id,
        &hash,
        now,
        Some(&caller.session_hash),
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
