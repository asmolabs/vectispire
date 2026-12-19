//! `/api/v1/auth` — sign-in, who am I, sign-out, password change, and the single sign-on hand-off's
//! exchange. The second factor's routes are [`crate::routes::mfa`]'s.
//!
//! **Sign-in is two steps for an account with a second factor**, as Java's: the password opens no
//! session, it answers `mfa_required` with a challenge's token, and `/mfa/verify` trades the token and a
//! code for the session.

use crate::auth::{AnyAccount, Caller, Client, OwnAccount, Personal};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::mfa_service::{self, Challenge, Verdict};
use crate::single_sign_on::HANDOFF_COOKIE;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use vectispire_domain::account::{CurrentPassword, NewPassword, Username};
use vectispire_domain::api::{
    ChangePasswordRequest, LoginRequest, LoginResponse, PasswordChanged, SignInMethods, UserSummary,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::login_throttle::{self, Ceilings, ClientId, WINDOW};
use vectispire_domain::mfa::sentences as mfa_sentences;
use vectispire_domain::oidc;
use vectispire_domain::password_policy::PasswordContext;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::{Assurance, HANDOFF_LIFETIME, Standing};
use vectispire_domain::settings::Setting;
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::view::{InterfaceLanguage, LanguageChoice, ViewChoice, ViewMode};
use vectispire_kernel::ids::UserId;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::is_java_blank;
use vectispire_storage::audit::Record;
use vectispire_storage::sessions::{self, Origin, Session};
use vectispire_storage::settings;
use vectispire_storage::users::{self, Account};

/// The account as the interface reads it, on a session whose sign-in proved `assurance`.
pub(crate) fn summary(account: &Account, assurance: Assurance) -> UserSummary {
    UserSummary {
        username: account.username.clone(),
        display_name: account.display_name.clone(),
        role: account.role,
        must_change_password: account.must_change_password,
        mfa_enabled: account.mfa_enabled,
        second_factor_required: Standing::of(account.role, account.mfa_enabled, assurance)
            == Standing::EnrolmentRequired,
        view: ViewMode::of(account.role, account.view),
        language: account.language,
    }
}

pub(in crate::routes) async fn login(
    State(state): State<AppState>,
    client: Client,
    Body(body): Body<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let started = tokio::time::Instant::now();
    let username = body.username.unwrap_or_default();
    // An absent password is verified as an empty one: refused, after the same work as a wrong one.
    let password = body.password.unwrap_or_else(|| Secret::new(""));
    let db = &state.db;
    let now = state.clock.now();

    // **The password door closed** (`VECTISPIRE_PASSWORD_LOGIN=false` behind a provider): refused before the
    // throttle and before any account is looked up, and audited — single sign-on carries the realm's policy.
    if !state.access.sign_on.methods().password_allowed() {
        if let Some(note) = state
            .access
            .throttle
            .client_refused(&ClientId::new(&client.address), now)
        {
            state
                .audit(
                    Record::new(
                        AuditOperation::LoginBlocked,
                        username.clone(),
                        format!("{}{note}", oidc::PASSWORD_DISABLED_AUDITED),
                    )
                    .by(username.clone())
                    .from_client(Some(client.address.clone()), client.user_agent.clone()),
                )
                .await;
        }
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
    let who = ClientId::new(&client.address);
    let account_id = found.as_ref().map(|a| a.id);
    let refused = |operation, description: String| {
        Record::new(operation, username.clone(), description)
            .by(username.clone())
            .from_client(Some(client.address.clone()), client.user_agent.clone())
    };

    // Counted before anything is checked, in the table every instance counts: refused here, the attempt
    // costs no derivation — the throttle must not itself be the lever for a denial of service.
    let ceilings = Ceilings::sign_in(&username, account_id, &who, state.access.throttle.limits());
    let reservation = state.access.throttle.reserve(db, &ceilings, now).await?;
    if let Some(wait) = reservation.retry_after {
        let seconds = u64::try_from(wait.whole_seconds()).unwrap_or(0).max(1);
        // Nothing was checked: a client already refused says nothing new by trying again, and is not given
        // a line of the trail for each attempt (`LoginThrottle::client_refused`).
        if let Some(note) = state.access.throttle.client_refused(&who, now) {
            state
                .audit(
                    refused(
                        AuditOperation::LoginBlocked,
                        format!("Attempt refused by the throttle ({seconds}s to wait){note}"),
                    )
                    .signalling(SecurityEventType::SignInThrottled),
                )
                .await;
        }
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }

    // **The account's budget across clients is spent**: a client the account signed in from within the
    // retention goes on, held to its own ceilings; any other is refused before any hashing — unless it sent
    // the second factor with the password. Asked for an unknown name too, so the question costs the same.
    let over_budget = match reservation.budget {
        Some(_) => {
            !state
                .access
                .throttle
                .is_known_client(db, account_id, &username, &who, now)
                .await?
        }
        None => false,
    };
    let code = body.mfa_code.filter(|code| !is_java_blank(code.expose()));
    if over_budget && code.is_none() {
        let wait = reservation.budget.unwrap_or(WINDOW);
        state.access.throttle.release(db, reservation).await?;
        return Err(account_throttled(&state, &username, account_id, &refused, wait).await);
    }

    // One derivation whatever the name: an unknown or deactivated account is verified against the
    // stand-in, so the answer's timing says nothing about whether the account exists. **Busy is not a
    // failure**: no permit came free, nothing was compared, and the rows are taken back.
    let active = found.filter(|a| a.active);
    // An account bound to the provider has no password here (`Account::sign_in_password`): compared with
    // the stand-in like an unknown one, and answered alike.
    let hash = active
        .as_ref()
        .and_then(|a| a.sign_in_password().map(str::to_owned));
    let matches = match state.verify_password(password.clone(), hash).await {
        Ok(matches) => matches,
        Err(busy) => {
            state.access.throttle.release(db, reservation).await?;
            return Err(busy);
        }
    };
    let authenticated = active.filter(|_| matches);

    // Past the budget a right password is not enough and is answered as a wrong one — the rows stay — or
    // the refusal would say which passwords were right; only the code the owner sent with it opens the
    // way. **At a deadline**: a right password goes on to check and audit the code, which a wrong one never
    // does, and a guesser timing the refusal would learn which candidate was right.
    if over_budget {
        let opened = match (&authenticated, &code) {
            (Some(account), Some(code)) if account.mfa_enabled => {
                code_sent_with_password(&state, account, code.expose(), &client).await?
            }
            _ => false,
        };
        if !opened {
            tokio::time::sleep_until(started + PAST_BUDGET_DEADLINE).await;
            if tokio::time::Instant::now() > started + PAST_BUDGET_DEADLINE + PAST_BUDGET_SLACK {
                tracing::warn!(
                    "A refusal past an account's sign-in budget took longer than its deadline: its timing may tell a right password from a wrong one."
                );
            }
            let wait = reservation.budget.unwrap_or(WINDOW);
            return Err(account_throttled(&state, &username, account_id, &refused, wait).await);
        }
    }

    let Some(account) = authenticated else {
        // The reservation's rows stay: they are this failure. Silent on whether the account exists, here
        // too: the log is read by people.
        state
            .audit(refused(
                AuditOperation::LoginFailure,
                "Login failed".to_owned(),
            ))
            .await;
        return Err(ApiError::unauthorized("Invalid credentials."));
    };
    // **A success clears what it proves, and only that**: the account and the typed name from this client.
    // The client's counter and the account's global one keep what other clients may have made.
    state.access.throttle.release(db, reservation).await?;
    state
        .access
        .throttle
        .clear(
            db,
            &login_throttle::proved_from_this_client(&username, account.id, &who),
        )
        .await?;

    if vectispire_crypto::needs_rehash(account.password_hash.as_deref()) {
        let rehashed = state.hash_password(password).await?;
        users::set_password(
            db,
            vectispire_kernel::ids::UserId(account.id),
            &rehashed,
            account.must_change_password,
            now,
        )
        .await?;
    }

    // Past the budget the code has just been verified: asking for it again would be a challenge the owner
    // already answered.
    if account.mfa_enabled && !over_budget {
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
        return match mfa_service::challenge(&state, &account, &client).await? {
            // A locked second factor issues no challenge.
            Challenge::Locked(wait) => Err(ApiError::throttled(ProblemCode::RateLimited, wait)),
            Challenge::Saturated => Err(mfa_service::saturated()),
            Challenge::Issued(token) => Ok(Json(LoginResponse {
                token: None,
                expires_at: None,
                user: None,
                mfa_required: true,
                mfa_token: Some(token),
            })),
        };
    }

    // Past the budget, the code sent with the password was verified: that sign-in proved the factor.
    let assurance = if over_budget {
        Assurance::SecondFactor
    } else {
        Assurance::Password
    };
    let issued = open_session(
        &state,
        account.id,
        assurance,
        client.user_agent.as_deref(),
        Some(&client.address),
    )
    .await?;
    state
        .audit(
            Record::new(
                AuditOperation::LoginSuccess,
                account.username.clone(),
                if over_budget {
                    "Login succeeded with password and second factor, past the account's spent budget"
                } else {
                    "Login succeeded"
                },
            )
            .by(account.username.clone())
            .from_client(Some(client.address.clone()), client.user_agent.clone()),
        )
        .await;
    Ok(Json(LoginResponse {
        token: Some(issued.token),
        expires_at: Some(issued.expires_at),
        user: Some(summary(&account, assurance)),
        mfa_required: false,
        mfa_token: None,
    }))
}

/// How long a refusal past the account's budget, with a code sent, takes — from the start of the attempt.
/// A second: an Argon2id derivation at the shipped cost and the code's few queries take a fraction of it.
const PAST_BUDGET_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
/// What the deadline may be overrun by before the log says the timing may leak.
const PAST_BUDGET_SLACK: std::time::Duration = std::time::Duration::from_millis(50);

/// A refusal by the account's budget across every client: `account-throttled`, audited and signalled as
/// every throttle's refusal is, and said in the log once a window per budget.
async fn account_throttled(
    state: &AppState,
    username: &str,
    account: Option<i64>,
    refused: &impl Fn(AuditOperation, String) -> Record,
    wait: vectispire_kernel::instant::Duration,
) -> ApiError {
    let budget = account.map_or_else(
        || login_throttle::user_key(username),
        login_throttle::account_key,
    );
    state
        .access
        .throttle
        .warn_budget_spent(&budget, account, wait, state.clock.now());
    let seconds = wait.whole_seconds().max(1);
    if let Some(note) = state
        .access
        .throttle
        .budget_refused(&budget, state.clock.now())
    {
        state
            .audit(
                refused(
                    AuditOperation::LoginBlocked,
                    format!(
                        "Attempt refused: the account's sign-in budget across clients is spent ({seconds}s to wait){note}"
                    ),
                )
                .signalling(SecurityEventType::SignInThrottled),
            )
            .await;
    }
    ApiError::throttled(ProblemCode::AccountThrottled, wait)
}

/// `codeSentWithPassword`: the code sent with a right password past the account's spent budget, on the
/// account's budget of wrong codes as a challenge's code is, and audited the same way. The caller answers
/// the same refusal whatever went wrong.
async fn code_sent_with_password(
    state: &AppState,
    account: &Account,
    code: &str,
    client: &Client,
) -> ApiResult<bool> {
    let db = &state.db;
    let now = state.clock.now();
    let budget = Ceilings::second_factor(account.id);
    let reserved = state.access.throttle.reserve(db, &budget, now).await?;
    if !reserved.admitted() {
        return Ok(false);
    }
    let verdict = mfa_service::code_verdict(state, account, code).await?;
    if let Verdict::Unopenable = verdict {
        // Not compared: nothing counted, nothing audited as a failure (`mfa_service::code_verdict`, which logs the
        // custody's failure). Answered as the refusal is, and not with the custody's 503: reached only with a
        // right password, a distinct answer would tell a guesser which password was right.
        state.access.throttle.release(db, reserved).await?;
        return Ok(false);
    }
    if let Verdict::Proved = verdict {
        state.access.throttle.release(db, reserved).await?;
        state
            .access
            .throttle
            .clear(db, &[login_throttle::second_factor_key(account.id)])
            .await?;
        return Ok(true);
    }
    let locked = state
        .access
        .throttle
        .second_factor_lockout(db, account.id, now)
        .await?
        .is_some();
    let failure = Record::new(
        AuditOperation::LoginFailure,
        account.username.clone(),
        format!(
            "Invalid MFA verification code sent with the password{}",
            if locked {
                mfa_sentences::LOCKED_SUFFIX
            } else {
                ""
            }
        ),
    )
    .by(account.username.clone())
    .from_client(Some(client.address.clone()), client.user_agent.clone());
    state
        .audit(if locked {
            failure.signalling(SecurityEventType::MfaFailureCeiling)
        } else {
            failure
        })
        .await;
    Ok(false)
}

/// A session just opened: the token — its only copy, the row holds the hash — and when it ends.
pub(crate) struct Issued {
    pub(crate) token: Secret,
    pub(crate) expires_at: vectispire_kernel::instant::Instant,
}

/// Opens a session for the account — its sign-in having proved `assurance` —, recorded as opened from
/// `user_agent` and `ip_address`.
pub(crate) async fn open_session(
    state: &AppState,
    account: i64,
    assurance: Assurance,
    user_agent: Option<&str>,
    ip_address: Option<&str>,
) -> ApiResult<Issued> {
    let now = state.clock.now();
    let issued = vectispire_crypto::issue_session_token().map_err(|e| ApiError::internal(&e))?;
    let session = Session {
        token_hash: issued.hash.clone(),
        id: vectispire_crypto::issue_session_id().map_err(|e| ApiError::internal(&e))?,
        user_id: account,
        created_at: now,
        last_seen_at: now,
        expires_at: now + state.access.sessions.absolute_lifetime,
        assurance,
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
    // The client this session was opened for is known to the account from now on: past the account's
    // budget across clients, it is still let through to the password.
    if let Some(address) = ip_address {
        state
            .access
            .throttle
            .remember_client(&state.db, account, &ClientId::new(address), now)
            .await;
    }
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
pub(in crate::routes) async fn exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> crate::openapi::WithCookie<ApiResult<Json<LoginResponse>>> {
    let Some(token) = handoff_token(&headers) else {
        return crate::openapi::WithCookie::none(Err(ApiError::unauthorized(
            "No sign-on to complete.",
        )));
    };
    let cleared =
        HeaderValue::from_static("zs_handoff=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
    crate::openapi::WithCookie::new(cleared, exchanged(&state, &token).await.map(Json))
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
    let Some(account) =
        users::find_by_id(&state.db, vectispire_kernel::ids::UserId(handoff.user_id))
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
        handoff.assurance,
        handoff.user_agent.as_deref(),
        handoff.ip_address.as_deref(),
    )
    .await?;
    Ok(LoginResponse {
        token: Some(issued.token),
        expires_at: Some(issued.expires_at),
        user: Some(summary(&account, handoff.assurance)),
        mfa_required: false,
        mfa_token: None,
    })
}

/// What this deployment accepts as a way in: the password unless it was closed behind a provider, and
/// the provider's button with its label — and the installation's name, as `VECTISPIRE_BRAND_NAME` spells it,
/// which the interface's header shows with that case. Answered to anyone, as Java answers it: a name a
/// signed-out visitor may read.
pub(in crate::routes) async fn methods(State(state): State<AppState>) -> Json<SignInMethods> {
    let methods = state.access.sign_on.methods();
    Json(SignInMethods {
        password: methods.password_allowed(),
        configured: methods.single_sign_on(),
        label: state.access.sign_on.label().map(str::to_owned),
        gitlab_url: None,
        brand_name: Some(state.documents.brand.as_str().to_owned()),
        default_language: default_language(&state).await,
    })
}

/// `default_language`, as the sign-in page opens in. **A database that cannot answer leaves the page in
/// English rather than closed**: the page is how anyone gets in, and its words are no reason to refuse it.
async fn default_language(state: &AppState) -> InterfaceLanguage {
    match settings::get(&state.db, Setting::DefaultLanguage.key()).await {
        Ok(stored) => InterfaceLanguage::of_setting(stored.as_deref()),
        Err(error) => {
            tracing::warn!(%error, "default language unread: the sign-in page opens in English");
            InterfaceLanguage::unstated()
        }
    }
}

pub(in crate::routes) async fn me(caller: Caller<OwnAccount>) -> Json<UserSummary> {
    Json(summary(&caller.account, caller.credential.assurance))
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
    users::set_view(&state.db, UserId(caller.account.id), body.view).await?;
    let mut account = caller.account.clone();
    account.view = Some(body.view);
    Ok(Json(summary(&account, caller.credential.assurance)))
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
    users::set_language(&state.db, UserId(caller.account.id), body.language).await?;
    let mut account = caller.account.clone();
    account.language = Some(body.language);
    Ok(Json(summary(&account, caller.credential.assurance)))
}

/// The row disappears: signing out is real, a tab left open elsewhere included.
pub(in crate::routes) async fn logout(
    State(state): State<AppState>,
    caller: Caller<OwnAccount>,
) -> ApiResult<StatusCode> {
    sessions::delete(&state.db, &caller.credential.hash).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(in crate::routes) async fn change_password(
    State(state): State<AppState>,
    caller: Caller<OwnAccount>,
    Body(body): Body<ChangePasswordRequest>,
) -> ApiResult<Json<PasswordChanged>> {
    // Before the throttle: an empty current password is a form sent unfilled, not a guess.
    let current = CurrentPassword::parse(body.current_password)?;
    let next = body.new_password;
    let account = &caller.account;
    let now = state.clock.now();
    let who = ClientId::new(&caller.client.address);
    let resource = account.id.to_string();

    // A session is not a licence to guess the password behind it: a workstation left unlocked would
    // otherwise be a password oracle with no ceiling.
    let reservation = state
        .access
        .throttle
        .reserve_password(&state.db, account.id, &who, now)
        .await?;
    if let Some(wait) = reservation.retry_after {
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
    let proved = match state
        .verify_password(current.clone().into_secret(), account.password_hash.clone())
        .await
    {
        Ok(proved) => proved,
        Err(busy) => {
            state
                .access
                .throttle
                .release(&state.db, reservation)
                .await?;
            return Err(busy);
        }
    };
    if !proved {
        // The reservation stays: it is this failure.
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
    // The password was right: whatever the new one turns out to be, this was not a guess.
    state
        .access
        .throttle
        .password_proved(&state.db, reservation, account.id, &who)
        .await?;
    let next = NewPassword::replacing(
        next,
        current.expose(),
        &PasswordContext::new(&state.documents.brand, &account.username),
    )?;

    let hash = state.access.hash_new_password(next).await?;
    let revoked = users::change_own_password(
        &state.db,
        vectispire_kernel::ids::UserId(account.id),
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
