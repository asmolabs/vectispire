//! `/api/v1/auth/mfa/*` — the second factor: enrolment (`setup`, then `enable` with the current password
//! and a first code), its removal with a current code (`disable`), and the second step of a sign-in
//! (`verify`) — Java's `TotpService` and `AuthenticationFlowService.verify` — and, beyond Java, its replacement
//! on proof of the current one (`replace`).
//!
//! **Screen routes**, kept in Java's shapes since the sign-in already is (`mfa_token`, `mfa_required`).
//! The values behind them are a contract: the secret and the backup codes are sealed under Java's
//! contexts (`user:totp_secret:<id>`, `user:backup_codes:<id>`) and the codes are Java's — JVM-proven in
//! `vectispire-crypto`'s tests.
//!
//! **Every code is counted before it is checked**, against the account's budget of wrong codes
//! ([`Ceilings::second_factor`], counted in `t_login_attempt` by every instance) and, at sign-in, against the challenge's three tries in the database; a code
//! is accepted only for a step past the last one used, so a code opens one session, not two.

use super::auth::{open_session, summary};
use super::credentials::sealed;
use crate::auth::{Caller, Client, Enrolling, Personal};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use vectispire_crypto::totp::{self, ISSUER};
use vectispire_crypto::{Context, Decrypted};
use vectispire_domain::api::LoginResponse;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::login_throttle::{self, Ceilings, ClientId};
use vectispire_domain::mfa::{
    self, CHALLENGE_LIFETIME, DISABLE_REFUSED, EnrolmentRefusal, MAX_CHALLENGE_ATTEMPTS,
    MAX_LIVE_CHALLENGES, MIN_KEY_BITS, MfaDisableRequest, MfaDisabled, MfaEnableRequest,
    MfaEnabled, MfaInputError, MfaReplaceRequest, MfaReplaced, MfaSetup, MfaVerifyRequest,
    Presented, ReplacementRefusal, sentences,
};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::{Assurance, Standing};
use vectispire_domain::siem::SecurityEventType;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::java_trim;
use vectispire_storage::audit::Record;
use vectispire_storage::mfa::{self as store, ChallengeOrigin};
use vectispire_storage::sessions as session_store;
use vectispire_storage::users::{self, Account};

impl From<MfaInputError> for ApiError {
    fn from(error: MfaInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<EnrolmentRefusal> for ApiError {
    fn from(error: EnrolmentRefusal) -> Self {
        Self::bad_request(error.to_string())
    }
}

const CHALLENGE_INVALID: &str = "MFA challenge has expired or is invalid. Please sign in again.";
const WRONG_CODE: &str = "Invalid verification code.";
const ACCOUNT_MISSING: &str = "Account not found.";

/// What a sign-in owes once the password is right: a challenge, or the refusal that stands in its place.
pub(super) enum Challenge {
    Issued(Secret),
    /// The account's second factor is locked for this long: no challenge.
    Locked(vectispire_kernel::instant::Duration),
    /// Ten thousand challenges already wait: refused rather than grown. Transient by construction.
    Saturated,
}

/// `rememberChallenge` after the password: a token for the client — 256 random bits, only its hash
/// stored, as a session's — unless the account's second factor is locked.
pub(super) async fn challenge(
    state: &AppState,
    account: &Account,
    client: &Client,
) -> ApiResult<Challenge> {
    let now = state.clock.now();
    if let Some(wait) = state
        .access
        .throttle
        .second_factor_lockout(&state.db, account.id, now)
        .await?
    {
        return Ok(Challenge::Locked(wait));
    }
    let issued = vectispire_crypto::issue_session_token().map_err(|e| ApiError::internal(&e))?;
    let stored = store::remember_challenge(
        &state.db,
        &issued.hash,
        account.id,
        now + CHALLENGE_LIFETIME,
        ChallengeOrigin {
            user_agent: client.user_agent.as_deref(),
            ip_address: Some(&client.address),
        },
        MAX_LIVE_CHALLENGES,
        now,
    )
    .await?;
    Ok(if stored {
        Challenge::Issued(issued.token)
    } else {
        Challenge::Saturated
    })
}

pub(super) fn saturated() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ProblemCode::Unavailable,
        "Too many sign-ins are awaiting verification. Try again in a few minutes.",
    )
}

/// `POST /api/v1/auth/mfa/verify`: the second step of a sign-in — anonymous, since it is what issues the
/// session.
pub async fn verify(
    State(state): State<AppState>,
    client: Client,
    Body(body): Body<MfaVerifyRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let presented = Presented::try_from(body)?;
    let key = vectispire_crypto::session_hash_of(presented.token.expose());
    let now = state.clock.now();
    let Some(challenge) = store::challenge(&state.db, &key)
        .await?
        .filter(|c| now <= c.expires_at)
    else {
        store::discard(&state.db, &key).await?;
        return Err(ApiError::unauthorized(CHALLENGE_INVALID));
    };
    // **A deactivated account is refused here too**: the code may arrive minutes after the password,
    // after an administrator deactivated the account — exactly when no session may be issued.
    let Some(account) = users::find_by_id(&state.db, challenge.user_id)
        .await?
        .filter(|a| a.active)
    else {
        store::discard(&state.db, &key).await?;
        return Err(ApiError::unauthorized(ACCOUNT_MISSING));
    };
    // Counted before the code is checked, by the database; a fourth presentation of one token is
    // refused whatever the timing.
    let presented_count = store::count_attempt(&state.db, &key)
        .await?
        .unwrap_or(MAX_CHALLENGE_ATTEMPTS + 1);
    if presented_count > MAX_CHALLENGE_ATTEMPTS {
        store::discard(&state.db, &key).await?;
        return Err(ApiError::unauthorized(CHALLENGE_INVALID));
    }
    let reservation = state
        .access
        .throttle
        .reserve(&state.db, &Ceilings::second_factor(account.id), now)
        .await?;
    if let Some(wait) = reservation.retry_after {
        // The challenge goes too: it would outlive the lockout and resume the search where it stopped.
        store::discard(&state.db, &key).await?;
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    let verdict = code_verdict(&state, &account, presented.code.expose()).await?;
    if let Verdict::Unopenable = verdict {
        // Nothing was compared: the try and the reservation are given back, and the challenge lives on.
        state
            .access
            .throttle
            .release(&state.db, reservation)
            .await?;
        store::uncount_attempt(&state.db, &key).await?;
        return Err(custody_unavailable());
    }
    if let Verdict::Refused = verdict {
        // The reservation stays: it is this failure. The challenge dies on its last try — leaving it
        // alive is what turns six digits into a five-minute exhaustive search.
        let locked = state
            .access
            .throttle
            .second_factor_lockout(&state.db, account.id, now)
            .await?
            .is_some();
        let exhausted = presented_count >= MAX_CHALLENGE_ATTEMPTS;
        if exhausted {
            store::discard(&state.db, &key).await?;
        }
        let mut sentence = if exhausted {
            sentences::challenge_destroyed()
        } else {
            sentences::WRONG_CODE.to_owned()
        };
        if locked {
            sentence.push_str(sentences::LOCKED_SUFFIX);
        }
        let entry = Record::new(
            AuditOperation::LoginFailure,
            account.username.clone(),
            sentence,
        )
        .by(account.username.clone())
        .from_client(Some(client.address.clone()), client.user_agent.clone());
        state
            .audit(if exhausted || locked {
                entry.signalling(SecurityEventType::MfaFailureCeiling)
            } else {
                entry
            })
            .await;
        // One sentence whether or not that code destroyed the challenge: which of the two it is would
        // tell an attacker how many tries are left.
        return Err(ApiError::unauthorized(WRONG_CODE));
    }
    state
        .access
        .throttle
        .release(&state.db, reservation)
        .await?;
    store::discard(&state.db, &key).await?;
    // Only a right code clears the account's budget of wrong codes — never a right password.
    state
        .access
        .throttle
        .clear(&state.db, &[login_throttle::second_factor_key(account.id)])
        .await?;
    let issued = open_session(
        &state,
        account.id,
        Assurance::SecondFactor,
        challenge.user_agent.as_deref(),
        challenge.ip_address.as_deref(),
    )
    .await?;
    state
        .audit(
            Record::new(
                AuditOperation::LoginSuccess,
                account.username.clone(),
                sentences::signed_in(&account.username),
            )
            .by(account.username.clone())
            .from_client(Some(client.address.clone()), client.user_agent.clone()),
        )
        .await;
    Ok(Json(LoginResponse {
        token: Some(issued.token),
        expires_at: Some(issued.expires_at),
        user: Some(summary(&account, Assurance::SecondFactor)),
        mfa_required: false,
        mfa_token: None,
    }))
}

/// `TotpService.verify`: whether `presented` is the account's current code — a step past the last one
/// used — or one of its backup codes, which it then spends. A value sealed under a previous key is
/// re-sealed under the current one as it is read: these are read at sign-in and nowhere else, and left
/// under the old key they would be lost with it.
///
/// **A secret the key custody cannot open is [`Verdict::Unopenable`], never a wrong code**: Vault paused, or the
/// `ENCRYPTION_KEY` that sealed it gone. Read as wrong, an outage locked every administrator out and told the SOC
/// of a brute force that was not happening. The caller answers [`custody_unavailable`], counting nothing.
pub(super) async fn code_verdict(
    state: &AppState,
    account: &Account,
    presented: &str,
) -> ApiResult<Verdict> {
    Ok(match check(state, account, presented).await? {
        Checked::Unopenable => Verdict::Unopenable,
        Checked::Wrong => Verdict::Refused,
        proved => {
            if spend(state, account, proved).await? {
                Verdict::Proved
            } else {
                Verdict::Refused
            }
        }
    })
}

/// What a code came to.
pub(super) enum Verdict {
    Proved,
    /// Wrong, a replay, a backup code another sign-in spent meanwhile, no factor: the presenter's failure.
    Refused,
    /// Not compared: the factor's secret could not be opened. The key custody's failure, not the presenter's.
    Unopenable,
}

/// A code compared with the factor as read, **nothing spent yet**: [`spend`] does it for a sign-in, a replacement
/// inside its own swap (`store::replace`).
enum Checked {
    /// A current time code of `secret` (as sealed in the row) at `step`.
    TimeCode { secret: String, step: i64 },
    /// One of the backup codes of the set `codes` (as sealed in the row), the others `remaining`.
    BackupCode {
        secret: Option<String>,
        codes: String,
        remaining: Vec<Secret>,
    },
    /// Not a code of this factor — or no factor, or nothing presented.
    Wrong,
    /// The secret or the codes it had to be compared with did not open.
    Unopenable,
}

/// The code compared, nothing written but a re-seal ([`reseal`]).
async fn check(state: &AppState, account: &Account, presented: &str) -> ApiResult<Checked> {
    let cleaned = java_trim(presented);
    let Some(factor) = store::factor(&state.db, account.id)
        .await?
        .filter(|f| f.enabled)
    else {
        return Ok(Checked::Wrong);
    };
    if cleaned.is_empty() {
        return Ok(Checked::Wrong);
    }
    let now = state.clock.now();
    let secret_context = Context::totp_secret(account.id);
    let codes_context = Context::mfa_backup_codes(account.id);
    let (secret, secret_plain) = match &factor.secret {
        Some(stored) => {
            let (stored, plain) =
                reseal(state, account.id, stored, &secret_context, Which::Secret).await?;
            (Some(stored), plain)
        }
        None => (None, None),
    };
    let (codes, codes_plain) = match &factor.backup_codes {
        Some(stored) => {
            let (stored, plain) =
                reseal(state, account.id, stored, &codes_context, Which::Codes).await?;
            (Some(stored), plain)
        }
        None => (None, None),
    };

    if mfa::reads_as_time_code(cleaned)
        && let Some(secret) = &secret
    {
        let Some(plain) = secret_plain else {
            return Ok(unopenable(account, "TOTP secret"));
        };
        if let Some(step) = totp::matching_step(plain.expose(), cleaned, now) {
            return Ok(Checked::TimeCode {
                secret: secret.clone(),
                step,
            });
        }
    }

    let Some(stored) = codes else {
        return Ok(Checked::Wrong);
    };
    let Some(plain) = codes_plain else {
        return Ok(unopenable(account, "backup codes"));
    };
    let held = mfa::split_backup_codes(plain.expose());
    let Some(position) = totp::backup_code_position(&held, cleaned) else {
        return Ok(Checked::Wrong);
    };
    let remaining = held
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != position)
        .map(|(_, code)| Secret::new(*code))
        .collect();
    Ok(Checked::BackupCode {
        secret,
        codes: stored,
        remaining,
    })
}

/// The operational record of a factor the custody could not open: an error in the log, naming the account — no
/// audit failure, no SIEM event: nobody failed to prove anything.
fn unopenable(account: &Account, what: &str) -> Checked {
    tracing::error!(
        account = account.id,
        what,
        "a second factor could not be checked: the key custody did not open it (Vault unreachable, or the ENCRYPTION_KEY that sealed it is gone); the attempt is not counted"
    );
    Checked::Unopenable
}

/// The 503 of a code that could not be compared, naming the key custody. Nothing was counted against the account.
pub(super) fn custody_unavailable() -> ApiError {
    ApiError {
        retry_after_seconds: Some(30),
        ..ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemCode::Unavailable,
            "The verification code could not be checked: the key custody (Vault, or the encryption key) did not open the second factor. Nothing was counted against the account. Try again in a moment; if it persists, an operator should check the key custody.",
        )
    }
}

/// A sign-in's (or a removal's) spending of what [`check`] accepted: a time code's step used — only past the last
/// one, or it is the replay — or a backup code struck from its set, only if the set is still the one read.
async fn spend(state: &AppState, account: &Account, checked: Checked) -> ApiResult<bool> {
    match checked {
        Checked::Wrong | Checked::Unopenable => Ok(false),
        // A right code already used is refused like a wrong one: it is the replay.
        Checked::TimeCode { step, .. } => {
            Ok(store::advance_step(&state.db, account.id, step).await?)
        }
        Checked::BackupCode {
            codes, remaining, ..
        } => {
            let replacement = sealed(
                state,
                mfa::join_backup_codes(&remaining).expose(),
                &Context::mfa_backup_codes(account.id),
            )
            .await?;
            // Spent only if the codes are still the ones read: otherwise another sign-in spent one meanwhile —
            // perhaps this one — and a second success would be one code accepted twice.
            if !store::replace_backup_codes(
                &state.db,
                account.id,
                &codes,
                &replacement,
                state.clock.now(),
            )
            .await?
            {
                return Ok(false);
            }
            backup_code_used(state, account).await;
            Ok(true)
        }
    }
}

/// The audit entry of a backup code spent — `MFA_BACKUP_CODE_USED` to the SIEM.
async fn backup_code_used(state: &AppState, account: &Account) {
    state
        .audit(
            Record::new(
                AuditOperation::UserUpdated,
                account.id.to_string(),
                sentences::backup_code_used(&account.username),
            )
            .by(account.username.clone())
            .signalling(SecurityEventType::MfaBackupCodeUsed),
        )
        .await;
}

#[derive(Clone, Copy)]
enum Which {
    Secret,
    Codes,
}

/// The stored value, re-sealed under the current key when a previous key opened it — written only if it
/// is still the value read; answers what the row now holds together with the opened secret.
async fn reseal(
    state: &AppState,
    account: i64,
    stored: &str,
    context: &Context,
    which: Which,
) -> ApiResult<(String, Option<Secret>)> {
    let opened = state.keys.open(stored, context).await;
    // Without `ENCRYPTION_KEY` (or a Transit key that seals) there is nothing to re-seal under: the value
    // stays as it is, and still opens.
    match (opened, state.keys.can_seal()) {
        (Decrypted::PreviousKey(plain), true) => {
            // A re-seal Vault does not answer leaves the value as it is — it still opens — rather than refuse the
            // sign-in it rides on; the next one tries again.
            let resealed = match state.keys.seal(plain.expose(), context).await {
                Ok(resealed) => resealed,
                Err(failure) => {
                    tracing::warn!(%failure, account, "the second factor was not re-sealed; it stays as it was");
                    return Ok((stored.to_owned(), Some(plain)));
                }
            };
            let replaced = match which {
                Which::Secret => {
                    store::replace_secret(&state.db, account, stored, &resealed).await?
                }
                Which::Codes => {
                    store::replace_backup_codes(
                        &state.db,
                        account,
                        stored,
                        &resealed,
                        state.clock.now(),
                    )
                    .await?
                }
            };
            Ok((
                if replaced {
                    resealed
                } else {
                    stored.to_owned()
                },
                Some(plain),
            ))
        }
        (Decrypted::Current(plain) | Decrypted::PreviousKey(plain), _) => {
            Ok((stored.to_owned(), Some(plain)))
        }
        (Decrypted::Unreadable, _) => Ok((stored.to_owned(), None)),
    }
}

/// `POST /api/v1/auth/mfa/setup`: a new secret and the URI an app scans. Nothing is stored: the secret
/// comes back with `/enable` — or `/replace`, over a factor already on — proved by a code.
pub async fn setup(caller: Caller<Enrolling>) -> ApiResult<Json<MfaSetup>> {
    let secret = Secret::new(totp::generate_secret().map_err(|e| ApiError::internal(&e))?);
    Ok(Json(MfaSetup {
        qr_code_uri: Secret::new(totp::otpauth_uri(
            &caller.account.username,
            secret.expose(),
            ISSUER,
        )),
        secret,
        issuer: ISSUER.to_owned(),
    }))
}

/// `POST /api/v1/auth/mfa/enable`: **the password first** — enrolling with a session alone let whoever
/// held one put the account's factor on their own phone, and the owner, with no code to disable it, was
/// locked out. A wrong password spends the sign-in's budget and is recorded, as at the password change.
///
/// **An administrator's restricted session ends with its enrolment** (ASVS V6.3.3): it was opened by the
/// password alone, and a factor enrolled on it proves only that whoever held it chose one. Signing in
/// again asks for the code through the challenge, and issues a token of its own — the restricted one is
/// never promoted.
pub async fn enable(
    State(state): State<AppState>,
    caller: Caller<Enrolling>,
    Body(body): Body<MfaEnableRequest>,
) -> ApiResult<Json<MfaEnabled>> {
    let enrolment = mfa::Enrolment::try_from(body)?;
    let account = &caller.account;
    let now = state.clock.now();
    let who = ClientId::new(&caller.client.address);
    let resource = account.id.to_string();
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
                        sentences::enrolment_throttled(i64::try_from(seconds).unwrap_or(i64::MAX)),
                    )
                    .signalling(SecurityEventType::SignInThrottled),
            )
            .await;
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    let proved = match state
        .verify_password(enrolment.password.clone(), account.password_hash.clone())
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
                sentences::ENROLMENT_WRONG_PASSWORD,
            ))
            .await;
        // 401 and not 400, as at the password change: what is missing is proof of identity.
        return Err(ApiError::unauthorized("Current password is incorrect."));
    }
    state
        .access
        .throttle
        .password_proved(&state.db, reservation, account.id, &who)
        .await?;
    if account.mfa_enabled {
        return Err(EnrolmentRefusal::AlreadyEnabled.into());
    }
    let bits = totp::key_bits(enrolment.secret.expose());
    if (1..MIN_KEY_BITS).contains(&bits) {
        return Err(EnrolmentRefusal::WeakSecret.into());
    }
    let step = totp::matching_step(enrolment.secret.expose(), enrolment.code.expose(), now)
        .ok_or(EnrolmentRefusal::WrongCode)?;
    let codes: Vec<Secret> = totp::backup_codes(totp::BACKUP_CODES)
        .map_err(|e| ApiError::internal(&e))?
        .into_iter()
        .map(Secret::new)
        .collect();
    let sealed_secret = sealed(
        &state,
        enrolment.secret.expose(),
        &Context::totp_secret(account.id),
    )
    .await?;
    let sealed_codes = sealed(
        &state,
        mfa::join_backup_codes(&codes).expose(),
        &Context::mfa_backup_codes(account.id),
    )
    .await?;
    // The code that proved the enrolment was seen on this request; it opens no sign-in after.
    if !store::enable(
        &state.db,
        account.id,
        &sealed_secret,
        &sealed_codes,
        step,
        now,
    )
    .await?
    {
        return Err(EnrolmentRefusal::AlreadyEnabled.into());
    }
    let sign_in_again = caller.credential.standing(account) == Standing::EnrolmentRequired;
    if sign_in_again {
        session_store::delete(&state.db, &caller.credential.hash).await?;
    }
    state
        .audit(caller.record(
            AuditOperation::UserUpdated,
            &resource,
            if sign_in_again {
                sentences::enabled_signing_in_again(&account.username)
            } else {
                sentences::enabled(&account.username)
            },
        ))
        .await;
    Ok(Json(MfaEnabled {
        success: true,
        backup_codes: codes,
        sign_in_again,
    }))
}

/// `POST /api/v1/auth/mfa/disable`: a current code or a backup code — **on the sign-in's budget of wrong
/// codes**: a session left open could otherwise try codes here for as long as it lived.
///
/// **Never an administrator's own** (ASVS V6.3.3): an administrator signs in with a second factor, so it
/// cannot take its own away — refused before any code is read. Another administrator resets it
/// (`DELETE /api/v1/users/{id}/second-factor`), and the account enrols again at its next sign-in.
pub async fn disable(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Body(body): Body<MfaDisableRequest>,
) -> ApiResult<Json<MfaDisabled>> {
    let account = &caller.account;
    if account.role.is_administrative() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ProblemCode::SecondFactorRequired,
            sentences::ADMINISTRATOR_KEEPS_IT,
        ));
    }
    let code = mfa::disabling_code(body)?;
    let now = state.clock.now();
    let reservation = state
        .access
        .throttle
        .reserve(&state.db, &Ceilings::second_factor(account.id), now)
        .await?;
    if let Some(wait) = reservation.retry_after {
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    match code_verdict(&state, account, code.expose()).await? {
        Verdict::Proved => {}
        Verdict::Unopenable => {
            state
                .access
                .throttle
                .release(&state.db, reservation)
                .await?;
            return Err(custody_unavailable());
        }
        // The reservation stays: it is this failure.
        Verdict::Refused => return Err(ApiError::bad_request(DISABLE_REFUSED)),
    }
    state
        .access
        .throttle
        .release(&state.db, reservation)
        .await?;
    state
        .access
        .throttle
        .clear(&state.db, &[login_throttle::second_factor_key(account.id)])
        .await?;
    store::disable(&state.db, account.id, now).await?;
    state
        .audit(caller.record(
            AuditOperation::UserUpdated,
            account.id.to_string(),
            sentences::disabled(&account.username),
        ))
        .await;
    Ok(Json(MfaDisabled { mfa_enabled: false }))
}

impl From<ReplacementRefusal> for ApiError {
    fn from(refusal: ReplacementRefusal) -> Self {
        match refusal {
            ReplacementRefusal::SessionWithoutSecondFactor => Self::new(
                StatusCode::FORBIDDEN,
                ProblemCode::SecondFactorRequired,
                refusal.to_string(),
            ),
            ReplacementRefusal::Changed => Self::new(
                StatusCode::CONFLICT,
                ProblemCode::Conflict,
                refusal.to_string(),
            ),
            ReplacementRefusal::NotEnrolled
            | ReplacementRefusal::WrongNewCode
            | ReplacementRefusal::WeakSecret
            | ReplacementRefusal::CurrentFactorRefused => Self::bad_request(refusal.to_string()),
        }
    }
}

/// `POST /api/v1/auth/mfa/replace`: one's own second factor moved to a new secret **on proof of the current
/// one** — not Java's, which had only removal then enrolment. Every account may; it is how an administrator,
/// who never removes its own factor, changes phones without another administrator.
///
/// - **From a session that proved the factor** (`t_session.second_factor`): one opened by the password alone
///   is refused, whatever the body holds.
/// - **The password**, as at the enrolment, on the sign-in's budget.
/// - **A code of the new secret, checked first**: it costs nothing to get wrong — the client holds that
///   secret — and checking it before the current factor means a typo never spends a backup code.
/// - **A code of the current factor or a backup code**, on the account's budget of wrong codes as at the
///   sign-in and the removal: a backup code is spent, a time code's step used. That is how a person who lost
///   the phone but kept the backup codes replaces the factor alone.
/// - Then, in one transaction and only over the factor that was proved: the new secret, new backup codes
///   (the old ones void), the new code's step used, **every other session ended** and every challenge
///   waiting for a code of the old factor dropped. This session stays: it proved the old factor and the new.
pub async fn replace(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Body(body): Body<MfaReplaceRequest>,
) -> ApiResult<Json<MfaReplaced>> {
    let replacement = mfa::Replacement::try_from(body)?;
    let account = &caller.account;
    if !account.mfa_enabled {
        return Err(ReplacementRefusal::NotEnrolled.into());
    }
    if caller.credential.assurance != Assurance::SecondFactor {
        return Err(ReplacementRefusal::SessionWithoutSecondFactor.into());
    }
    let now = state.clock.now();
    let who = ClientId::new(&caller.client.address);
    let resource = account.id.to_string();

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
                        sentences::replacement_throttled(
                            i64::try_from(seconds).unwrap_or(i64::MAX),
                        ),
                    )
                    .signalling(SecurityEventType::SignInThrottled),
            )
            .await;
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    let proved = match state
        .verify_password(replacement.password.clone(), account.password_hash.clone())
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
                sentences::REPLACEMENT_WRONG_PASSWORD,
            ))
            .await;
        return Err(ApiError::unauthorized("Current password is incorrect."));
    }
    state
        .access
        .throttle
        .password_proved(&state.db, reservation, account.id, &who)
        .await?;

    let bits = totp::key_bits(replacement.secret.expose());
    if (1..MIN_KEY_BITS).contains(&bits) {
        return Err(ReplacementRefusal::WeakSecret.into());
    }
    let new_step = totp::matching_step(replacement.secret.expose(), replacement.code.expose(), now)
        .ok_or(ReplacementRefusal::WrongNewCode)?;

    let reservation = state
        .access
        .throttle
        .reserve(&state.db, &Ceilings::second_factor(account.id), now)
        .await?;
    if let Some(wait) = reservation.retry_after {
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    // Checked, **not spent**: the step or the backup code is spent by the swap itself (`store::replace`), so a
    // factor changed meanwhile — a 409 — costs the person nothing.
    let checked = check(&state, account, replacement.current_code.expose()).await?;
    if let Checked::Unopenable = checked {
        state
            .access
            .throttle
            .release(&state.db, reservation)
            .await?;
        return Err(custody_unavailable());
    }
    let proved = match &checked {
        Checked::TimeCode { secret, step } => {
            Some((Some(secret.as_str()), store::ProvedBy::TimeStep(*step)))
        }
        Checked::BackupCode { secret, codes, .. } => Some((
            secret.as_deref(),
            store::ProvedBy::BackupCodes(codes.as_str()),
        )),
        Checked::Wrong | Checked::Unopenable => None,
    };
    let Some((proved_secret, proved_by)) = proved else {
        // The reservation stays: it is this failure.
        let locked = state
            .access
            .throttle
            .second_factor_lockout(&state.db, account.id, now)
            .await?
            .is_some();
        let mut sentence = sentences::REPLACEMENT_WRONG_CURRENT_CODE.to_owned();
        if locked {
            sentence.push_str(sentences::LOCKED_SUFFIX);
        }
        let entry = caller.record(AuditOperation::LoginFailure, &resource, sentence);
        state
            .audit(if locked {
                entry.signalling(SecurityEventType::MfaFailureCeiling)
            } else {
                entry
            })
            .await;
        return Err(ReplacementRefusal::CurrentFactorRefused.into());
    };
    state
        .access
        .throttle
        .release(&state.db, reservation)
        .await?;
    state
        .access
        .throttle
        .clear(&state.db, &[login_throttle::second_factor_key(account.id)])
        .await?;

    let codes: Vec<Secret> = totp::backup_codes(totp::BACKUP_CODES)
        .map_err(|e| ApiError::internal(&e))?
        .into_iter()
        .map(Secret::new)
        .collect();
    let sealed_secret = sealed(
        &state,
        replacement.secret.expose(),
        &Context::totp_secret(account.id),
    )
    .await?;
    let sealed_codes = sealed(
        &state,
        mfa::join_backup_codes(&codes).expose(),
        &Context::mfa_backup_codes(account.id),
    )
    .await?;
    let ended = store::replace(
        &state.db,
        account.id,
        store::Replace {
            proved_secret,
            proved_by,
            sealed_secret: &sealed_secret,
            sealed_codes: &sealed_codes,
            proved_step: new_step,
            keep_session: &caller.credential.hash,
        },
        now,
    )
    .await?
    .ok_or(ReplacementRefusal::Changed)?;
    if let Checked::BackupCode { .. } = checked {
        backup_code_used(&state, account).await;
    }
    // `USER_UPDATED`, as the enrolment and the removal: forwarded to the SIEM as `ACCOUNT_CHANGED`.
    state
        .audit(caller.record(
            AuditOperation::UserUpdated,
            &resource,
            sentences::replaced(&account.username, ended),
        ))
        .await;
    Ok(Json(MfaReplaced {
        backup_codes: codes,
        sessions_ended: ended,
    }))
}
