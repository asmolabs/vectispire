//! Second factor orchestration — enrolment, replacement, removal and sign-in verification.
//!
//! Called by `routes::mfa` and `routes::auth`.

use crate::auth::{Caller, Client, Enrolling, Personal};
use crate::auth_service::{open_session, summary};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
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
use vectispire_kernel::instant::Instant;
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

const CHALLENGE_INVALID: &str = "MFA challenge has expired or is invalid. Please sign in again.";
const WRONG_CODE: &str = "Invalid verification code.";
const ACCOUNT_MISSING: &str = "Account not found.";

/// What a sign-in owes once the password is right: a challenge, or the refusal that stands in its place.
pub(crate) enum Challenge {
    Issued(Secret),
    /// The account's second factor is locked for this long: no challenge.
    Locked(vectispire_kernel::instant::Duration),
    /// Ten thousand challenges already wait: refused rather than grown. Transient by construction.
    Saturated,
}

/// What a code came to.
pub(crate) enum Verdict {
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

#[derive(Clone, Copy)]
enum Which {
    Secret,
    Codes,
}

#[derive(Clone, Copy)]
enum PasswordCheckKind {
    Enrolment,
    Replacement,
}

/// `rememberChallenge` after the password: a token for the client — 256 random bits, only its hash
/// stored, as a session's — unless the account's second factor is locked.
pub(crate) async fn challenge(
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

pub(crate) fn saturated() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ProblemCode::Unavailable,
        "Too many sign-ins are awaiting verification. Try again in a few minutes.",
    )
}

/// The 503 of a code that could not be compared, naming the key custody. Nothing was counted against the account.
pub(crate) fn custody_unavailable() -> ApiError {
    ApiError {
        retry_after_seconds: Some(30),
        ..ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemCode::Unavailable,
            "The verification code could not be checked: the key custody (Vault, or the encryption key) did not open the second factor. Nothing was counted against the account. Try again in a moment; if it persists, an operator should check the key custody.",
        )
    }
}

/// `TotpService.verify`: whether `presented` is the account's current code — a step past the last one
/// used — or one of its backup codes, which it then spends. A value sealed under a previous key is
/// re-sealed under the current one as it is read: these are read at sign-in and nowhere else, and left
/// under the old key they would be lost with it.
pub(crate) async fn code_verdict(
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

/// The code compared, nothing written but a re-seal ([`reseal`]).
async fn check(state: &AppState, account: &Account, presented: &str) -> ApiResult<Checked> {
    let cleaned = java_trim(presented);
    let Some(factor) = store::factor(&state.db, vectispire_kernel::ids::UserId(account.id))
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

fn unopenable(account: &Account, what: &str) -> Checked {
    tracing::error!(
        account = account.id,
        what,
        "a second factor could not be checked: the key custody did not open it (Vault unreachable, or the ENCRYPTION_KEY that sealed it is gone); the attempt is not counted"
    );
    Checked::Unopenable
}

async fn spend(state: &AppState, account: &Account, checked: Checked) -> ApiResult<bool> {
    match checked {
        Checked::Wrong | Checked::Unopenable => Ok(false),
        Checked::TimeCode { step, .. } => {
            Ok(
                store::advance_step(&state.db, vectispire_kernel::ids::UserId(account.id), step)
                    .await?,
            )
        }
        Checked::BackupCode {
            codes, remaining, ..
        } => {
            let replacement = state
                .keys
                .seal(
                    mfa::join_backup_codes(&remaining).expose(),
                    &Context::mfa_backup_codes(account.id),
                )
                .await?;
            if !store::replace_backup_codes(
                &state.db,
                vectispire_kernel::ids::UserId(account.id),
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

async fn reseal(
    state: &AppState,
    account: i64,
    stored: &str,
    context: &Context,
    which: Which,
) -> ApiResult<(String, Option<Secret>)> {
    let opened = state.keys.open(stored, context).await;
    match (opened, state.keys.can_seal()) {
        (Decrypted::PreviousKey(plain), true) => {
            let resealed = match state.keys.seal(plain.expose(), context).await {
                Ok(resealed) => resealed,
                Err(failure) => {
                    tracing::warn!(%failure, account, "the second factor was not re-sealed; it stays as it was");
                    return Ok((stored.to_owned(), Some(plain)));
                }
            };
            let replaced = match which {
                Which::Secret => {
                    store::replace_secret(
                        &state.db,
                        vectispire_kernel::ids::UserId(account),
                        stored,
                        &resealed,
                    )
                    .await?
                }
                Which::Codes => {
                    store::replace_backup_codes(
                        &state.db,
                        vectispire_kernel::ids::UserId(account),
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

async fn verify_current_password<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    password: Secret,
    now: Instant,
    kind: PasswordCheckKind,
) -> ApiResult<()> {
    let account = &caller.account;
    let who = ClientId::new(&caller.client.address);
    let resource = account.id.to_string();
    let reservation = state
        .access
        .throttle
        .reserve_password(&state.db, account.id, &who, now)
        .await?;
    if let Some(wait) = reservation.retry_after {
        let seconds = i64::try_from(u64::try_from(wait.whole_seconds()).unwrap_or(0).max(1))
            .unwrap_or(i64::MAX);
        let description = match kind {
            PasswordCheckKind::Enrolment => sentences::enrolment_throttled(seconds),
            PasswordCheckKind::Replacement => sentences::replacement_throttled(seconds),
        };
        state
            .audit(
                caller
                    .record(AuditOperation::LoginBlocked, &resource, description)
                    .signalling(SecurityEventType::SignInThrottled),
            )
            .await;
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    let proved = match state
        .verify_password(password, account.sign_in_password().map(str::to_owned))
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
        let wrong = match kind {
            PasswordCheckKind::Enrolment => sentences::ENROLMENT_WRONG_PASSWORD,
            PasswordCheckKind::Replacement => sentences::REPLACEMENT_WRONG_PASSWORD,
        };
        state
            .audit(caller.record(AuditOperation::LoginFailure, &resource, wrong))
            .await;
        return Err(ApiError::unauthorized("Current password is incorrect."));
    }
    state
        .access
        .throttle
        .password_proved(&state.db, reservation, account.id, &who)
        .await?;
    Ok(())
}

pub(crate) async fn verify(
    state: &AppState,
    client: &Client,
    body: MfaVerifyRequest,
) -> ApiResult<LoginResponse> {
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
    let Some(account) =
        users::find_by_id(&state.db, vectispire_kernel::ids::UserId(challenge.user_id))
            .await?
            .filter(|a| a.active)
    else {
        store::discard(&state.db, &key).await?;
        return Err(ApiError::unauthorized(ACCOUNT_MISSING));
    };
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
        store::discard(&state.db, &key).await?;
        return Err(ApiError::throttled(ProblemCode::RateLimited, wait));
    }
    let verdict = code_verdict(state, &account, presented.code.expose()).await?;
    if let Verdict::Unopenable = verdict {
        state
            .access
            .throttle
            .release(&state.db, reservation)
            .await?;
        store::uncount_attempt(&state.db, &key).await?;
        return Err(custody_unavailable());
    }
    if let Verdict::Refused = verdict {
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
        return Err(ApiError::unauthorized(WRONG_CODE));
    }
    state
        .access
        .throttle
        .release(&state.db, reservation)
        .await?;
    store::discard(&state.db, &key).await?;
    state
        .access
        .throttle
        .clear(&state.db, &[login_throttle::second_factor_key(account.id)])
        .await?;
    let issued = open_session(
        state,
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
    Ok(LoginResponse {
        token: Some(issued.token),
        expires_at: Some(issued.expires_at),
        user: Some(summary(&account, Assurance::SecondFactor)),
        mfa_required: false,
        mfa_token: None,
    })
}

pub(crate) fn setup(username: &str) -> ApiResult<MfaSetup> {
    let secret = Secret::new(totp::generate_secret().map_err(|e| ApiError::internal(&e))?);
    Ok(MfaSetup {
        qr_code_uri: Secret::new(totp::otpauth_uri(username, secret.expose(), ISSUER)),
        secret,
        issuer: ISSUER.to_owned(),
    })
}

pub(crate) async fn enable(
    state: &AppState,
    caller: &Caller<Enrolling>,
    body: MfaEnableRequest,
) -> ApiResult<MfaEnabled> {
    let enrolment = mfa::Enrolment::try_from(body)?;
    let account = &caller.account;
    let now = state.clock.now();
    let resource = account.id.to_string();
    verify_current_password(
        state,
        caller,
        enrolment.password.clone(),
        now,
        PasswordCheckKind::Enrolment,
    )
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
    let sealed_secret = state
        .keys
        .seal(enrolment.secret.expose(), &Context::totp_secret(account.id))
        .await?;
    let sealed_codes = state
        .keys
        .seal(
            mfa::join_backup_codes(&codes).expose(),
            &Context::mfa_backup_codes(account.id),
        )
        .await?;
    if !store::enable(
        &state.db,
        vectispire_kernel::ids::UserId(account.id),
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
    Ok(MfaEnabled {
        success: true,
        backup_codes: codes,
        sign_in_again,
    })
}

pub(crate) async fn disable(
    state: &AppState,
    caller: &Caller<Personal>,
    body: MfaDisableRequest,
) -> ApiResult<MfaDisabled> {
    let account = &caller.account;
    if account.role.owes_second_factor() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ProblemCode::SecondFactorRequired,
            sentences::PRIVILEGED_KEEPS_IT,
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
    match code_verdict(state, account, code.expose()).await? {
        Verdict::Proved => {}
        Verdict::Unopenable => {
            state
                .access
                .throttle
                .release(&state.db, reservation)
                .await?;
            return Err(custody_unavailable());
        }
        Verdict::Refused => {
            let locked = state
                .access
                .throttle
                .second_factor_lockout(&state.db, account.id, now)
                .await?
                .is_some();
            let mut sentence = sentences::WRONG_CODE.to_owned();
            if locked {
                sentence.push_str(sentences::LOCKED_SUFFIX);
            }
            let entry = caller.record(
                AuditOperation::LoginFailure,
                account.id.to_string(),
                sentence,
            );
            state
                .audit(if locked {
                    entry.signalling(SecurityEventType::MfaFailureCeiling)
                } else {
                    entry
                })
                .await;
            return Err(ApiError::bad_request(DISABLE_REFUSED));
        }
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
    store::disable(&state.db, vectispire_kernel::ids::UserId(account.id), now).await?;
    state
        .audit(caller.record(
            AuditOperation::UserUpdated,
            account.id.to_string(),
            sentences::disabled(&account.username),
        ))
        .await;
    Ok(MfaDisabled { mfa_enabled: false })
}

pub(crate) async fn replace(
    state: &AppState,
    caller: &Caller<Personal>,
    body: MfaReplaceRequest,
) -> ApiResult<MfaReplaced> {
    let replacement = mfa::Replacement::try_from(body)?;
    let account = &caller.account;
    if !account.mfa_enabled {
        return Err(ReplacementRefusal::NotEnrolled.into());
    }
    if caller.credential.assurance != Assurance::SecondFactor {
        return Err(ReplacementRefusal::SessionWithoutSecondFactor.into());
    }
    let now = state.clock.now();
    let resource = account.id.to_string();
    verify_current_password(
        state,
        caller,
        replacement.password.clone(),
        now,
        PasswordCheckKind::Replacement,
    )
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
    let checked = check(state, account, replacement.current_code.expose()).await?;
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
    let sealed_secret = state
        .keys
        .seal(
            replacement.secret.expose(),
            &Context::totp_secret(account.id),
        )
        .await?;
    let sealed_codes = state
        .keys
        .seal(
            mfa::join_backup_codes(&codes).expose(),
            &Context::mfa_backup_codes(account.id),
        )
        .await?;
    let ended = store::replace(
        &state.db,
        vectispire_kernel::ids::UserId(account.id),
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
        backup_code_used(state, account).await;
    }
    state
        .audit(caller.record(
            AuditOperation::UserUpdated,
            &resource,
            sentences::replaced(&account.username, ended),
        ))
        .await;
    Ok(MfaReplaced {
        backup_codes: codes,
        sessions_ended: ended,
    })
}
