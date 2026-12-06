//! `/api/v1/users` — the accounts' administration screen, administrators only. **A screen's routes**:
//! camelCase, `ListWindow` paging, 201 on a creation; the rules, the refusals and the audit sentences are
//! Java's (`AccountAdministrationService`, `AccountRules`).
//!
//! **What each gesture revokes** is decided in the domain ([`DecidedChange::closes_sessions`]) and
//! written with the change in one transaction ([`accounts::change`]): a deactivation, a password reset and
//! a role change close the account's sessions, and a reset revokes its integration keys too.
//!
//! **Four-eyes is held, not bypassed.** Under four-eyes (on unless the governor switched it off), a change
//! that makes an approver waits for a second administrator, filed as an account request. This build does
//! not file account requests yet: such a change answers 503 and changes nothing — fail closed. With no
//! other administrator to approve, it applies at once and the audit entry says so, as Java does.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vectispire_domain::account_admin::{
    self, APPLIED_ALONE, AccountChange, AccountInputError, AccountListing, AccountRefusal,
    AccountSummary, AdministeredAccount, CreateAccountRequest, DecidedChange, Email, EmailOutcome,
    EmailRequest, Lockout, NewAccount, UpdateAccountRequest,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::grants::{
    self, Grant, GrantKind, GrantRequest, TargetGrant, UngrantableTarget,
};
use vectispire_domain::instant::Duration;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::role::Role;
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget};
use vectispire_domain::visibility::Visibility;
use vectispire_storage::accounts::{self, Creation, Locked};
use vectispire_storage::audit::Record;
use vectispire_storage::{grants as grant_store, settings};

impl From<AccountInputError> for ApiError {
    fn from(error: AccountInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<AccountRefusal> for ApiError {
    fn from(error: AccountRefusal) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<grants::UnknownGrantKind> for ApiError {
    fn from(error: grants::UnknownGrantKind) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<UngrantableTarget> for ApiError {
    fn from(error: UngrantableTarget) -> Self {
        Self::not_found(error.to_string())
    }
}

/// A path's id: a number, or a 400 problem rather than axum's plain text.
pub(super) fn path_id(raw: &str, what: &str) -> ApiResult<i64> {
    raw.parse().map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid {what} id: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

fn not_found() -> ApiError {
    ApiError::not_found("Account not found.")
}

/// The problem code of a change four-eyes holds and this build cannot file.
const FOUR_EYES_HELD: &str = "four-eyes-held";

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub(super) limit: Option<i64>,
    pub(super) offset: Option<i64>,
}

/// `GET /api/v1/users`: the accounts by username, all of them or one page, with the caller's own id.
pub async fn list(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<AccountListing>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = accounts::list(&state.db, state.clock.now()).await?;
    let total = every.len() as u64;
    let page = window.map_or_else(|| every.clone(), |window| window.cut(&every));
    Ok(Json(AccountListing {
        accounts: page
            .iter()
            .map(|(account, sessions)| AccountSummary::of(account, *sessions))
            .collect(),
        current_account_id: caller.account.id,
        total,
    }))
}

/// Under four-eyes, a change making an approver waits for a second administrator — unless there is
/// none, when it applies at once and says so (`needsSecondAdministrator`, `appliedAlone`). The other
/// administrators are counted deactivated ones included, and one lowered within the window counts too:
/// deactivating or lowering the others must not make an administrator "alone".
async fn four_eyes(state: &AppState, acting: i64, role: Role) -> ApiResult<&'static str> {
    if !role.approves() {
        return Ok("");
    }
    let stored = settings::get(&state.db, account_admin::FOUR_EYES_SETTING).await?;
    if !account_admin::four_eyes_enabled(stored.as_deref()) {
        return Ok("");
    }
    let window = settings::get(&state.db, account_admin::INDEPENDENCE_SETTING).await?;
    let since =
        state.clock.now() - Duration::days(account_admin::lowering_window_days(window.as_deref()));
    let alone = accounts::other_administrators(&state.db, acting).await? == 0
        && !accounts::administrator_lowered_since(&state.db, acting, since).await?;
    if alone {
        Ok(APPLIED_ALONE)
    } else {
        // A code of its own: `unavailable` alone is also a database that is down, and the screen would
        // tell the administrator to try again in a few minutes — which would answer the same, forever.
        Err(ApiError {
            code: FOUR_EYES_HELD.to_owned(),
            ..ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemCode::Unavailable,
                "Under four-eyes, this change makes an approver and waits for another administrator's approval; \
                 this control plane does not file account requests yet, so nothing was changed.",
            )
        })
    }
}

/// Refused as a taken username is, rather than left to the unique key, whose violation is a 500.
async fn refuse_taken_email(state: &AppState, email: &Email, except: Option<i64>) -> ApiResult<()> {
    if accounts::email_taken(&state.db, email, except).await? {
        return Err(ApiError::bad_request(format!(
            "The e-mail address {email} is already used by another account."
        )));
    }
    Ok(())
}

fn entry(caller: &Caller<Administrator>, id: i64, description: impl Into<String>) -> Record {
    caller.record(AuditOperation::UserUpdated, id.to_string(), description)
}

/// `POST /api/v1/users`: an account that must change its password at its first sign-in.
pub async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<CreateAccountRequest>,
) -> ApiResult<(StatusCode, Json<AccountSummary>)> {
    let account = NewAccount::try_from(body)?;
    account_admin::refuse_governor_administration(caller.account.role, None, Some(account.role))?;
    if accounts::username_taken(&state.db, &account.username).await? {
        return Err(ApiError::bad_request(format!(
            "The username \"{}\" is already taken.",
            account.username
        )));
    }
    if let Some(email) = &account.email {
        refuse_taken_email(&state, email, None).await?;
    }
    let alone = four_eyes(&state, caller.account.id, account.role).await?;
    let hash = state.hash_password(account.password.into_inner()).await?;
    let now = state.clock.now();
    let id = accounts::create(
        &state.db,
        &Creation {
            username: &account.username,
            email: account.email.as_ref(),
            display_name: account.display_name.as_deref(),
            role: account.role,
            password_hash: &hash,
        },
        caller.account.id,
        now,
    )
    .await?;
    state
        .audit(entry(
            &caller,
            id,
            format!(
                "Account created: {} ({}){alone}",
                account.username, account.role
            ),
        ))
        .await;
    let created = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    Ok((StatusCode::CREATED, Json(AccountSummary::of(&created, 0))))
}

/// `PATCH /api/v1/users/{id}`: the role, the activation, a password reset, the address — every member
/// left out left as it is.
pub async fn update(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<String>,
    Body(body): Body<UpdateAccountRequest>,
) -> ApiResult<Json<AccountSummary>> {
    let id = path_id(&raw, "account")?;
    let held = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    let change = AccountChange::try_from(body)?;

    // Before anything is applied, so a refused address leaves nothing half done.
    if EmailOutcome::of(&change.email, held.email.as_deref()).changes() {
        if held.scim_managed {
            return Err(ApiError {
                code: "managed-by-directory".to_owned(),
                ..ApiError::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    format!(
                        "The e-mail address of {} is written by the SCIM directory, which would replace it on its \
                         next synchronisation: change it in the directory.",
                        held.username
                    ),
                )
            });
        }
        if let EmailRequest::Typed(email) = &change.email {
            refuse_taken_email(&state, email, Some(id)).await?;
        }
    }
    // A reset beside a pending raise would hand whoever typed the password the role the raise grants,
    // under an approval that did not show it.
    if change.password.is_some() && accounts::pending_request(&state.db, id).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            format!(
                "A change to {} is already waiting for approval: have it approved or rejected first.",
                held.username
            ),
        ));
    }
    let role = change.role.unwrap_or(held.role);
    let alone = if account_admin::makes_an_approver(held.role, role, change.password.is_some()) {
        four_eyes(&state, caller.account.id, role).await?
    } else {
        ""
    };
    let password_hash = match change.password {
        Some(password) => Some(state.hash_password(password.into_inner()).await?),
        None => None,
    };

    let acting = (caller.account.id, caller.account.role);
    let written = accounts::change(
        &state.db,
        id,
        acting.0,
        state.clock.now(),
        |before, others| {
            decide(
                before,
                others,
                acting,
                &change.email,
                change.role,
                change.active,
                password_hash,
            )
        },
    )
    .await?;
    let changed = match written {
        Locked::Missing => return Err(not_found()),
        Locked::Refused(refusal) => return Err(refusal.into()),
        Locked::Done(changed) => changed,
    };

    let username = &changed.before.username;
    let changes = changed
        .decided
        .described(&changed.before, changed.revoked_keys.len());
    if !changes.is_empty() {
        state
            .audit(entry(
                &caller,
                id,
                format!("Account {username}: {}{alone}", changes.join(", ")),
            ))
            .await;
    }
    // One entry per key, under the key's id: a count on the account's entry told nobody which pipeline
    // had just started answering 401.
    for key in &changed.revoked_keys {
        state
            .audit(caller.record(
                AuditOperation::ApiKeyDeleted,
                key.id.clone(),
                format!(
                    "API key revoked with its account's password reset: {} (account {username})",
                    key.name
                ),
            ))
            .await;
    }
    let sessions = if changed.decided.closes_sessions(&changed.before) {
        0
    } else {
        accounts::active_sessions(&state.db, id, state.clock.now()).await?
    };
    Ok(Json(AccountSummary::of(&changed.after, sessions)))
}

/// The guard rails of a change, judged on the account as the lock found it — `refuseInvalidChange`, in
/// Java's order: the governor's role, the lockout, one's own role.
fn decide(
    before: &AdministeredAccount,
    other_active_administrators: i64,
    (acting_id, acting_role): (i64, Role),
    email: &EmailRequest,
    role: Option<Role>,
    active: Option<bool>,
    password_hash: Option<String>,
) -> Result<DecidedChange, AccountRefusal> {
    let next_role = role.unwrap_or(before.role);
    let next_active = active.unwrap_or(before.active);
    let is_self = acting_id == before.id;
    account_admin::refuse_governor_administration(acting_role, Some(before.role), Some(next_role))?;
    account_admin::refuse_lockout(Lockout {
        is_self,
        was_administrator: before.administers(),
        will_administer: next_role.is_administrative(),
        will_be_active: next_active,
        other_active_administrators,
    })?;
    account_admin::refuse_own_role_change(is_self, before.role, next_role)?;
    Ok(DecidedChange {
        role: next_role,
        role_sent: role.is_some(),
        active: next_active,
        password_hash,
        email: EmailOutcome::of(email, before.email.as_deref()),
    })
}

/// `DELETE /api/v1/users/{id}`.
pub async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<String>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "account")?;
    let acting = (caller.account.id, caller.account.role);
    let deleted = accounts::delete(&state.db, id, |account, others| {
        account_admin::refuse_governor_administration(acting.1, Some(account.role), None)?;
        account_admin::refuse_deletion(acting.0 == account.id, account.administers(), others)
    })
    .await?;
    let account = match deleted {
        Locked::Missing => return Err(not_found()),
        Locked::Refused(refusal) => return Err(refusal.into()),
        Locked::Done(account) => account,
    };
    state
        .audit(entry(
            &caller,
            id,
            format!("Account deleted: {}", account.username),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// What a gesture on another account must clear before it is made: the account exists, it is not the
/// caller's own, and a governor's is administered by a governor.
async fn other_account(
    state: &AppState,
    caller: &Caller<Administrator>,
    raw: &str,
    own: AccountRefusal,
) -> ApiResult<AdministeredAccount> {
    let id = path_id(raw, "account")?;
    let account = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    if caller.account.id == id {
        return Err(own.into());
    }
    account_admin::refuse_governor_administration(caller.account.role, Some(account.role), None)?;
    Ok(account)
}

/// `DELETE /api/v1/users/{id}/password-change-requirement`: for an account that signs in through the
/// identity provider only — on one that signs in with a password somebody else chose, lifting it would
/// keep that password valid for good. **The local password is discarded** with it, and the sessions
/// close: one may have been opened with that password. Idempotent: an account that owes nothing is
/// answered as it is, with no write and no entry.
pub async fn lift_password_requirement(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<String>,
) -> ApiResult<Json<AccountSummary>> {
    let account = other_account(
        &state,
        &caller,
        &raw,
        AccountRefusal::OwnPasswordRequirement,
    )
    .await?;
    let now = state.clock.now();
    if !account.must_change_password {
        let sessions = accounts::active_sessions(&state.db, account.id, now).await?;
        return Ok(Json(AccountSummary::of(&account, sessions)));
    }
    if account.signs_in_with_its_password() {
        return Err(AccountRefusal::SignsInWithItsPassword.into());
    }
    // 122 random bits, never shown: the hash stays a well-formed one, and nothing anybody typed matches it.
    let replacement = if account.has_password {
        Some(
            state
                .hash_password(uuid::Uuid::new_v4().to_string())
                .await?,
        )
    } else {
        None
    };
    accounts::lift_password_requirement(&state.db, account.id, replacement.as_deref(), now).await?;
    state
        .audit(entry(
            &caller,
            account.id,
            format!(
                "Account {}: password-change requirement lifted, local password discarded",
                account.username
            ),
        ))
        .await;
    let after = accounts::find(&state.db, account.id)
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(AccountSummary::of(&after, 0)))
}

/// `DELETE /api/v1/users/{id}/second-factor`: the way back for an account locked out of its own factor;
/// its sessions close, since a factor enrolled by somebody else came with a session of theirs.
/// Idempotent, like the requirement's lift.
pub async fn reset_second_factor(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<String>,
) -> ApiResult<Json<AccountSummary>> {
    let account = other_account(&state, &caller, &raw, AccountRefusal::OwnSecondFactor).await?;
    let now = state.clock.now();
    if !account.mfa_enabled {
        let sessions = accounts::active_sessions(&state.db, account.id, now).await?;
        return Ok(Json(AccountSummary::of(&account, sessions)));
    }
    accounts::reset_second_factor(&state.db, account.id, now).await?;
    state
        .audit(entry(
            &caller,
            account.id,
            format!(
                "Account {}: second factor reset by an administrator, sessions closed",
                account.username
            ),
        ))
        .await;
    let after = accounts::find(&state.db, account.id)
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(AccountSummary::of(&after, 0)))
}

/// `GET /api/v1/users/{id}/targets`: what the account is granted itself — a project as the project, not
/// as its repositories: the grant is what an administrator made and can revoke.
pub async fn grants(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(raw): Path<String>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let id = path_id(&raw, "account")?;
    accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = accounts::grants(&state.db, id).await?;
    let page = window.map_or_else(|| every.clone(), |window| window.cut(&every));
    Ok(Json(grant_store::named(&state.db, &page).await?))
}

/// `PUT /api/v1/users/{id}/targets`: replaces the grants wholesale — removing one is the gesture that
/// matters, and a server that only adds is a revocation that silently does nothing.
pub async fn replace_grants(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<String>,
    Body(body): Body<Vec<Option<GrantRequest>>>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let id = path_id(&raw, "account")?;
    let account = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    let held = accounts::grants(&state.db, id).await?;
    let wanted = grants::requested(&body)?;
    let granter = caller.allowance(&state).await?.visibility;
    require_grantable(&state, &wanted, &held, &granter).await?;
    accounts::replace_grants(&state.db, id, &wanted).await?;
    // Audited like a role change: it changes what somebody can read, by a gesture just as quiet.
    let said = if wanted.is_empty() {
        "none".to_owned()
    } else {
        format!("{} assigned", wanted.len())
    };
    state
        .audit(entry(
            &caller,
            id,
            format!("Visible targets of {}: {said}", account.username),
        ))
        .await;
    Ok(Json(grant_store::named(&state.db, &wanted).await?))
}

/// `GrantTargets.validate`: a new grant names a target that exists and that the granter sees — refused as
/// absent otherwise, in the same words; a project is checked for existence only (a visibility knows the
/// repositories a project holds, not the project). A grant already held is kept as it is: the screen sends
/// back every grant it listed, the ones whose target went included.
pub(super) async fn require_grantable(
    state: &AppState,
    wanted: &[Grant],
    held: &[Grant],
    granter: &Visibility,
) -> ApiResult<()> {
    for grant in wanted.iter().filter(|grant| !held.contains(grant)) {
        let seen = match grant.kind {
            GrantKind::Project => true,
            GrantKind::Repository => {
                granter.permits(ScanTarget::Repository(RepositoryId(grant.id)))
            }
            GrantKind::Container => granter.permits(ScanTarget::Container(ContainerId(grant.id))),
        };
        if !(seen && grant_store::exists(&state.db, *grant).await?) {
            return Err(UngrantableTarget {
                kind: grant.kind,
                id: grant.id,
            }
            .into());
        }
    }
    Ok(())
}
