//! Account administration orchestration — what `routes::accounts` calls.

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::account_admin::AccountSummaryExt;
use vectispire_domain::account_admin::{
    self, APPLIED_ALONE, AccountChange, AccountInputError, AccountListing, AccountRefusal,
    AccountSummary, Acting, AdministeredAccount, Asked, CreateAccountRequest, Email, EmailOutcome,
    EmailRequest, NewAccount, UpdateAccountRequest,
};
use vectispire_domain::account_requests::{AccountRequestView, sentences as request_sentences};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::erasure;
use vectispire_domain::grants::{
    self, Grant, GrantKind, GrantRequest, TargetGrant, UngrantableTarget,
};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::password_policy::PasswordContext;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Duration;
use vectispire_storage::account_requests::{
    self as requests, Administrator as Person, FiledChange, FiledCreation,
};
use vectispire_storage::accounts::{self, Changed, Creation, Locked};
use vectispire_storage::audit::Record;
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{grants as grant_store, settings, triage as four_eyes_store};

impl From<AccountInputError> for ApiError {
    fn from(error: AccountInputError) -> Self {
        match error {
            AccountInputError::Password(refused) => refused.into(),
            other => Self::bad_request(other.to_string()),
        }
    }
}

impl From<AccountRefusal> for ApiError {
    fn from(error: AccountRefusal) -> Self {
        match error {
            // A 409 naming its cause: the change is well formed, and succeeds once another administrator
            // or CISO is active — or once the champion scope is back to any request.
            AccountRefusal::LastSeniorApprover => Self {
                code: account_admin::LAST_SENIOR_APPROVER.to_owned(),
                ..Self::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    error.to_string(),
                )
            },
            _ => Self::bad_request(error.to_string()),
        }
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

/// What a creation or a change came to: applied — the account — or filed for a second administrator.
pub(crate) enum AccountOutcome {
    Created(AccountSummary),
    Changed(AccountSummary),
    Filed(AccountRequestView),
}

enum Hold {
    Apply(&'static str),
    File,
}

fn not_found() -> ApiError {
    ApiError::not_found("Account not found.")
}

fn person(caller: &Caller<Administrator>) -> Person<'_> {
    Person {
        id: caller.account.id,
        username: &caller.account.username,
        role: caller.account.role,
    }
}

fn entry(caller: &Caller<Administrator>, id: i64, description: impl Into<String>) -> Record {
    caller.record(AuditOperation::UserUpdated, id.to_string(), description)
}

async fn four_eyes(state: &AppState, acting: i64, role: Role) -> ApiResult<Hold> {
    if !role.approves() {
        return Ok(Hold::Apply(""));
    }
    let stored = settings::get(&state.db, account_admin::FOUR_EYES_SETTING).await?;
    if !account_admin::four_eyes_enabled(stored.as_deref()) {
        return Ok(Hold::Apply(""));
    }
    let window = settings::get(&state.db, account_admin::INDEPENDENCE_SETTING).await?;
    let since =
        state.clock.now() - Duration::days(account_admin::lowering_window_days(window.as_deref()));
    let alone = accounts::other_administrators(&state.db, acting).await? == 0
        && !accounts::administrator_lowered_since(&state.db, acting, since).await?;
    Ok(if alone {
        Hold::Apply(APPLIED_ALONE)
    } else {
        Hold::File
    })
}

fn filed_record(
    caller: &Caller<Administrator>,
    request: &AccountRequestView,
    description: &str,
) -> Record {
    caller.record(
        AuditOperation::AccountRequestFiled,
        request.id.to_string(),
        request_sentences::filed(description, request.id),
    )
}

/// The entries a change of an account makes: what changed, then each API key it took with it.
pub(crate) fn account_records(
    caller: &Caller<Administrator>,
    changed: &Changed,
    suffix: &str,
) -> Vec<Record> {
    let id = changed.before.id;
    let username = &changed.before.username;
    let changes = changed
        .decided
        .described(&changed.before, changed.revoked_keys.len());
    let mut records = Vec::with_capacity(1 + changed.revoked_keys.len());
    if !changes.is_empty() {
        records.push(entry(
            caller,
            id,
            format!("Account {username}: {}{suffix}", changes.join(", ")),
        ));
    }
    // The gesture that took the keys, the strongest first: a reset says a credential leaked.
    let cause = if changed.decided.password_hash.is_some() {
        "password reset"
    } else if changed.decided.active {
        "role change"
    } else {
        "deactivation"
    };
    for key in &changed.revoked_keys {
        records.push(caller.record(
            AuditOperation::ApiKeyDeleted,
            key.id.clone(),
            format!(
                "API key revoked with its account's {cause}: {} (account {username})",
                key.name
            ),
        ));
    }
    records
}

async fn refuse_taken_email(state: &AppState, email: &Email, except: Option<i64>) -> ApiResult<()> {
    if accounts::email_taken(&state.db, email, except).await? {
        return Err(ApiError::bad_request(format!(
            "The e-mail address {email} is already used by another account."
        )));
    }
    Ok(())
}

async fn other_account(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: i64,
    own: AccountRefusal,
) -> ApiResult<AdministeredAccount> {
    let account = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    if caller.account.id == id {
        return Err(own.into());
    }
    account_admin::refuse_governor_administration(caller.account.role, Some(account.role), None)?;
    Ok(account)
}

pub(crate) async fn require_grantable(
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

pub(crate) async fn list(
    state: &AppState,
    current_account_id: i64,
    window: Option<ListWindow>,
) -> ApiResult<AccountListing> {
    let every = accounts::list(&state.db, state.clock.now()).await?;
    let total = every.len() as u64;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    Ok(AccountListing {
        accounts: page
            .iter()
            .map(|(account, sessions)| AccountSummary::of(account, *sessions))
            .collect(),
        current_account_id,
        total,
    })
}

pub(crate) async fn create(
    state: &AppState,
    caller: &Caller<Administrator>,
    body: CreateAccountRequest,
) -> ApiResult<AccountOutcome> {
    let account = NewAccount::parse(body, &state.documents.brand)?;
    account_admin::refuse_governor_administration(caller.account.role, None, Some(account.role))?;
    if accounts::username_taken(&state.db, &account.username).await? {
        return Err(ApiError::bad_request(format!(
            "The username \"{}\" is already taken.",
            account.username
        )));
    }
    if let Some(email) = &account.email {
        refuse_taken_email(state, email, None).await?;
    }
    let hold = four_eyes(state, caller.account.id, account.role).await?;
    let hash = state.access.hash_new_password(account.password).await?;
    let now = state.clock.now();
    let alone = match hold {
        Hold::Apply(alone) => alone,
        Hold::File => {
            let request = requests::file_creation(
                &state.db,
                &FiledCreation {
                    username: &account.username,
                    email: account.email.as_ref(),
                    display_name: account.display_name.as_deref(),
                    role: account.role,
                    password_hash: &hash,
                },
                person(caller),
                now,
                |request| {
                    let description = request_sentences::creation_requested(
                        account.username.as_str(),
                        account.role,
                    );
                    vec![filed_record(caller, request, &description)]
                },
            )
            .await??;
            state.chain(&request.held).await;
            return Ok(AccountOutcome::Filed(request.value));
        }
    };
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
        |id| {
            vec![entry(
                caller,
                id,
                format!(
                    "Account created: {} ({}){alone}",
                    account.username, account.role
                ),
            )]
        },
    )
    .await?;
    state.chain(&id.held).await;
    let id = id.value;
    let created = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    Ok(AccountOutcome::Created(AccountSummary::of(&created, 0)))
}

pub(crate) async fn update(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: i64,
    body: UpdateAccountRequest,
) -> ApiResult<AccountOutcome> {
    let held = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    let change = AccountChange::parse(
        body,
        &PasswordContext::new(&state.documents.brand, &held.username),
    )?;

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
            refuse_taken_email(state, email, Some(id)).await?;
        }
    }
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
    let hold = if account_admin::makes_an_approver(held.role, role, change.password.is_some()) {
        four_eyes(state, caller.account.id, role).await?
    } else {
        Hold::Apply("")
    };
    let password_hash = match change.password {
        Some(password) => Some(state.access.hash_new_password(password).await?),
        None => None,
    };
    let alone = match hold {
        Hold::Apply(alone) => alone,
        Hold::File => {
            let four_eyes = four_eyes_store::four_eyes(&state.db).await?;
            let reset = password_hash.is_some();
            let filed = requests::file_change(
                &state.db,
                id,
                FiledChange {
                    email: change.email.clone(),
                    role: change.role,
                    active: change.active,
                    password_hash,
                },
                person(caller),
                four_eyes,
                state.clock.now(),
                |filed| {
                    let mut records = filed
                        .applied
                        .as_ref()
                        .map(|applied| account_records(caller, applied, ""))
                        .unwrap_or_default();
                    let raised = filed.request.requested_role;
                    let description = request_sentences::change_requested(
                        &held.username,
                        held.role,
                        raised,
                        reset,
                    );
                    records.push(filed_record(caller, &filed.request, &description));
                    records
                },
            )
            .await??;
            state.chain(&filed.held).await;
            return Ok(AccountOutcome::Filed(filed.value.request));
        }
    };

    let acting = Acting {
        id: caller.account.id,
        role: caller.account.role,
    };
    let written = accounts::change(
        &state.db,
        id,
        acting.id,
        state.clock.now(),
        |before, others| {
            account_admin::decide(
                before,
                others,
                acting,
                Asked {
                    email: change.email.clone(),
                    role: change.role,
                    active: change.active,
                    password_hash: password_hash.clone(),
                },
            )
        },
        |changed| account_records(caller, changed, alone),
    )
    .await?;
    let changed = match written {
        Locked::Missing => return Err(not_found()),
        Locked::Refused(refusal) => return Err(refusal.into()),
        Locked::Done(changed) => changed,
    };
    state.chain(&changed.held).await;
    let changed = changed.value;
    let sessions = if changed.decided.closes_sessions(&changed.before) {
        0
    } else {
        accounts::active_sessions(&state.db, id, state.clock.now()).await?
    };
    Ok(AccountOutcome::Changed(AccountSummary::of(
        &changed.after,
        sessions,
    )))
}

pub(crate) async fn remove(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: i64,
) -> ApiResult<()> {
    let acting = (caller.account.id, caller.account.role);
    let removal = accounts::Removal {
        by: Some(caller.account.id),
        at: state.clock.now(),
        erasure: uuid::Uuid::new_v4(),
    };
    let deleted = accounts::delete(&state.db, id, removal, |account, others| {
        account_admin::refuse_governor_administration(acting.1, Some(account.role), None)?;
        account_admin::refuse_deletion(acting.0 == account.id, account, others)
    })
    .await?;
    let deleted = match deleted {
        Locked::Missing => return Err(not_found()),
        Locked::Refused(refusal) => return Err(refusal.into()),
        Locked::Done(deleted) => deleted,
    };
    state
        .audit(
            caller
                .record(
                    erasure::ERASURE_OPERATION,
                    id.to_string(),
                    erasure::deletion_recorded(
                        "Account deleted",
                        id,
                        deleted.erased.audit_entries,
                        deleted.erased.attributions,
                    ),
                )
                .with_id(removal.erasure),
        )
        .await;
    Ok(())
}

pub(crate) async fn lift_password_requirement(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: i64,
) -> ApiResult<AccountSummary> {
    let account = other_account(state, caller, id, AccountRefusal::OwnPasswordRequirement).await?;
    let now = state.clock.now();
    if !account.must_change_password {
        let sessions = accounts::active_sessions(&state.db, account.id, now).await?;
        return Ok(AccountSummary::of(&account, sessions));
    }
    if account.signs_in_with_its_password() {
        return Err(AccountRefusal::SignsInWithItsPassword.into());
    }
    let replacement = if account.has_password {
        Some(
            state
                .hash_password(uuid::Uuid::new_v4().to_string().into())
                .await?,
        )
    } else {
        None
    };
    let record = entry(
        caller,
        account.id,
        format!(
            "Account {}: password-change requirement lifted, local password discarded",
            account.username
        ),
    );
    let held = accounts::lift_password_requirement(
        &state.db,
        account.id,
        replacement.as_deref(),
        now,
        &[record],
    )
    .await?;
    state.chain(&held).await;
    let after = accounts::find(&state.db, account.id)
        .await?
        .ok_or_else(not_found)?;
    Ok(AccountSummary::of(&after, 0))
}

pub(crate) async fn reset_second_factor(
    state: &AppState,
    caller: &Caller<Administrator>,
    id: i64,
) -> ApiResult<AccountSummary> {
    let account = other_account(state, caller, id, AccountRefusal::OwnSecondFactor).await?;
    let now = state.clock.now();
    if !account.mfa_enabled {
        let sessions = accounts::active_sessions(&state.db, account.id, now).await?;
        return Ok(AccountSummary::of(&account, sessions));
    }
    let record = entry(
        caller,
        account.id,
        format!(
            "Account {}: second factor reset by an administrator, sessions closed and API keys revoked",
            account.username
        ),
    );
    let held = accounts::reset_second_factor(
        &state.db,
        account.id,
        Some(caller.account.id),
        now,
        &[record],
    )
    .await?;
    state.chain(&held).await;
    let after = accounts::find(&state.db, account.id)
        .await?
        .ok_or_else(not_found)?;
    Ok(AccountSummary::of(&after, 0))
}

pub(crate) async fn grants(
    state: &AppState,
    id: i64,
    window: Option<ListWindow>,
) -> ApiResult<Vec<TargetGrant>> {
    accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    let every = accounts::grants(&state.db, id).await?;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    Ok(grant_store::named(&state.db, &page).await?)
}

pub(crate) async fn replace_grants(
    state: &AppState,
    caller: &Caller<Administrator>,
    granter: &Allowance,
    id: i64,
    body: Vec<Option<GrantRequest>>,
) -> ApiResult<Vec<TargetGrant>> {
    let account = accounts::find(&state.db, id).await?.ok_or_else(not_found)?;
    let held = accounts::grants(&state.db, id).await?;
    let wanted = grants::requested(&body)?;
    require_grantable(state, &wanted, &held, &granter.visibility).await?;
    let said = if wanted.is_empty() {
        "none".to_owned()
    } else {
        format!("{} assigned", wanted.len())
    };
    let record = entry(
        caller,
        id,
        format!("Visible targets of {}: {said}", account.username),
    );
    let held =
        accounts::replace_grants(&state.db, id, &wanted, &[record], state.clock.now()).await?;
    state.chain(&held).await;
    Ok(grant_store::named(&state.db, &wanted).await?)
}
