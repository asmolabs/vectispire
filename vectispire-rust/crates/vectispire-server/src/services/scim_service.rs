//! SCIM 2.0 user and group provisioning orchestration — what `routes::scim` calls.

use crate::error::ApiError;
use crate::scim_auth::ScimClient;
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::account::Username;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::erasure;
use vectispire_domain::query_param;
use vectispire_domain::scim::wire::{self, Group, ListResponse, User};
use vectispire_domain::scim::{
    self, GroupDocument, GroupName, InvalidFilter, MemberRef, NewProvisionedAccount, Page,
    PatchDocument, Protected, Refused, ScimRefusal, Unreadable, UserAttributes, UserDocument,
    UserFilter,
};
use vectispire_storage::accounts::{self, Locked};
use vectispire_storage::scim::{self as store, AccountWrite, GroupWrite};

const USERNAME_TAKEN: &str = "An account with this userName already exists.";
const EXTERNAL_ID_TAKEN: &str = "An account with this externalId already exists.";
const GROUP_NAME_TAKEN: &str = "A group with this displayName already exists.";

/// Service error for SCIM operations: either a SCIM error document or an RFC 9457 problem.
#[derive(Debug)]
pub(crate) enum ScimError {
    Scim(StatusCode, wire::Error),
    Problem(ApiError),
}

pub(crate) type ScimResult<T> = Result<T, ScimError>;

impl ScimError {
    fn scim(
        status: StatusCode,
        scim_type: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self::Scim(status, wire::Error::of(status.as_u16(), scim_type, detail))
    }

    fn uniqueness(detail: &str) -> Self {
        Self::scim(StatusCode::CONFLICT, Some(wire::UNIQUENESS), detail)
    }
}

impl From<ApiError> for ScimError {
    fn from(problem: ApiError) -> Self {
        Self::Problem(problem)
    }
}

impl From<vectispire_storage::StorageError> for ScimError {
    fn from(error: vectispire_storage::StorageError) -> Self {
        Self::Problem(error.into())
    }
}

impl From<query_param::Unconvertible> for ScimError {
    fn from(error: query_param::Unconvertible) -> Self {
        Self::Problem(error.into())
    }
}

impl From<Unreadable> for ScimError {
    fn from(error: Unreadable) -> Self {
        Self::Problem(ApiError::bad_request(error.to_string()))
    }
}

impl From<ScimRefusal> for ScimError {
    fn from(refusal: ScimRefusal) -> Self {
        Self::scim(StatusCode::BAD_REQUEST, None, refusal.to_string())
    }
}

impl From<Protected> for ScimError {
    fn from(protected: Protected) -> Self {
        Self::scim(StatusCode::FORBIDDEN, None, protected.to_string())
    }
}

impl From<InvalidFilter> for ScimError {
    fn from(refusal: InvalidFilter) -> Self {
        Self::scim(
            StatusCode::BAD_REQUEST,
            Some(wire::INVALID_FILTER),
            refusal.to_string(),
        )
    }
}

impl From<Refused> for ScimError {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Protected(protected) => protected.into(),
            Refused::Input(refusal) => refusal.into(),
            Refused::ExternalIdTaken => Self::uniqueness(&refused.to_string()),
            // Not a malformed request: the same body succeeds once another CISO or administrator is active.
            Refused::LastSeniorApprover(refusal) => {
                Self::scim(StatusCode::CONFLICT, None, refusal.to_string())
            }
        }
    }
}

fn no_user(id: i64) -> ScimError {
    ScimError::scim(StatusCode::NOT_FOUND, None, format!("User {id} not found."))
}

fn no_group(id: i64) -> ScimError {
    ScimError::scim(
        StatusCode::NOT_FOUND,
        None,
        format!("Group {id} not found."),
    )
}

async fn record_group(state: &AppState, directory: &ScimClient, description: String, name: &str) {
    state
        .audit(directory.record(AuditOperation::TeamUpdated, name, description))
        .await;
}

fn member_refs(document: &GroupDocument) -> Vec<MemberRef> {
    document
        .member_values
        .as_deref()
        .map(MemberRef::all)
        .unwrap_or_default()
}

async fn changed_group(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
    write: GroupWrite,
    sentence: &str,
) -> ScimResult<Group> {
    match write {
        GroupWrite::Written(group) => {
            record_group(
                state,
                directory,
                format!("{sentence}{}", group.name),
                &group.name,
            )
            .await;
            Ok(Group::from(&group))
        }
        GroupWrite::Absent => Err(no_group(id)),
        GroupWrite::NameTaken => Err(ScimError::uniqueness(GROUP_NAME_TAKEN)),
        GroupWrite::Refused(refusal) => Err(refusal.into()),
    }
}

pub(crate) async fn list_users(
    state: &AppState,
    filter: Option<&str>,
    start: Option<i32>,
    count: Option<i32>,
) -> ScimResult<ListResponse<User>> {
    let accounts = match UserFilter::parse(filter)? {
        None => store::accounts(&state.db).await?,
        Some(UserFilter::UserName(name)) => match Username::try_from(name.as_str()) {
            Ok(username) => store::by_username(&state.db, &username).await?,
            Err(_) => Vec::new(),
        },
        Some(UserFilter::ExternalId(subject)) => store::by_external_id(&state.db, &subject)
            .await?
            .into_iter()
            .collect(),
    };
    let page = Page::of(accounts.len(), start, count);
    let resources = page.cut(&accounts).iter().map(User::from).collect();
    Ok(ListResponse::page(
        resources,
        accounts.len(),
        page.start_index,
    ))
}

pub(crate) async fn get_user(state: &AppState, id: i64) -> ScimResult<User> {
    let account = store::account(&state.db, id)
        .await?
        .ok_or_else(|| no_user(id))?;
    Ok(User::from(&account))
}

pub(crate) async fn create_user(
    state: &AppState,
    directory: &ScimClient,
    body: &[u8],
) -> ScimResult<(i64, User)> {
    let attributes = UserAttributes::from(UserDocument::read(body)?);
    let username = scim::username(attributes.user_name.as_deref())?;
    if accounts::username_taken(&state.db, &username).await? {
        return Err(ScimError::uniqueness(USERNAME_TAKEN));
    }
    let account = NewProvisionedAccount::new(username, &attributes)?;
    if let Some(subject) = &account.external_id
        && store::by_external_id(&state.db, subject).await?.is_some()
    {
        return Err(ScimError::uniqueness(EXTERNAL_ID_TAKEN));
    }
    let hash = state
        .hash_password(uuid::Uuid::new_v4().to_string().into())
        .await?;
    let id = store::create(&state.db, &account, &hash, state.clock.now()).await?;
    state
        .audit(directory.record(
            AuditOperation::UserCreated,
            id.to_string(),
            format!("SCIM provisioned account: {}", account.username),
        ))
        .await;
    let created = store::account(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::internal(&"the account just provisioned is gone"))?;
    Ok((id, User::from(&created)))
}

pub(crate) async fn replace_user(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
    body: &[u8],
) -> ScimResult<User> {
    let attributes = UserAttributes::from(UserDocument::read(body)?);
    let holder = match &attributes.external_id {
        Some(subject) => store::by_external_id(&state.db, subject)
            .await?
            .map(|account| account.id),
        None => None,
    };
    let link = state.access.scim.link_privileged_accounts;
    let written = store::change(&state.db, id, state.clock.now(), |current, remaining| {
        let replacement = scim::replace(current, &attributes, holder, link)?;
        replacement.refuse_stranding(current, remaining)?;
        Ok::<_, Refused>(AccountWrite::Replace(replacement))
    })
    .await?;
    let (write, after) = match written {
        Locked::Missing => return Err(no_user(id)),
        Locked::Refused(refused) => return Err(refused.into()),
        Locked::Done(written) => {
            keys_revoked(state, directory, &written).await;
            (written.write, written.after)
        }
    };
    if let AccountWrite::Replace(replacement) = &write {
        state
            .audit(directory.record(
                AuditOperation::UserUpdated,
                id.to_string(),
                replacement.outcome.described(&after.username),
            ))
            .await;
    }
    Ok(User::from(&after))
}

/// One entry a key the directory's change revoked, as the account screens write theirs.
async fn keys_revoked(state: &AppState, directory: &ScimClient, written: &store::Written) {
    for key in &written.revoked_keys {
        state
            .audit(directory.record(
                AuditOperation::ApiKeyDeleted,
                key.id.clone(),
                format!(
                    "API key revoked with its account's change by the directory: {} (account {})",
                    key.name, written.after.username
                ),
            ))
            .await;
    }
}

pub(crate) async fn patch_user(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
    body: &[u8],
) -> ScimResult<User> {
    let operations = PatchDocument::read(body)?.operations;
    let written = store::change(&state.db, id, state.clock.now(), |current, remaining| {
        let patched = scim::patch(current, &operations)?;
        patched.refuse_stranding(current, remaining)?;
        Ok::<_, Refused>(AccountWrite::Patch(patched))
    })
    .await?;
    let (write, after) = match written {
        Locked::Missing => return Err(no_user(id)),
        Locked::Refused(refused) => return Err(refused.into()),
        Locked::Done(written) => {
            keys_revoked(state, directory, &written).await;
            (written.write, written.after)
        }
    };
    if let AccountWrite::Patch(patched) = &write
        && patched.deactivated
    {
        state
            .audit(directory.record(
                AuditOperation::UserUpdated,
                id.to_string(),
                patched.described(&after.username),
            ))
            .await;
    }
    Ok(User::from(&after))
}

pub(crate) async fn delete_user(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
) -> ScimResult<()> {
    let removal = accounts::Removal {
        by: None,
        at: state.clock.now(),
        erasure: uuid::Uuid::new_v4(),
    };
    let deleted = accounts::delete(&state.db, id, removal, |account, remaining| {
        scim::require_provisionable(&account.username, account.role)?;
        vectispire_domain::account_admin::refuse_stranding(
            (account.role, account.active),
            (account.role, false),
            remaining,
        )
        .map_err(Refused::from)
    })
    .await?;
    match deleted {
        Locked::Missing => Ok(()),
        Locked::Refused(protected) => Err(protected.into()),
        Locked::Done(deleted) => {
            state
                .audit(
                    directory
                        .record(
                            erasure::ERASURE_OPERATION,
                            id.to_string(),
                            erasure::deletion_recorded(
                                "SCIM deleted account",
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
    }
}

pub(crate) async fn list_groups(
    state: &AppState,
    start: Option<i32>,
    count: Option<i32>,
) -> ScimResult<ListResponse<Group>> {
    let teams = store::groups(&state.db).await?;
    let page = Page::of(teams.len(), start, count);
    let groups = store::with_members(&state.db, page.cut(&teams)).await?;
    Ok(ListResponse::page(
        groups.iter().map(Group::from).collect(),
        teams.len(),
        page.start_index,
    ))
}

pub(crate) async fn get_group(state: &AppState, id: i64) -> ScimResult<Group> {
    let group = store::group(&state.db, id)
        .await?
        .ok_or_else(|| no_group(id))?;
    Ok(Group::from(&group))
}

pub(crate) async fn create_group(
    state: &AppState,
    directory: &ScimClient,
    body: &[u8],
) -> ScimResult<Group> {
    let document = GroupDocument::read(body)?;
    let name = GroupName::try_from(document.display_name.as_deref())?;
    match store::create_group(&state.db, &name, &member_refs(&document), state.clock.now()).await? {
        GroupWrite::Written(group) => {
            record_group(
                state,
                directory,
                format!("SCIM created team: {}", name.as_str()),
                name.as_str(),
            )
            .await;
            Ok(Group::from(&group))
        }
        GroupWrite::NameTaken => Err(ScimError::uniqueness(GROUP_NAME_TAKEN)),
        GroupWrite::Absent | GroupWrite::Refused(_) => {
            Err(ApiError::internal(&"a team just created is gone").into())
        }
    }
}

pub(crate) async fn replace_group(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
    body: &[u8],
) -> ScimResult<Group> {
    let document = GroupDocument::read(body)?;
    let name = scim::replacement_name(document.display_name.as_deref())?;
    let write = store::replace_group(&state.db, id, name.as_ref(), &member_refs(&document)).await?;
    changed_group(state, directory, id, write, "SCIM updated team: ").await
}

pub(crate) async fn patch_group(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
    body: &[u8],
) -> ScimResult<Group> {
    let steps = scim::group_steps(&PatchDocument::read(body)?.operations);
    let write = store::patch_group(&state.db, id, steps).await?;
    changed_group(state, directory, id, write, "SCIM patched team: ").await
}

pub(crate) async fn delete_group(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
) -> Result<(), ApiError> {
    if let Some(name) = store::delete_group(&state.db, id).await? {
        record_group(
            state,
            directory,
            format!("SCIM deleted team: {name}"),
            &name,
        )
        .await;
    }
    Ok(())
}
