//! `/scim/v2/Users` and `/scim/v2/Groups` — SCIM 2.0 provisioning (RFC 7644), **an external contract**:
//! identity providers call these routes, so every path, status, member, `null` and sentence is Java's
//! (`ScimUsersController`, `ScimGroupsController`), quirks included. The rules are
//! [`vectispire_domain::scim`]'s; the queries [`vectispire_storage::scim`]'s.
//!
//! **Who may call**: the identity provider, by the SCIM token ([`ScimClient`]); nobody else — a session or
//! a key is a 403, nothing a 401, before anything below.
//!
//! **Two shapes of refusal, as in Java.** What the routes refuse — an absent resource, a taken name, a value
//! the rules refuse, an administrative account, an unsupported filter — is SCIM's error document
//! (`application/scim+json`, `status` a string, `scimType` where RFC 7644 names one), which a directory
//! parses. What the framework refuses before the route — no credential, a media type, an unreadable body, an
//! id or a number that is not one — is the problem document every other route answers.
//!
//! **What Spring's mapping refuses, in its order**: a body's `Content-Type` that is neither
//! `application/scim+json` nor `application/json` is a 415, then an `Accept` that admits no
//! `application/scim+json` is a 406 — `produces` is declared on both controllers, so even a deletion's.

use crate::error::{ApiError, ApiResult};
use crate::extract::{Params, RawBody};
use crate::routes::DEFAULT_BODY_LIMIT;
use crate::scim_auth::ScimClient;
use crate::state::AppState;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use vectispire_domain::account::Username;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::erasure;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::scim::wire::{self, Group, ListResponse, User};
use vectispire_domain::scim::{
    self, GROUPS_PATH, GroupDocument, GroupName, InvalidFilter, MEDIA_TYPE, MemberRef,
    NewProvisionedAccount, Page, PatchDocument, Protected, Refused, ScimRefusal, USERS_PATH,
    Unreadable, UserAttributes, UserDocument, UserFilter,
};
use vectispire_storage::accounts::{self, Locked};
use vectispire_storage::scim::{self as store, AccountWrite, GroupWrite};

/// A refusal on a SCIM route: SCIM's error document, or the problem the framework answers.
#[derive(Debug)]
pub enum Refusal {
    Scim(StatusCode, wire::Error),
    Problem(ApiError),
}

type Scimmed<T> = Result<T, Refusal>;

/// SCIM's error document, or the problem the framework answers.
impl<T: crate::openapi::Responds> crate::openapi::Responds for Scimmed<T> {
    fn describe(
        operation: &mut crate::openapi::Operation,
        schemas: &mut crate::openapi::Generators,
    ) {
        T::describe(operation, schemas);
        let scim = schemas.written::<wire::Error>();
        let problem = schemas.written::<vectispire_domain::problem::Problem>();
        operation.respond_in(
            "default",
            "A refusal: SCIM's error document, or an RFC 9457 problem.",
            vec![(MEDIA_TYPE, scim), ("application/problem+json", problem)],
        );
    }
}

impl Refusal {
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

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Scim(status, error) => Answer(status, error, None).into_response(),
            Self::Problem(problem) => problem.into_response(),
        }
    }
}

impl From<ApiError> for Refusal {
    fn from(problem: ApiError) -> Self {
        Self::Problem(problem)
    }
}

impl From<vectispire_storage::StorageError> for Refusal {
    fn from(error: vectispire_storage::StorageError) -> Self {
        Self::Problem(error.into())
    }
}

impl From<query_param::Unconvertible> for Refusal {
    fn from(error: query_param::Unconvertible) -> Self {
        Self::Problem(error.into())
    }
}

/// `HttpMessageNotReadableException`, answered by the application's handler: a problem, not SCIM's schema.
impl From<Unreadable> for Refusal {
    fn from(error: Unreadable) -> Self {
        Self::Problem(ApiError::bad_request(error.to_string()))
    }
}

/// A refusal written for the directory (`InvalidInputException`): 400 in SCIM's schema, no `scimType`.
impl From<ScimRefusal> for Refusal {
    fn from(refusal: ScimRefusal) -> Self {
        Self::scim(StatusCode::BAD_REQUEST, None, refusal.to_string())
    }
}

/// 403 rather than 404: the account exists and the directory may read it, only not change it.
impl From<Protected> for Refusal {
    fn from(protected: Protected) -> Self {
        Self::scim(StatusCode::FORBIDDEN, None, protected.to_string())
    }
}

/// RFC 7644 §3.4.2.2: a filter the endpoint does not evaluate is `invalidFilter`, not every account.
impl From<InvalidFilter> for Refusal {
    fn from(refusal: InvalidFilter) -> Self {
        Self::scim(
            StatusCode::BAD_REQUEST,
            Some(wire::INVALID_FILTER),
            refusal.to_string(),
        )
    }
}

impl From<Refused> for Refusal {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Protected(protected) => protected.into(),
            Refused::Input(refusal) => refusal.into(),
            Refused::ExternalIdTaken => Self::uniqueness(&refused.to_string()),
        }
    }
}

fn no_user(id: i64) -> Refusal {
    Refusal::scim(StatusCode::NOT_FOUND, None, format!("User {id} not found."))
}

fn no_group(id: i64) -> Refusal {
    Refusal::scim(
        StatusCode::NOT_FOUND,
        None,
        format!("Group {id} not found."),
    )
}

const USERNAME_TAKEN: &str = "An account with this userName already exists.";
const EXTERNAL_ID_TAKEN: &str = "An account with this externalId already exists.";
const GROUP_NAME_TAKEN: &str = "A group with this displayName already exists.";

/// An answer in `application/scim+json`, with its address on a creation.
pub struct Answer<T>(StatusCode, T, Option<String>);

impl<T: Serialize> IntoResponse for Answer<T> {
    fn into_response(self) -> Response {
        let Self(status, body, location) = self;
        let mut response = match serde_json::to_vec(&body) {
            Ok(bytes) => (status, bytes).into_response(),
            Err(error) => return ApiError::internal(&error).into_response(),
        };
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        if let Some(location) = location.and_then(|l| HeaderValue::from_str(&l).ok()) {
            headers.insert(header::LOCATION, location);
        }
        response
    }
}

/// The status is the route's (`200`, `201` on a creation), the body `T` in SCIM's media type.
impl<T: schemars::JsonSchema> crate::openapi::Responds for Answer<T> {
    fn describe(
        operation: &mut crate::openapi::Operation,
        schemas: &mut crate::openapi::Generators,
    ) {
        let body = schemas.written::<T>();
        operation.respond("2XX", "Answered.", Some((MEDIA_TYPE, body)));
    }
}

/// A media type as Spring's `MediaType.parseMediaType` reads one: `type/subtype`, parameters after `;`,
/// compared without case; a wildcard type only in `*/*`.
fn media_type(text: &str) -> Option<(String, String)> {
    let essence = text.split(';').next().unwrap_or_default().trim();
    let (kind, subtype) = essence.split_once('/')?;
    let token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b))
    };
    if !token(kind) || !token(subtype) || (kind == "*" && subtype != "*") {
        return None;
    }
    Some((kind.to_ascii_lowercase(), subtype.to_ascii_lowercase()))
}

/// `consumes = {"application/scim+json", "application/json"}`: a body in another type is a 415 before the
/// route reads anything — no `Content-Type` is `application/octet-stream`, as Spring reads it.
#[derive(Debug)]
pub struct Consumes;

impl<S: Send + Sync> FromRequestParts<S> for Consumes {
    type Rejection = Refusal;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let declared = parts
            .headers
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap_or("\u{fffd}").trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let unsupported = |detail: String| {
            Refusal::Problem(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                ProblemCode::UnsupportedMediaType,
                detail,
            ))
        };
        match media_type(&declared) {
            None => Err(unsupported("Could not parse Content-Type.".to_owned())),
            Some((kind, subtype))
                if kind == "application" && (subtype == "scim+json" || subtype == "json") =>
            {
                Ok(Self)
            }
            Some(_) => Err(unsupported(format!(
                "Content-Type '{}' is not supported.",
                declared.replace("; ", ";")
            ))),
        }
    }
}

/// `produces = "application/scim+json"`: an `Accept` admitting none of it — `application/json` alone
/// included — is a 406. Absent or blank is everything.
/// The body's media types, read by the route itself from the raw bytes (`RawBody`).
impl crate::openapi::Extracts for Consumes {
    fn describe(operation: &mut crate::openapi::Operation, _: &mut crate::openapi::Generators) {
        operation.extension(
            "consumes",
            serde_json::json!([MEDIA_TYPE, "application/json"]),
        );
    }
}

#[derive(Debug)]
pub struct Negotiated;

/// The `Accept` a client sends: the answer is SCIM's media type, which every operation's responses say.
impl crate::openapi::Extracts for Negotiated {
    fn describe(_: &mut crate::openapi::Operation, _: &mut crate::openapi::Generators) {}
}

impl<S: Send + Sync> FromRequestParts<S> for Negotiated {
    type Rejection = Refusal;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let not_acceptable = |detail: &str| {
            Refusal::Problem(ApiError::new(
                StatusCode::NOT_ACCEPTABLE,
                ProblemCode::NotAcceptable,
                detail,
            ))
        };
        let mut accepted = Vec::new();
        for value in parts.headers.get_all(header::ACCEPT) {
            let text = value
                .to_str()
                .map_err(|_| not_acceptable("Could not parse Accept header."))?;
            for item in text.split(',').map(str::trim).filter(|i| !i.is_empty()) {
                accepted.push(
                    media_type(item)
                        .ok_or_else(|| not_acceptable("Could not parse Accept header."))?,
                );
            }
        }
        let admits = |(kind, subtype): &(String, String)| {
            (kind == "*" || kind == "application")
                && (subtype == "*" || subtype == "scim+json" || subtype == "*+json")
        };
        if accepted.is_empty() || accepted.iter().any(admits) {
            Ok(Self)
        } else {
            Err(not_acceptable(
                "Acceptable representations: [application/scim+json].",
            ))
        }
    }
}

/// `startIndex` and `count`, converted as Spring converts an `Integer` parameter.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct PageQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<String>,
    count: Option<String>,
}

fn page_of(query: &PageQuery, total: usize) -> Scimmed<Page> {
    let start = query_param::integer("startIndex", query.start_index.as_deref())?;
    let count = query_param::integer("count", query.count.as_deref())?;
    Ok(Page::of(total, start, count))
}

// --- Users ------------------------------------------------------------------------------------------

/// `GET /scim/v2/Users`: every account by username, or the one a filter names; a page of them with
/// `startIndex` or `count`.
pub async fn list_users(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Params(query): Params<PageQuery>,
) -> Scimmed<Answer<ListResponse<User>>> {
    // The parameters are converted before the route runs, the filter read by it.
    page_of(&query, 0)?;
    let accounts = match UserFilter::parse(query.filter.as_deref())? {
        None => store::accounts(&state.db).await?,
        // A name no account can hold names nobody: what MySQL's collation reads past opens no account.
        Some(UserFilter::UserName(name)) => match Username::try_from(name.as_str()) {
            Ok(username) => store::by_username(&state.db, &username).await?,
            Err(_) => Vec::new(),
        },
        Some(UserFilter::ExternalId(subject)) => store::by_external_id(&state.db, &subject)
            .await?
            .into_iter()
            .collect(),
    };
    let page = page_of(&query, accounts.len())?;
    let resources = page.cut(&accounts).iter().map(User::from).collect();
    Ok(Answer(
        StatusCode::OK,
        ListResponse::page(resources, accounts.len(), page.start_index),
        None,
    ))
}

/// `GET /scim/v2/Users/{id}`.
pub async fn get_user(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<String>,
) -> Scimmed<Answer<User>> {
    let id = query_param::path_id(&raw)?;
    let account = store::account(&state.db, id)
        .await?
        .ok_or_else(|| no_user(id))?;
    Ok(Answer(StatusCode::OK, User::from(&account), None))
}

/// `POST /scim/v2/Users`: an account the identity provider signs in, with no password anybody knows;
/// `Location` its address.
pub async fn create_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<User>> {
    let attributes = UserAttributes::from(UserDocument::read(&body)?);
    let username = scim::username(attributes.user_name.as_deref())?;
    if accounts::username_taken(&state.db, &username).await? {
        return Err(Refusal::uniqueness(USERNAME_TAKEN));
    }
    let account = NewProvisionedAccount::new(username, &attributes)?;
    // Asked before the insert: the column's unique key answered it 500, where "already provisioned, link it"
    // is what the directory needed to hear.
    if let Some(subject) = &account.external_id
        && store::by_external_id(&state.db, subject).await?.is_some()
    {
        return Err(Refusal::uniqueness(EXTERNAL_ID_TAKEN));
    }
    // 122 random bits, never shown: a well-formed hash nothing anybody types matches.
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
    Ok(Answer(
        StatusCode::CREATED,
        User::from(&created),
        Some(format!("{USERS_PATH}/{id}")),
    ))
}

/// `PUT /scim/v2/Users/{id}`: the directory's whole description of the account.
pub async fn replace_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<String>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<User>> {
    let id = query_param::path_id(&raw)?;
    let attributes = UserAttributes::from(UserDocument::read(&body)?);
    let holder = match &attributes.external_id {
        Some(subject) => store::by_external_id(&state.db, subject)
            .await?
            .map(|account| account.id),
        None => None,
    };
    let link = state.access.scim.link_privileged_accounts;
    let written = store::change(&state.db, id, state.clock.now(), |current| {
        scim::replace(current, &attributes, holder, link).map(AccountWrite::Replace)
    })
    .await?;
    let (write, after) = match written {
        Locked::Missing => return Err(no_user(id)),
        Locked::Refused(refused) => return Err(refused.into()),
        Locked::Done((write, _, after)) => (write, after),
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
    Ok(Answer(StatusCode::OK, User::from(&after), None))
}

/// `PATCH /scim/v2/Users/{id}`: `active` and `displayName`. A deactivation closes the sessions and is
/// recorded; any other patch is not.
pub async fn patch_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<String>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<User>> {
    let id = query_param::path_id(&raw)?;
    let operations = PatchDocument::read(&body)?.operations;
    let written = store::change(&state.db, id, state.clock.now(), |current| {
        scim::patch(current, &operations).map(AccountWrite::Patch)
    })
    .await?;
    let (write, after) = match written {
        Locked::Missing => return Err(no_user(id)),
        Locked::Refused(refused) => return Err(refused.into()),
        Locked::Done((write, _, after)) => (write, after),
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
    Ok(Answer(StatusCode::OK, User::from(&after), None))
}

/// `DELETE /scim/v2/Users/{id}`: idempotent, as RFC 7644 lets it be — an account already gone is a 204 with
/// nothing recorded. The account goes with its sessions, grants, memberships and keys, in one transaction.
pub async fn delete_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<String>,
) -> Scimmed<StatusCode> {
    let id = query_param::path_id(&raw)?;
    let removal = accounts::Removal {
        by: None,
        at: state.clock.now(),
        erasure: uuid::Uuid::new_v4(),
    };
    let deleted = accounts::delete(&state.db, id, removal, |account, _| {
        scim::require_provisionable(&account.username, account.role)
    })
    .await?;
    match deleted {
        Locked::Missing => Ok(StatusCode::NO_CONTENT),
        Locked::Refused(protected) => Err(protected.into()),
        Locked::Done(deleted) => {
            // Under the id the erased entries name (`accounts::Removal::erasure`).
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
            Ok(StatusCode::NO_CONTENT)
        }
    }
}

// --- Groups -----------------------------------------------------------------------------------------

/// The group's entry, written after its transaction committed: the team is what it is about — by its name,
/// as Java records it — and the directory is who acted.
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

/// `GET /scim/v2/Groups`: every team by id, with its members; a page of them with `startIndex` or `count`.
pub async fn list_groups(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Params(query): Params<PageQuery>,
) -> Scimmed<Answer<ListResponse<Group>>> {
    page_of(&query, 0)?;
    let teams = store::groups(&state.db).await?;
    let page = page_of(&query, teams.len())?;
    let groups = store::with_members(&state.db, page.cut(&teams)).await?;
    Ok(Answer(
        StatusCode::OK,
        ListResponse::page(
            groups.iter().map(Group::from).collect(),
            teams.len(),
            page.start_index,
        ),
        None,
    ))
}

/// `GET /scim/v2/Groups/{id}`.
pub async fn get_group(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<String>,
) -> Scimmed<Answer<Group>> {
    let id = query_param::path_id(&raw)?;
    let group = store::group(&state.db, id)
        .await?
        .ok_or_else(|| no_group(id))?;
    Ok(Answer(StatusCode::OK, Group::from(&group), None))
}

/// `POST /scim/v2/Groups`: a team with its members, marked as SCIM's.
pub async fn create_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<Group>> {
    let document = GroupDocument::read(&body)?;
    let name = GroupName::try_from(document.display_name.as_deref())?;
    match store::create_group(&state.db, &name, &member_refs(&document), state.clock.now()).await? {
        GroupWrite::Written(group) => {
            record_group(
                &state,
                &directory,
                format!("SCIM created team: {}", name.as_str()),
                name.as_str(),
            )
            .await;
            Ok(Answer(
                StatusCode::CREATED,
                Group::from(&group),
                Some(format!("{GROUPS_PATH}/{}", group.id)),
            ))
        }
        GroupWrite::NameTaken => Err(Refusal::uniqueness(GROUP_NAME_TAKEN)),
        GroupWrite::Absent | GroupWrite::Refused(_) => {
            Err(ApiError::internal(&"a team just created is gone").into())
        }
    }
}

/// How a replacement or a patch is answered, and recorded when it wrote.
async fn changed(
    state: &AppState,
    directory: &ScimClient,
    id: i64,
    write: GroupWrite,
    sentence: &str,
) -> Scimmed<Answer<Group>> {
    match write {
        GroupWrite::Written(group) => {
            record_group(
                state,
                directory,
                format!("{sentence}{}", group.name),
                &group.name,
            )
            .await;
            Ok(Answer(StatusCode::OK, Group::from(&group), None))
        }
        GroupWrite::Absent => Err(no_group(id)),
        GroupWrite::NameTaken => Err(Refusal::uniqueness(GROUP_NAME_TAKEN)),
        GroupWrite::Refused(refusal) => Err(refusal.into()),
    }
}

/// `PUT /scim/v2/Groups/{id}`: the name when one is given, and the whole membership.
pub async fn replace_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<String>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<Group>> {
    let id = query_param::path_id(&raw)?;
    let document = GroupDocument::read(&body)?;
    let name = scim::replacement_name(document.display_name.as_deref())?;
    let write = store::replace_group(&state.db, id, name.as_ref(), &member_refs(&document)).await?;
    changed(&state, &directory, id, write, "SCIM updated team: ").await
}

/// `PATCH /scim/v2/Groups/{id}`: renames, member additions, replacements and removals, in order, in one
/// transaction.
pub async fn patch_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<String>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<Group>> {
    let id = query_param::path_id(&raw)?;
    let steps = scim::group_steps(&PatchDocument::read(&body)?.operations);
    let write = store::patch_group(&state.db, id, steps).await?;
    changed(&state, &directory, id, write, "SCIM patched team: ").await
}

/// `DELETE /scim/v2/Groups/{id}`: idempotent; a team already gone is a 204 with nothing recorded.
pub async fn delete_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<String>,
) -> ApiResult<StatusCode> {
    let id = query_param::path_id(&raw)?;
    if let Some(name) = store::delete_group(&state.db, id).await? {
        record_group(
            &state,
            &directory,
            format!("SCIM deleted team: {name}"),
            &name,
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}
