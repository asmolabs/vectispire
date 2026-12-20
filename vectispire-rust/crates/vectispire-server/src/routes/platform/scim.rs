//! `/scim/v2/Users` and `/scim/v2/Groups` — SCIM 2.0 provisioning (RFC 7644), **an external contract**:
//! identity providers call these routes, so every path, status, member, `null` and sentence is Java's
//! (`ScimUsersController`, `ScimGroupsController`), quirks included.
//!
//! Each handler handles content negotiation, extracts path/query/body, delegates to
//! [`crate::scim_service`], and maps the outcome into `application/scim+json`.

use crate::error::{ApiError, ApiResult};
use crate::extract::{Params, RawBody};
use crate::routes::DEFAULT_BODY_LIMIT;
use crate::scim_auth::ScimClient;
use crate::scim_service::{self as service, ScimError};
use crate::segment;
use crate::state::AppState;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::scim::wire::{self, Group, ListResponse, User};
use vectispire_domain::scim::{GROUPS_PATH, MEDIA_TYPE, USERS_PATH};

/// A refusal on a SCIM route: SCIM's error document, or the problem the framework answers.
#[derive(Debug)]
pub(in crate::routes) enum Refusal {
    Scim(StatusCode, wire::Error),
    Problem(ApiError),
}

type Scimmed<T> = Result<T, Refusal>;

impl From<ScimError> for Refusal {
    fn from(error: ScimError) -> Self {
        match error {
            ScimError::Scim(status, err) => Self::Scim(status, err),
            ScimError::Problem(problem) => Self::Problem(problem),
        }
    }
}

impl From<query_param::Unconvertible> for Refusal {
    fn from(error: query_param::Unconvertible) -> Self {
        Self::Problem(error.into())
    }
}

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

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Scim(status, error) => Answer(status, error, None).into_response(),
            Self::Problem(problem) => problem.into_response(),
        }
    }
}

/// An answer in `application/scim+json`, with its address on a creation.
pub(in crate::routes) struct Answer<T>(StatusCode, T, Option<String>);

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
pub(in crate::routes) struct Consumes;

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
impl crate::openapi::Extracts for Consumes {
    fn describe(operation: &mut crate::openapi::Operation, _: &mut crate::openapi::Generators) {
        operation.extension(
            "consumes",
            serde_json::json!([MEDIA_TYPE, "application/json"]),
        );
    }
}

#[derive(Debug)]
pub(in crate::routes) struct Negotiated;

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
pub(in crate::routes) struct PageQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<String>,
    count: Option<String>,
}

fn page_params(query: &PageQuery) -> Scimmed<(Option<i32>, Option<i32>)> {
    let start = query_param::integer("startIndex", query.start_index.as_deref())?;
    let count = query_param::integer("count", query.count.as_deref())?;
    Ok((start, count))
}

// --- Users ------------------------------------------------------------------------------------------

/// `GET /scim/v2/Users`: every account by username, or the one a filter names; a page of them with
/// `startIndex` or `count`.
pub(in crate::routes) async fn list_users(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Params(query): Params<PageQuery>,
) -> Scimmed<Answer<ListResponse<User>>> {
    let (start, count) = page_params(&query)?;
    let response = service::list_users(&state, query.filter.as_deref(), start, count).await?;
    Ok(Answer(StatusCode::OK, response, None))
}

/// `GET /scim/v2/Users/{id}`.
pub(in crate::routes) async fn get_user(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
) -> Scimmed<Answer<User>> {
    let id = query_param::path_id(&raw)?;
    Ok(Answer(
        StatusCode::OK,
        service::get_user(&state, id).await?,
        None,
    ))
}

/// `POST /scim/v2/Users`: an account the identity provider signs in, with no password anybody knows;
/// `Location` its address.
pub(in crate::routes) async fn create_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<User>> {
    let (id, created) = service::create_user(&state, &directory, &body).await?;
    Ok(Answer(
        StatusCode::CREATED,
        created,
        Some(format!("{USERS_PATH}/{id}")),
    ))
}

/// `PUT /scim/v2/Users/{id}`: the directory's whole description of the account.
pub(in crate::routes) async fn replace_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<User>> {
    let id = query_param::path_id(&raw)?;
    Ok(Answer(
        StatusCode::OK,
        service::replace_user(&state, &directory, id, &body).await?,
        None,
    ))
}

/// `PATCH /scim/v2/Users/{id}`: `active` and `displayName`. A deactivation closes the sessions and is
/// recorded; any other patch is not.
pub(in crate::routes) async fn patch_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<User>> {
    let id = query_param::path_id(&raw)?;
    Ok(Answer(
        StatusCode::OK,
        service::patch_user(&state, &directory, id, &body).await?,
        None,
    ))
}

/// `DELETE /scim/v2/Users/{id}`: idempotent, as RFC 7644 lets it be.
pub(in crate::routes) async fn delete_user(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
) -> Scimmed<StatusCode> {
    let id = query_param::path_id(&raw)?;
    service::delete_user(&state, &directory, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Groups -----------------------------------------------------------------------------------------

/// `GET /scim/v2/Groups`: every team by id, with its members; a page of them with `startIndex` or `count`.
pub(in crate::routes) async fn list_groups(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Params(query): Params<PageQuery>,
) -> Scimmed<Answer<ListResponse<Group>>> {
    let (start, count) = page_params(&query)?;
    Ok(Answer(
        StatusCode::OK,
        service::list_groups(&state, start, count).await?,
        None,
    ))
}

/// `GET /scim/v2/Groups/{id}`.
pub(in crate::routes) async fn get_group(
    State(state): State<AppState>,
    _directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
) -> Scimmed<Answer<Group>> {
    let id = query_param::path_id(&raw)?;
    Ok(Answer(
        StatusCode::OK,
        service::get_group(&state, id).await?,
        None,
    ))
}

/// `POST /scim/v2/Groups`: a team with its members, marked as SCIM's.
pub(in crate::routes) async fn create_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<Group>> {
    let group = service::create_group(&state, &directory, &body).await?;
    let location = format!("{GROUPS_PATH}/{}", group.id);
    Ok(Answer(StatusCode::CREATED, group, Some(location)))
}

/// `PUT /scim/v2/Groups/{id}`: the name when one is given, and the whole membership.
pub(in crate::routes) async fn replace_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<Group>> {
    let id = query_param::path_id(&raw)?;
    Ok(Answer(
        StatusCode::OK,
        service::replace_group(&state, &directory, id, &body).await?,
        None,
    ))
}

/// `PATCH /scim/v2/Groups/{id}`: renames, member additions, replacements and removals, in order, in one
/// transaction.
pub(in crate::routes) async fn patch_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Consumes,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
    RawBody(body): RawBody<DEFAULT_BODY_LIMIT>,
) -> Scimmed<Answer<Group>> {
    let id = query_param::path_id(&raw)?;
    Ok(Answer(
        StatusCode::OK,
        service::patch_group(&state, &directory, id, &body).await?,
        None,
    ))
}

/// `DELETE /scim/v2/Groups/{id}`: idempotent; a team already gone is a 204 with nothing recorded.
pub(in crate::routes) async fn delete_group(
    State(state): State<AppState>,
    directory: ScimClient,
    _: Negotiated,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = query_param::path_id(&raw)?;
    service::delete_group(&state, &directory, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
