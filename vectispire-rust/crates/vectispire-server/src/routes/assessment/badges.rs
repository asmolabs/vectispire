//! The published security badge — `ScorecardController.getPublishedBadge`, `badgeState`, `publishBadge`
//! and `revokeBadge`, with `ScorecardBadgeService`.
//!
//! `GET /api/v1/scorecards/badges/{token}.svg` is **an external contract, anonymous by necessity**: a
//! README's image is fetched by a browser with no session. It is named by a token and not by the
//! repository's id — walking the ids returned every repository's grade to anyone — and an unknown token
//! and a revoked one are the same 404, since telling them apart would say a repository once had a badge.
//! Its bytes, headers and status are Java's.
//!
//! The three routes under `/repositories/{id}/badge` are the screen's: publishing says that the
//! repository's posture may be read by anyone holding the link, so it is a decision a person with the
//! repository in sight makes — audited once per decision, not once per click.

use crate::auth::{AnyAccount, Caller, Writer};
use crate::error::{ApiError, ApiResult};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::license_policy;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::scorecard::BadgeStateExt;
use vectispire_domain::scorecard::{self, BadgeState, Counts, SecurityGrade};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::scorecard as store;

/// `GET /api/v1/scorecards/badges/{token}.svg`.
pub(in crate::routes) async fn published(
    State(state): State<AppState>,
    Path(file): Path<String>,
) -> ApiResult<Response> {
    // Spring's `{token}.svg`: a segment that does not end so is no route of this controller's.
    let Some(token) = file.strip_suffix(".svg") else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            ProblemCode::NoSuchRoute,
            "No such route.",
        ));
    };
    let Some(repository) = store::repository_with_badge(&state.db, token).await? else {
        return Err(ApiError::not_found("No badge under this token."));
    };
    let svg = scorecard::badge(grade(&state, repository).await?);
    let mut response = (StatusCode::OK, svg).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=300, public"),
    );
    // Embedded in a README on another origin, which the same-origin resource policy every other answer
    // carries would block: the one response meant to leave Vectispire's own pages.
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    Ok(response)
}

/// The repository's grade, its own card's: `None` when the repository vanished between the token's
/// lookup and now. The published token is the reader's whole allowance — the one repository it names.
async fn grade(state: &AppState, repository: i64) -> ApiResult<Option<SecurityGrade>> {
    if store::badge_token(&state.db, repository).await?.is_none() {
        return Ok(None);
    }
    if !store::has_completed_scan(&state.db, repository).await? {
        // No data, whatever is open: decided before any score exists.
        return Ok(Some(SecurityGrade::NoData));
    }
    let rows = store::grading_rows(&state.db, repository).await?;
    let read = store::licence_rows(&state.db, repository).await?;
    let (licences, unreadable) =
        license_policy::licences(&read.scans, &read.components, &read.findings);
    for sbom in unreadable {
        tracing::warn!(
            scan = sbom.scan_id,
            "SBOM unreadable, its licences are missing from the inventory"
        );
    }
    let policy = store::license_policy(&state.db).await?;
    let counts = Counts::of(&rows, license_policy::violations(&policy, &licences));
    Ok(Some(scorecard::repository_grade(true, counts)))
}

/// `GET /api/v1/scorecards/repositories/{id}/badge`.
pub(in crate::routes) async fn state_of(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<BadgeState>> {
    let id = visible(&state, &caller, &id).await?;
    Ok(Json(BadgeState::of(token_of(&state, id).await?)))
}

/// `POST /api/v1/scorecards/repositories/{id}/badge`: publishes, or answers the badge already
/// published — the same token, so a README already carrying it keeps working. Rotation is a revoke
/// and a publish, two deliberate acts.
pub(in crate::routes) async fn publish(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<BadgeState>> {
    let id = visible(&state, &caller, &id).await?;
    if let Some(token) = token_of(&state, id).await? {
        return Ok(Json(BadgeState::of(Some(token))));
    }
    let raw = vectispire_crypto::random_bytes(32).map_err(|e| ApiError::internal(&e))?;
    let token = URL_SAFE_NO_PAD.encode(raw);
    if store::set_badge_token(&state.db, id, Some(&token)).await? {
        state
            .audit(caller.record(
                AuditOperation::BadgePublished,
                format!("repository:{id}:badge"),
                format!(
                    "Security badge published for repository {id}: its grade is now readable by anyone holding the badge URL."
                ),
            ))
            .await;
        return Ok(Json(BadgeState::of(Some(token))));
    }
    // Somebody published first, or the repository went: the badge as it stands.
    Ok(Json(BadgeState::of(token_of(&state, id).await?)))
}

/// `DELETE /api/v1/scorecards/repositories/{id}/badge`: every README carrying the old URL answers 404.
pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<BadgeState>> {
    let id = visible(&state, &caller, &id).await?;
    token_of(&state, id).await?;
    if store::set_badge_token(&state.db, id, None).await? {
        state
            .audit(caller.record(
                AuditOperation::BadgePublished,
                format!("repository:{id}:badge"),
                format!("Security badge revoked for repository {id}."),
            ))
            .await;
    }
    Ok(Json(BadgeState::of(None)))
}

/// The allowance first, then the row: a hidden repository is refused as a hidden target before
/// anything is read, so no lookup tells it from one the reader may see.
async fn visible<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
    id: &str,
) -> ApiResult<i64> {
    let id = query_param::path_id(id)?;
    caller
        .allowance(state)
        .await?
        .visibility
        .require(ScanTarget::Repository(RepositoryId(id)))?;
    Ok(id)
}

/// The published token, the repository refused as absent when it does not exist.
async fn token_of(state: &AppState, id: i64) -> ApiResult<Option<String>> {
    store::badge_token(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Repository not found."))
}
