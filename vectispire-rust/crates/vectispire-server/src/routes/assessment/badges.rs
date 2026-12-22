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
//!
//! The token's lookup, the grade, the badge's writes and their audit entries are `badges_service`'s.

use crate::auth::{Actor, AnyAccount, Scoped, Writer};
use crate::badges_service as service;
use crate::error::{ApiError, ApiResult};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::scorecard::{self, BadgeState};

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
    let svg = scorecard::badge(service::published(&state, token).await?);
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

/// `GET /api/v1/scorecards/repositories/{id}/badge`.
pub(in crate::routes) async fn state_of(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<BadgeState>> {
    let id = query_param::path_id(&id)?;
    Ok(Json(service::state_of(&state, &allowance, id).await?))
}

/// `POST /api/v1/scorecards/repositories/{id}/badge`: publishes, or answers the badge already
/// published — the same token, so a README already carrying it keeps working. Rotation is a revoke
/// and a publish, two deliberate acts.
pub(in crate::routes) async fn publish(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<BadgeState>> {
    let id = query_param::path_id(&id)?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::publish(&state, &actor, &allowance, id).await?,
    ))
}

/// `DELETE /api/v1/scorecards/repositories/{id}/badge`: every README carrying the old URL answers 404.
pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<BadgeState>> {
    let id = query_param::path_id(&id)?;
    let actor = Actor::from(&caller);
    Ok(Json(service::revoke(&state, &actor, &allowance, id).await?))
}
