//! `/api/v1/teams` — the teams' administration screen, administrators only. **A screen's routes**:
//! camelCase, `ListWindow` paging; the rules, the refusals and the audit sentences are Java's
//! (`TeamAdministrationService`, `TeamRules`). A team's grants are read by the visibility with the
//! account's own, unioned.
//!
//! Each handler parses the path's id and delegates to [`crate::teams_service`]. **The body and the window go
//! as they came**: the service looks for the team first, so a team that does not exist is a 404 whatever
//! was sent with it.

use crate::auth::{Actor, Administrator, Caller, Scoped};
use crate::error::ApiResult;
use crate::extract::{Body, Params};
use crate::routes::accounts::{ListQuery, path_id};
use crate::segment;
use crate::state::AppState;
use crate::teams_service as service;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::grants::{GrantRequest, TargetGrant};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::team::{TeamRequest, TeamSummary, WebhookRequest};

/// `GET /api/v1/teams`: by name whatever its casing, all of them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TeamSummary>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `POST /api/v1/teams`.
pub(in crate::routes) async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<TeamRequest>,
) -> ApiResult<(StatusCode, Json<TeamSummary>)> {
    let created = service::create(&state, &Actor::from(&caller), &body).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `PATCH /api/v1/teams/{id}`: either member may be left out, which leaves it as it is.
pub(in crate::routes) async fn change(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<TeamRequest>,
) -> ApiResult<Json<TeamSummary>> {
    let id = path_id(&raw, "team")?;
    Ok(Json(
        service::change(&state, &Actor::from(&caller), id, &body).await?,
    ))
}

/// `DELETE /api/v1/teams/{id}`: every member loses, at once, everything the team owned — the entry names
/// the counts, since "deleted team Backend" and "deleted Backend, 11 people, 40 repositories" are not the
/// same sentence to whoever reads the log afterwards.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let id = path_id(&raw, "team")?;
    service::remove(&state, &Actor::from(&caller), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/teams/{id}/members`: the members' account ids, ascending, all of them or one page.
pub(in crate::routes) async fn members(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<i64>>> {
    let id = path_id(&raw, "team")?;
    Ok(Json(
        service::members(&state, id, query.limit, query.offset).await?,
    ))
}

/// `PUT /api/v1/teams/{id}/members`: wholesale. An id that is no account is refused rather than
/// skipped: a screen sending one is out of date, and dropping it silently makes the result differ from
/// what was sent without anybody being told.
pub(in crate::routes) async fn replace_members(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<Vec<Option<i64>>>,
) -> ApiResult<Json<Vec<i64>>> {
    let id = path_id(&raw, "team")?;
    Ok(Json(
        service::replace_members(&state, &Actor::from(&caller), id, &body).await?,
    ))
}

/// `GET /api/v1/teams/{id}/targets`: what the team owns, each named — a project grant included.
pub(in crate::routes) async fn grants(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let id = path_id(&raw, "team")?;
    Ok(Json(
        service::grants(&state, id, query.limit, query.offset).await?,
    ))
}

/// `PUT /api/v1/teams/{id}/targets`: wholesale, each new grant checked against what exists and what
/// the granter sees.
pub(in crate::routes) async fn replace_grants(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<Vec<Option<GrantRequest>>>,
) -> ApiResult<Json<Vec<TargetGrant>>> {
    let id = path_id(&raw, "team")?;
    Ok(Json(
        service::replace_grants(&state, &Actor::from(&caller), &allowance, id, &body).await?,
    ))
}

/// `PUT /api/v1/teams/{id}/webhook`: sets or clears the team's own notification channel; empty falls
/// back to the global webhook. Checked against the outbound guard as it is typed, and refused (409
/// `integration-disabled`) while the governor has switched `notification.webhook` off — the service's
/// rules, in Java's order.
pub(in crate::routes) async fn set_webhook(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Id>,
    Body(body): Body<WebhookRequest>,
) -> ApiResult<Json<TeamSummary>> {
    let id = path_id(&raw, "team")?;
    Ok(Json(
        service::set_webhook(&state, &Actor::from(&caller), id, &body).await?,
    ))
}
