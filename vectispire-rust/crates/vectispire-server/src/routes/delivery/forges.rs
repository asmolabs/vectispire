//! `/api/v1/forge-connections/**` — forge connections, their discoveries, the selection and the import (decision
//! 0037; Java's `ForgeConnectionsController`, `ForgeDiscoveriesController` and `ForgeImportsController`).
//! **Screen routes**, administrators only and sessions only: a connection reveals the name of every repository
//! an organisation holds, and an import creates targets. camelCase, `ListWindow`, Java's sentences, Java's audit
//! entries and SIEM signals.
//!
//! Each handler extracts its path, query and body, delegates to [`crate::forges::service`], and maps the
//! outcome to an HTTP status and JSON body.

use crate::auth::{Administrator, Caller};
use crate::error::ApiResult;
use crate::extract::{Body, ListParams, Params};
use crate::forges::service;
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vectispire_domain::forges::discovery::{ForgeDiscoveryView, RepositoryPage};
use vectispire_domain::forges::selection::{
    ForgeCandidatePage, ForgeImportPreview, ForgeImportResult, ForgeSelection, ImportRequest,
    SelectionChange, SelectionFilter, SelectionFilters,
};
use vectispire_domain::forges::{
    ForgeConnectionChange, ForgeConnectionRequest, ForgeConnectionView, ForgeTokenReplacement,
};
use vectispire_domain::paging::ListWindow;

/// `GET /api/v1/forge-connections`: by name, all or one page — never a token.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ForgeConnectionView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, window).await?))
}

/// `GET /api/v1/forge-connections/{id}`.
pub(in crate::routes) async fn get_one(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
) -> ApiResult<Json<ForgeConnectionView>> {
    Ok(Json(service::get_one(&state, &id).await?))
}

/// `POST /api/v1/forge-connections`: the token probed against the forge before anything is kept.
pub(in crate::routes) async fn create(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<ForgeConnectionRequest>,
) -> ApiResult<(StatusCode, Json<ForgeConnectionView>)> {
    Ok((
        StatusCode::CREATED,
        Json(service::create(&state, &caller, body).await?),
    ))
}

/// `PUT /api/v1/forge-connections/{id}/token`: rotation in place, the new token probed as at creation.
pub(in crate::routes) async fn replace_token(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
    Body(body): Body<ForgeTokenReplacement>,
) -> ApiResult<Json<ForgeConnectionView>> {
    Ok(Json(
        service::replace_token(&state, &caller, &id, body).await?,
    ))
}

/// `PATCH /api/v1/forge-connections/{id}`: renamed, or presented otherwise — which probes the stored token
/// again first. Saving re-seals a token still sealed under a previous key.
pub(in crate::routes) async fn update(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
    Body(body): Body<ForgeConnectionChange>,
) -> ApiResult<Json<ForgeConnectionView>> {
    Ok(Json(service::update(&state, &caller, &id, body).await?))
}

/// `DELETE /api/v1/forge-connections/{id}`: no target goes with it.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    service::remove(&state, &caller, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------------- discoveries

/// `POST /api/v1/forge-connections/{id}/discoveries`: queued, answered at once — 202 with the run to poll.
pub(in crate::routes) async fn request_discovery(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
) -> ApiResult<(StatusCode, Json<ForgeDiscoveryView>)> {
    Ok((
        StatusCode::ACCEPTED,
        Json(service::request_discovery(&state, &caller, &id).await?),
    ))
}

/// `GET /api/v1/forge-connections/{id}/discoveries`: newest first, the latest fifty unless a page is asked.
pub(in crate::routes) async fn discoveries(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<ForgeDiscoveryView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::discoveries(&state, &id, window).await?))
}

/// `GET /api/v1/forge-connections/{id}/discoveries/{discoveryId}`: what a screen polls.
pub(in crate::routes) async fn discovery(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(segment::Uuid, segment::Id)>,
) -> ApiResult<Json<ForgeDiscoveryView>> {
    Ok(Json(service::discovery(&state, &id, &discovery).await?))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct RepositoriesQuery {
    change: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// `GET …/discoveries/{discoveryId}/repositories`: listed, new, changed or gone, by full path. Gone is a
/// completed run's word only — an empty list would say that nothing went.
pub(in crate::routes) async fn repositories(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(segment::Uuid, segment::Id)>,
    Params(query): Params<RepositoriesQuery>,
) -> ApiResult<Json<RepositoryPage>> {
    let window = ListWindow::with_default(query.limit, query.offset, 100)?;
    Ok(Json(
        service::repositories(&state, &id, &discovery, query.change.as_deref(), window).await?,
    ))
}

// -------------------------------------------------------------------------------- selection, import

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct CandidatesQuery {
    archived: Option<String>,
    forks: Option<String>,
    inactive_days: Option<i32>,
    language: Option<String>,
    visibility: Option<String>,
    namespace: Option<String>,
    path: Option<String>,
    personal: Option<String>,
    present: Option<String>,
    /// Tracked branch names, repeated or comma-separated: repositories having any one of them.
    #[schemars(with = "Option<Vec<String>>")]
    branches: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

impl crate::extract::ListedParams for CandidatesQuery {
    const LISTS: &'static [&'static str] = &["branches"];
}

/// `GET …/discoveries/{discoveryId}/selection`: a page of the table the filters match.
pub(in crate::routes) async fn candidates(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(segment::Uuid, segment::Id)>,
    ListParams(query): ListParams<CandidatesQuery>,
) -> ApiResult<Json<ForgeCandidatePage>> {
    let filter = SelectionFilter::parse(
        &SelectionFilters {
            archived: query.archived,
            forks: query.forks,
            inactive_days: query.inactive_days,
            language: query.language,
            visibility: query.visibility,
            namespace: query.namespace,
            path: query.path,
            personal: query.personal,
            present: query.present,
            branches: query
                .branches
                .map(|listed| listed.split(',').map(str::to_owned).collect()),
        },
        &state.work.tracked_branches,
    )?;
    let window = ListWindow::with_default(query.limit, query.offset, 100)?;
    Ok(Json(
        service::candidates(&state, &id, &discovery, &filter, window).await?,
    ))
}

/// `POST …/discoveries/{discoveryId}/selection`: the selection after one operation; nothing is written.
pub(in crate::routes) async fn select(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path((id, discovery)): Path<(segment::Uuid, segment::Id)>,
    Body(body): Body<SelectionChange>,
) -> ApiResult<Json<ForgeSelection>> {
    Ok(Json(service::select(&state, &id, &discovery, &body).await?))
}

/// `POST /api/v1/forge-connections/{id}/imports/preview`: what the import would do, nothing written.
pub(in crate::routes) async fn preview(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
    Body(body): Body<ImportRequest>,
) -> ApiResult<Json<ForgeImportPreview>> {
    Ok(Json(service::preview(&state, &id, &body).await?))
}

/// `POST /api/v1/forge-connections/{id}/imports`: the selected repositories created as targets in one
/// transaction — everything or nothing — planned again inside it, so replaying an import creates nothing.
pub(in crate::routes) async fn import(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(id): Path<segment::Uuid>,
    Body(body): Body<ImportRequest>,
) -> ApiResult<Json<ForgeImportResult>> {
    Ok(Json(service::import(&state, &caller, &id, &body).await?))
}
