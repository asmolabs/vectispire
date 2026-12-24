//! The exploration screens' routes — the component inventory (`/inventory`), two scans compared (`/sbom`),
//! what a package reaches (`/blast-radius`), the estate's API surface (`/attack-surface`) and its attack paths
//! (`/attack-paths`). Java's `InventoryController`, `SbomDiffController`, `BlastRadiusController`,
//! `ApiInventoryController` and `AttackPathController`.
//!
//! **Every answer names repositories, packages and versions — an inventory — so every read is narrowed to
//! the caller's visibility in the statement**, and a target named in the request that the caller does not
//! see is answered as absent: 404, never 403. **Reading is a reader's; destroying is not**: the global purge
//! is the security lead's.
//!
//! **A screen's routes**: camelCase JSON and parameters, `ListWindow` paging; the differences are written
//! in ARCHITECTURE.md.
//!
//! The reads and the refusals of a hidden target are `exploration_service`'s; every reader comes as
//! [`Scoped`], its visibility handed on.

use crate::auth::{AnyAccount, Caller, Scoped, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::exploration_service as service;
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vectispire_domain::api_inventory::GlobalAttackSurface;
use vectispire_domain::attack_paths::AttackPathGraph;
use vectispire_domain::blast_radius::{BlastRadiusReport, GraphQuery, TopImpactPackage};
use vectispire_domain::component_search::{
    ComponentQuery, InvalidSearch, InventorySummary, SearchParams, SearchResults, SearchTerm,
};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::sbom_diff::SbomDiff;

impl From<InvalidSearch> for ApiError {
    fn from(error: InvalidSearch) -> Self {
        Self::bad_request(error.to_string())
    }
}

// ------------------------------------------------------------------------------------------- inventory

/// `GET /api/v1/inventory/search?name=&version=`: where a component is shipped, within the caller's estate.
pub(in crate::routes) async fn search(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<SearchParams>,
) -> ApiResult<Json<SearchResults>> {
    let query = ComponentQuery::try_from(&params)?;
    Ok(Json(service::search(&state, &allowance, &query).await?))
}

/// `GET /api/v1/inventory/summary`: the inventory at a glance, off the newest completed scan of each target
/// the caller sees — the screen's opening, before anything is searched.
pub(in crate::routes) async fn summary(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
) -> ApiResult<Json<InventorySummary>> {
    Ok(Json(service::summary(&state, &allowance).await?))
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct VersionsParams {
    name: Option<String>,
}

/// `GET /api/v1/inventory/versions?name=`: the versions of a component the caller may see; none for a blank
/// name — the screen's second field asks before anything is typed.
pub(in crate::routes) async fn versions(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<VersionsParams>,
) -> ApiResult<Json<Vec<String>>> {
    let Some(name) = SearchTerm::optional(params.name.as_deref(), "name")? else {
        return Ok(Json(Vec::new()));
    };
    Ok(Json(service::versions(&state, &allowance, &name).await?))
}

// ------------------------------------------------------------------------------------------- SBOM diff

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct DiffParams {
    from_scan_id: Option<String>,
    to_scan_id: Option<String>,
}

/// `GET /api/v1/sbom/diff?fromScanId=&toScanId=`: **both ends refused** when hidden — checking one would let
/// a caller pair a scan they see with one they do not, and read the second through the difference.
pub(in crate::routes) async fn diff(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<DiffParams>,
) -> ApiResult<Json<SbomDiff>> {
    let required = |name, value: Option<&str>| {
        query_param::long(name, value)?
            .ok_or_else(|| ApiError::bad_request(format!("{name} is required.")))
    };
    let from = required("fromScanId", params.from_scan_id.as_deref())?;
    let to = required("toScanId", params.to_scan_id.as_deref())?;
    Ok(Json(service::diff(&state, &allowance, from, to).await?))
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct LatestParams {
    repository_id: Option<String>,
    container_id: Option<String>,
}

/// `GET /api/v1/sbom/diff/latest?repositoryId=|containerId=`: a target's two newest scans compared — one scan
/// with itself, which answers "nothing changed" rather than "no data". Both named are both checked, and the
/// repository compared; naming neither, or a target never scanned, is a 404.
pub(in crate::routes) async fn diff_latest(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<LatestParams>,
) -> ApiResult<Json<SbomDiff>> {
    let repository = query_param::long("repositoryId", params.repository_id.as_deref())?;
    let container = query_param::long("containerId", params.container_id.as_deref())?;
    Ok(Json(
        service::diff_latest(&state, &allowance, repository, container).await?,
    ))
}

// ---------------------------------------------------------------------------------------- blast radius

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct ExploreParams {
    q: Option<String>,
}

/// `GET /api/v1/blast-radius/explore?q=`: what a CVE or a package reaches, within the caller's estate.
pub(in crate::routes) async fn explore(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<ExploreParams>,
) -> ApiResult<Json<BlastRadiusReport>> {
    let query = GraphQuery::parse(params.q.as_deref())?;
    Ok(Json(service::explore(&state, &allowance, &query).await?))
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct TopParams {
    limit: Option<String>,
}

/// `GET /api/v1/blast-radius/top-impact?limit=`: the packages reaching the most, 10 unless asked, 1 to 500.
pub(in crate::routes) async fn top(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<TopParams>,
) -> ApiResult<Json<Vec<TopImpactPackage>>> {
    let limit = query_param::long("limit", params.limit.as_deref())?.unwrap_or(10);
    let window = ListWindow::new(limit, 0)?;
    Ok(Json(
        service::top(&state, &allowance, window.limit() as usize).await?,
    ))
}

// -------------------------------------------------------------------------------------- attack surface

/// `GET /api/v1/attack-surface`: the API surface of every repository the caller may see.
pub(in crate::routes) async fn attack_surface(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
) -> ApiResult<Json<GlobalAttackSurface>> {
    Ok(Json(service::attack_surface(&state, &allowance).await?))
}

/// `DELETE /api/v1/attack-surface`: every endpoint and contract of the platform purged — the security
/// lead's, the next scan whose discovery runs writing them again.
pub(in crate::routes) async fn clear_attack_surface(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
) -> ApiResult<StatusCode> {
    service::clear_attack_surface(&state, &crate::auth::Actor::from(&caller)).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------- attack paths

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct OverviewParams {
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /api/v1/attack-paths/overview?limit=&offset=`: every visible repository's graph, by id; the page is
/// cut by the statement from what the caller sees, before a graph is built.
pub(in crate::routes) async fn attack_paths_overview(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<OverviewParams>,
) -> ApiResult<Json<Vec<AttackPathGraph>>> {
    let window = ListWindow::requested(
        query_param::long("limit", params.limit.as_deref())?,
        query_param::long("offset", params.offset.as_deref())?,
    )?;
    Ok(Json(
        service::attack_paths_overview(&state, &allowance, window).await?,
    ))
}

/// `GET /api/v1/attack-paths/repositories/{id}`: one repository's graph — a route map for compromising it,
/// so a hidden repository reads as an absent one.
pub(in crate::routes) async fn attack_path(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<AttackPathGraph>> {
    let id = query_param::path_id(&id)?;
    Ok(Json(service::attack_path(&state, &allowance, id).await?))
}
