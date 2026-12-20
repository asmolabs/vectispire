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

use crate::auth::{AnyAccount, Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vectispire_domain::api_inventory::GlobalAttackSurfaceExt;
use vectispire_domain::api_inventory::RepositoryApisExt;
use vectispire_domain::api_inventory::{GlobalAttackSurface, RepositoryApis};
use vectispire_domain::attack_paths::AttackPathGraph;
use vectispire_domain::attack_paths::AttackPathGraphExt;
use vectispire_domain::blast_radius::BlastRadiusReportExt;
use vectispire_domain::blast_radius::{
    BlastRadiusReport, GraphQuery, TopImpactPackage, top_impact,
};
use vectispire_domain::component_search::SearchResultsExt;
use vectispire_domain::component_search::{
    ComponentQuery, InvalidSearch, InventorySummary, SearchParams, SearchResults, SearchTerm,
};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::sbom_diff::{self, SbomDiff, UnreadableSbom};
use vectispire_domain::target::{ScanTarget, redact_url};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::{
    attack_paths, blast_radius, component_search, sbom_diff as diff_store, targets,
};

impl From<InvalidSearch> for ApiError {
    fn from(error: InvalidSearch) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// 409 `sbom-unreadable`: the comparison exists, the document it needs does not parse.
impl From<UnreadableSbom> for ApiError {
    fn from(error: UnreadableSbom) -> Self {
        Self {
            code: "sbom-unreadable".to_owned(),
            ..Self::new(
                StatusCode::CONFLICT,
                ProblemCode::Conflict,
                error.to_string(),
            )
        }
    }
}

async fn visibility<R: crate::auth::Requirement>(
    state: &AppState,
    caller: &Caller<R>,
) -> ApiResult<Visibility> {
    Ok(caller.allowance(state).await?.visibility)
}

// ------------------------------------------------------------------------------------------- inventory

/// `GET /api/v1/inventory/search?name=&version=`: where a component is shipped, within the caller's estate.
pub(in crate::routes) async fn search(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<SearchParams>,
) -> ApiResult<Json<SearchResults>> {
    let query = ComponentQuery::try_from(&params)?;
    let visible = visibility(&state, &caller).await?;
    let rows = component_search::search(&state.db, &query, &visible).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(SearchResults::of(rows, |repository, container| {
        names.of(repository, container)
    })))
}

/// `GET /api/v1/inventory/summary`: the inventory at a glance, off the newest completed scan of each target
/// the caller sees — the screen's opening, before anything is searched.
pub(in crate::routes) async fn summary(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<InventorySummary>> {
    let visible = visibility(&state, &caller).await?;
    let targets = component_search::visible_targets(&state.db, &visible).await?;
    let newest = vectispire_storage::exports::newest_completed(&state.db, &targets).await?;
    let scans: Vec<i64> = newest.values().map(|scan| scan.scan_id).collect();
    let listed = vectispire_storage::exports::components_of(&state.db, &scans).await?;
    let vulnerable = component_search::vulnerable_packages(&state.db, &visible).await?;
    Ok(Json(vectispire_domain::component_search::summarize(
        targets.len(),
        &newest,
        &listed,
        &vulnerable,
    )))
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
    caller: Caller<AnyAccount>,
    Params(params): Params<VersionsParams>,
) -> ApiResult<Json<Vec<String>>> {
    let Some(name) = SearchTerm::optional(params.name.as_deref(), "name")? else {
        return Ok(Json(Vec::new()));
    };
    let visible = visibility(&state, &caller).await?;
    Ok(Json(
        component_search::versions(&state.db, &name, &visible).await?,
    ))
}

// ------------------------------------------------------------------------------------------- SBOM diff

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct DiffParams {
    from_scan_id: Option<String>,
    to_scan_id: Option<String>,
}

const SCAN_NOT_FOUND: &str = "Scan not found.";

/// A scan the caller may see, or "Scan not found." for the absent and the hidden alike.
async fn visible_scan(state: &AppState, visible: &Visibility, id: i64) -> ApiResult<()> {
    match diff_store::target_of(&state.db, id).await? {
        Some(target) if visible.permits_row(target) => Ok(()),
        _ => Err(ApiError::not_found(SCAN_NOT_FOUND)),
    }
}

async fn compared(state: &AppState, from: i64, to: i64) -> ApiResult<SbomDiff> {
    let side = |id| diff_store::side(&state.db, id);
    let (Some(old), Some(new)) = (side(from).await?, side(to).await?) else {
        return Err(ApiError::not_found(SCAN_NOT_FOUND));
    };
    Ok(sbom_diff::compare(&old, &new)?)
}

/// `GET /api/v1/sbom/diff?fromScanId=&toScanId=`: **both ends refused** when hidden — checking one would let
/// a caller pair a scan they see with one they do not, and read the second through the difference.
pub(in crate::routes) async fn diff(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<DiffParams>,
) -> ApiResult<Json<SbomDiff>> {
    let required = |name, value: Option<&str>| {
        query_param::long(name, value)?
            .ok_or_else(|| ApiError::bad_request(format!("{name} is required.")))
    };
    let from = required("fromScanId", params.from_scan_id.as_deref())?;
    let to = required("toScanId", params.to_scan_id.as_deref())?;
    let visible = visibility(&state, &caller).await?;
    visible_scan(&state, &visible, from).await?;
    visible_scan(&state, &visible, to).await?;
    Ok(Json(compared(&state, from, to).await?))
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
    caller: Caller<AnyAccount>,
    Params(params): Params<LatestParams>,
) -> ApiResult<Json<SbomDiff>> {
    let repository = query_param::long("repositoryId", params.repository_id.as_deref())?;
    let container = query_param::long("containerId", params.container_id.as_deref())?;
    let visible = visibility(&state, &caller).await?;
    let repository = repository.map(|id| ScanTarget::Repository(RepositoryId(id)));
    let container = container.map(|id| ScanTarget::Container(ContainerId(id)));
    for target in repository.iter().chain(container.iter()) {
        visible.require(*target)?;
    }
    let target = repository
        .or(container)
        .ok_or_else(|| ApiError::not_found(SCAN_NOT_FOUND))?;
    let newest = diff_store::newest_two(&state.db, target).await?;
    let (from, to) = match newest.as_slice() {
        [to, from] => (*from, *to),
        [only] => (*only, *only),
        _ => return Err(ApiError::not_found(SCAN_NOT_FOUND)),
    };
    Ok(Json(compared(&state, from, to).await?))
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
    caller: Caller<AnyAccount>,
    Params(params): Params<ExploreParams>,
) -> ApiResult<Json<BlastRadiusReport>> {
    let query = GraphQuery::parse(params.q.as_deref())?;
    let visible = visibility(&state, &caller).await?;
    let names = targets::names(&state.db).await?;
    let rows = blast_radius::rows(&state.db, &query, &visible, &names).await?;
    Ok(Json(BlastRadiusReport::of(&query, rows)))
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct TopParams {
    limit: Option<String>,
}

/// `GET /api/v1/blast-radius/top-impact?limit=`: the packages reaching the most, 10 unless asked, 1 to 500.
pub(in crate::routes) async fn top(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<TopParams>,
) -> ApiResult<Json<Vec<TopImpactPackage>>> {
    let limit = query_param::long("limit", params.limit.as_deref())?.unwrap_or(10);
    let window = ListWindow::new(limit, 0)?;
    let visible = visibility(&state, &caller).await?;
    let impacts = blast_radius::impacts(&state.db, &visible).await?;
    Ok(Json(top_impact(impacts, window.limit() as usize)))
}

// -------------------------------------------------------------------------------------- attack surface

/// `GET /api/v1/attack-surface`: the API surface of every repository the caller may see.
pub(in crate::routes) async fn attack_surface(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<GlobalAttackSurface>> {
    let visible = visibility(&state, &caller).await?;
    let repositories = attack_paths::repositories(&state.db, &visible).await?;
    let ids: Vec<i64> = repositories.iter().map(|r| r.id).collect();
    let (mut endpoints, mut contracts) = attack_paths::inventories(&state.db, &ids).await?;
    Ok(Json(GlobalAttackSurface::of(
        ids.into_iter()
            .map(|id| {
                (
                    id,
                    endpoints.remove(&id).unwrap_or_default(),
                    contracts.remove(&id).unwrap_or_default(),
                )
            })
            .collect(),
    )))
}

/// `DELETE /api/v1/attack-surface`: every endpoint and contract of the platform purged — the security
/// lead's, the next scan whose discovery runs writing them again.
pub(in crate::routes) async fn clear_attack_surface(
    State(state): State<AppState>,
    _caller: Caller<SecurityLead>,
) -> ApiResult<StatusCode> {
    attack_paths::clear_all(&state.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------- attack paths

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct OverviewParams {
    limit: Option<String>,
    offset: Option<String>,
}

async fn graphs(
    state: &AppState,
    repositories: Vec<attack_paths::Repository>,
) -> ApiResult<Vec<AttackPathGraph>> {
    let ids: Vec<i64> = repositories.iter().map(|r| r.id).collect();
    let (mut endpoints, mut contracts) = attack_paths::inventories(&state.db, &ids).await?;
    let mut issues = attack_paths::open_issues(&state.db, &ids).await?;
    Ok(repositories
        .into_iter()
        .map(|repository| {
            let apis = RepositoryApis::of(
                repository.id,
                &endpoints.remove(&repository.id).unwrap_or_default(),
                contracts.remove(&repository.id).unwrap_or_default(),
            );
            let name = repository
                .name
                .clone()
                .unwrap_or_else(|| redact_url(&repository.url).into_owned());
            AttackPathGraph::of(
                repository.id,
                name,
                &apis.endpoints,
                issues.remove(&repository.id).unwrap_or_default(),
            )
        })
        .collect())
}

/// `GET /api/v1/attack-paths/overview?limit=&offset=`: every visible repository's graph, by id; the page is
/// cut by the statement from what the caller sees, before a graph is built.
pub(in crate::routes) async fn attack_paths_overview(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<OverviewParams>,
) -> ApiResult<Json<Vec<AttackPathGraph>>> {
    let window = ListWindow::requested(
        query_param::long("limit", params.limit.as_deref())?,
        query_param::long("offset", params.offset.as_deref())?,
    )?;
    let visible = visibility(&state, &caller).await?;
    let page = attack_paths::repositories_page(&state.db, &visible, window).await?;
    Ok(Json(graphs(&state, page).await?))
}

/// `GET /api/v1/attack-paths/repositories/{id}`: one repository's graph — a route map for compromising it,
/// so a hidden repository reads as an absent one.
pub(in crate::routes) async fn attack_path(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<AttackPathGraph>> {
    let id = query_param::path_id(&id)?;
    visibility(&state, &caller)
        .await?
        .require(ScanTarget::Repository(RepositoryId(id)))?;
    let repository = attack_paths::repository(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Target not found."))?;
    let mut drawn = graphs(&state, vec![repository]).await?;
    drawn
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::not_found("Target not found."))
}
