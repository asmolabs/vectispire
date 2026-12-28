//! The exploration screens' reads — what `routes::exploration` calls: the component inventory, two scans
//! compared, what a package reaches, the estate's API surface and its attack paths (Java's `InventoryService`,
//! `SbomDiffService`, `BlastRadiusService`, `ApiInventoryService`, `AttackPathService`).
//!
//! **Every answer names repositories, packages and versions — an inventory — so every read is narrowed to
//! the caller's visibility in the statement**, and a target named in the request that the caller does not
//! see is answered as absent: 404, never 403. Each function takes the [`Allowance`] the request was admitted
//! with; the one that does not is the security lead's purge, which names nothing.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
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
    ComponentQuery, InventorySummary, SearchResults, SearchTerm,
};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::sbom_diff::{self, SbomDiff, UnreadableSbom};
use vectispire_domain::target::{ScanTarget, redact_url};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{
    attack_paths, blast_radius, component_search, sbom_diff as diff_store, targets,
};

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

// ------------------------------------------------------------------------------------------- inventory

/// Where a component is shipped, within the caller's estate.
pub(crate) async fn search(
    state: &AppState,
    allowance: &Allowance,
    query: &ComponentQuery,
) -> ApiResult<SearchResults> {
    let rows = component_search::search(&state.db, query, &allowance.visibility).await?;
    let names = targets::names(&state.db).await?;
    Ok(SearchResults::of(rows, |repository, container| {
        names.of(repository, container)
    }))
}

/// The inventory at a glance, off the newest completed scan of each target the caller sees — the screen's
/// opening, before anything is searched.
pub(crate) async fn summary(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<InventorySummary> {
    let visible = &allowance.visibility;
    let targets = component_search::visible_targets(&state.db, visible).await?;
    let newest = vectispire_storage::exports::newest_completed(&state.db, &targets).await?;
    let scans: Vec<i64> = newest.values().map(|scan| scan.scan_id).collect();
    let listed = vectispire_storage::exports::components_of(&state.db, &scans).await?;
    let vulnerable = component_search::vulnerable_packages(&state.db, visible).await?;
    Ok(vectispire_domain::component_search::summarize(
        targets.len(),
        &newest,
        &listed,
        &vulnerable,
    ))
}

/// The versions of a component the caller may see.
pub(crate) async fn versions(
    state: &AppState,
    allowance: &Allowance,
    name: &SearchTerm,
) -> ApiResult<Vec<String>> {
    Ok(component_search::versions(&state.db, name, &allowance.visibility).await?)
}

// ------------------------------------------------------------------------------------------- SBOM diff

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

/// Two scans compared. **Both ends refused** when hidden — checking one would let a caller pair a scan they
/// see with one they do not, and read the second through the difference.
pub(crate) async fn diff(
    state: &AppState,
    allowance: &Allowance,
    from: i64,
    to: i64,
) -> ApiResult<SbomDiff> {
    let visible = &allowance.visibility;
    visible_scan(state, visible, from).await?;
    visible_scan(state, visible, to).await?;
    compared(state, from, to).await
}

/// A target's two newest scans compared — one scan with itself, which answers "nothing changed" rather than
/// "no data". Both named are both checked, and the repository compared; naming neither, or a target never
/// scanned, is a 404.
pub(crate) async fn diff_latest(
    state: &AppState,
    allowance: &Allowance,
    repository: Option<i64>,
    container: Option<i64>,
) -> ApiResult<SbomDiff> {
    let visible = &allowance.visibility;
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
    compared(state, from, to).await
}

// ---------------------------------------------------------------------------------------- blast radius

/// What a CVE or a package reaches, within the caller's estate.
pub(crate) async fn explore(
    state: &AppState,
    allowance: &Allowance,
    query: &GraphQuery,
) -> ApiResult<BlastRadiusReport> {
    let names = targets::names(&state.db).await?;
    let rows = blast_radius::rows(&state.db, query, &allowance.visibility, &names).await?;
    Ok(BlastRadiusReport::of(query, rows))
}

/// The packages reaching the most, at most `wanted`.
pub(crate) async fn top(
    state: &AppState,
    allowance: &Allowance,
    wanted: usize,
) -> ApiResult<Vec<TopImpactPackage>> {
    let impacts = blast_radius::impacts(&state.db, &allowance.visibility).await?;
    Ok(top_impact(impacts, wanted))
}

// -------------------------------------------------------------------------------------- attack surface

/// The API surface of every repository the caller may see.
pub(crate) async fn attack_surface(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<GlobalAttackSurface> {
    let repositories = attack_paths::repositories(&state.db, &allowance.visibility).await?;
    let ids: Vec<i64> = repositories.iter().map(|r| r.id).collect();
    let (mut endpoints, mut contracts) = attack_paths::inventories(&state.db, &ids).await?;
    Ok(GlobalAttackSurface::of(
        ids.into_iter()
            .map(|id| {
                (
                    id,
                    endpoints.remove(&id).unwrap_or_default(),
                    contracts.remove(&id).unwrap_or_default(),
                )
            })
            .collect(),
    ))
}

/// Every endpoint and contract of the platform purged — the security lead's, audited, the next scan whose
/// discovery runs writing them again.
pub(crate) async fn clear_attack_surface(
    state: &AppState,
    actor: &crate::auth::Actor,
) -> ApiResult<()> {
    attack_paths::clear_all(&state.db).await?;
    state
        .audit(actor.record(
            vectispire_domain::audit::AuditOperation::AttackSurfaceCleared,
            "all".to_owned(),
            "Discovered API attack surface cleared across the platform.",
        ))
        .await;
    Ok(())
}

// ---------------------------------------------------------------------------------------- attack paths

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

/// Every visible repository's graph, by id; the page is cut by the statement from what the caller sees,
/// before a graph is built.
pub(crate) async fn attack_paths_overview(
    state: &AppState,
    allowance: &Allowance,
    window: Option<ListWindow>,
) -> ApiResult<Vec<AttackPathGraph>> {
    let page = attack_paths::repositories_page(&state.db, &allowance.visibility, window).await?;
    graphs(state, page).await
}

/// One repository's graph — a route map for compromising it, so a hidden repository reads as an absent one.
pub(crate) async fn attack_path(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<AttackPathGraph> {
    allowance
        .visibility
        .require(ScanTarget::Repository(RepositoryId(id)))?;
    let repository = attack_paths::repository(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Target not found."))?;
    let mut drawn = graphs(state, vec![repository]).await?;
    drawn
        .pop()
        .ok_or_else(|| ApiError::not_found("Target not found."))
}
