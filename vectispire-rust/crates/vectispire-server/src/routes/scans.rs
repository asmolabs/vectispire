//! `/api/v1/scans` — the history, one scan's detail and its SBOM — and a repository's latest SBOM. **CI/CD contracts**: Java's paging
//! (`limit` brought within 1–200, an `offset` on a page boundary), names and sentences.
//!
//! **The detail is the scan's findings, not the target's backlog**: an issue seen three scans ago and
//! still open belongs to the backlog; a scan reports what it observed that day.

use crate::auth::{AnyAccount, Caller, ReadScope};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::scan_view::{
    LATEST_SBOM_WINDOW, LatestSbom, ScanDetail, ScanRecord, ScanSummary,
};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::{api_inventory, scans, targets};

/// The history's ceiling: a larger `limit` is brought within, as it always was.
const MAX_HISTORY: i32 = 200;
/// The one sentence a refused scan gets, absent or hidden: ids are sequential, and two wordings
/// would let a restricted reader enumerate every scan of the deployment.
const SCAN_NOT_FOUND: &str = "Scan not found.";

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct HistoryQuery {
    repo_id: Option<String>,
    container_id: Option<String>,
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /api/v1/scans`: newest first, among the targets the caller sees.
pub async fn history(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<ScanSummary>>> {
    let repository = query_param::long("repo_id", query.repo_id.as_deref())?;
    let container = query_param::long("container_id", query.container_id.as_deref())?;
    let limit = query_param::int("limit", query.limit.as_deref(), 50)?.clamp(1, MAX_HISTORY);
    let offset = query_param::integer("offset", query.offset.as_deref())?.unwrap_or(0);
    // The limit is clamped rather than refused — clients past it have always been answered — and only
    // the offset is held to the page rule.
    let window = ListWindow::new(i64::from(limit), i64::from(offset))?;
    let visible = caller.allowance(&state).await?.visibility;
    let page = scans::history(&state.db, &visible, repository, container, window).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(
        page.iter()
            .map(|scan| ScanSummary::of(scan, &names))
            .collect(),
    ))
}

/// The scan, or the same 404 whether it is absent or hidden.
async fn visible_scan(state: &AppState, visible: &Visibility, id: i64) -> ApiResult<ScanRecord> {
    scans::find(&state.db, id)
        .await?
        .filter(|scan| visible.permits_row(scan.target()))
        .ok_or_else(|| ApiError::not_found(SCAN_NOT_FOUND))
}

/// `GET /api/v1/scans/{id}`: the scan, its most severe five hundred findings and how many it had.
pub async fn detail(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<String>,
) -> ApiResult<Json<ScanDetail>> {
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    let scan = visible_scan(&state, &visible, id).await?;
    let (findings, total) = scans::findings(&state.db, id).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(ScanDetail::of(&scan, &names, findings, total)))
}

/// `GET /api/v1/scans/{id}/sbom`: the SBOM exactly as the cataloguer wrote it — Syft's JSON, byte for
/// byte, as an attachment. 404 when the scan produced none: an empty document would claim it
/// inventoried nothing.
pub async fn sbom(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    visible_scan(&state, &visible, id).await?;
    let document = scans::sbom(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("This scan produced no SBOM."))?;
    let disposition = HeaderValue::from_str(&format!(
        "attachment; filename=\"vectispire-scan-{id}.sbom.json\""
    ))
    .map_err(|e| ApiError::internal(&e))?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        document,
    )
        .into_response())
}

/// `GET /api/v1/repositories/{id}/sbom/latest`: the scan a repository's latest SBOM comes from — the newest
/// completed scan carrying one among the fifty newest, the CLI's window — or why there is none, in one
/// answer. Java had no such route: its screen listed the scans, then read their details one by one, five at
/// most. The documents stay on the scan's routes; this names the scan.
///
/// A hidden repository and an absent one are the same 404: a refusal must not confirm the target exists.
/// A repository without an SBOM is a 200 saying so — it exists, and the caller sees it.
pub async fn latest_sbom(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<String>,
) -> ApiResult<Json<LatestSbom>> {
    let repository = RepositoryId(query_param::path_id(&id)?);
    let visible = caller.allowance(&state).await?.visibility;
    visible.require(ScanTarget::Repository(repository))?;
    if !api_inventory::repository_exists(&state.db, repository).await? {
        return Err(ApiError::not_found("Target not found."));
    }
    let window = ListWindow::new(LATEST_SBOM_WINDOW, 0)?;
    let history = scans::history(&state.db, &visible, Some(repository.0), None, window).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(LatestSbom::of(&history, &names)))
}
