//! `/api/v1/scans` — the history, one scan's detail, its SBOM, its provenance and its signed evidence —
//! and a repository's or an image's latest SBOM. **CI/CD contracts**: Java's paging (`limit` brought within 1–200, an
//! `offset` on a page boundary), names and sentences.
//!
//! **The detail is the scan's findings, not the target's backlog**: an issue seen three scans ago and
//! still open belongs to the backlog; a scan reports what it observed that day.
//!
//! The reads, the evidence's signing and its audit entries are `scans_service`'s.

use crate::auth::{Actor, AnyAccount, ExportScope, ReadScope, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::scans_service::{self as service, HistoryAsked};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::scan_evidence_bundle::{self as bundle, ScanProvenance};
use vectispire_domain::scan_history::{ScanHistoryFilter, ScanHistoryParams, ScanOrder};
use vectispire_domain::scan_view::{LatestSbom, ScanDetail, ScanSummary};
use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// The history's ceiling: a larger `limit` is brought within, as it always was.
const MAX_HISTORY: i32 = 200;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct HistoryQuery {
    repo_id: Option<String>,
    container_id: Option<String>,
    limit: Option<String>,
    offset: Option<String>,
    /// `created` (the default, `-created`: newest first), `status`, `duration`, `findings` or `new_issues`, a
    /// leading `-` for descending.
    sort: Option<String>,
    /// Statuses separated by commas — `pending`, `scanning`, `completed`, `failed`.
    status: Option<String>,
    /// The branch scanned, compared exactly.
    branch: Option<String>,
    /// The first day of the period, `YYYY-MM-DD` in UTC, included.
    from: Option<String>,
    /// The last day of the period, `YYYY-MM-DD` in UTC, included.
    to: Option<String>,
    /// `true`: only the scans that opened at least one issue.
    new_issues: Option<String>,
}

/// `GET /api/v1/scans`: newest first unless sorted otherwise, among the targets the caller sees.
pub(in crate::routes) async fn history(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Params(query): Params<HistoryQuery>,
) -> ApiResult<Json<Vec<ScanSummary>>> {
    let repository = query_param::long("repo_id", query.repo_id.as_deref())?;
    let container = query_param::long("container_id", query.container_id.as_deref())?;
    let limit = query_param::int("limit", query.limit.as_deref(), 50)?.clamp(1, MAX_HISTORY);
    let offset = query_param::integer("offset", query.offset.as_deref())?.unwrap_or(0);
    // The limit is clamped rather than refused — clients past it have always been answered — and only
    // the offset is held to the page rule.
    let window = ListWindow::new(i64::from(limit), i64::from(offset))?;
    let order = ScanOrder::asked(query.sort.as_deref())
        .map_err(|unknown| ApiError::bad_request(unknown.to_string()))?;
    let narrowing = ScanHistoryFilter::parse(&ScanHistoryParams {
        status: query.status.as_deref(),
        branch: query.branch.as_deref(),
        from: query.from.as_deref(),
        to: query.to.as_deref(),
        new_issues: query_param::boolean("new_issues", query.new_issues.as_deref())?,
    })
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let asked = HistoryAsked {
        repository,
        container,
        narrowing,
        window,
        order,
    };
    Ok(Json(service::history(&state, &allowance, &asked).await?))
}

/// `GET /api/v1/scans/{id}`: the scan, its most severe five hundred findings and how many it had.
pub(in crate::routes) async fn detail(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<ScanDetail>> {
    let id = query_param::path_id(&id)?;
    Ok(Json(service::detail(&state, &allowance, id).await?))
}

/// `GET /api/v1/scans/{id}/sbom`: the SBOM exactly as the cataloguer wrote it — Syft's JSON, byte for
/// byte, as an attachment. 404 when the scan produced none: an empty document would claim it
/// inventoried nothing.
pub(in crate::routes) async fn sbom(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = query_param::path_id(&id)?;
    let document = service::sbom(&state, &allowance, id).await?;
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
pub(in crate::routes) async fn latest_sbom(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<LatestSbom>> {
    let repository = RepositoryId(query_param::path_id(&id)?);
    Ok(Json(
        service::latest_sbom(&state, &allowance, repository).await?,
    ))
}

/// `GET /api/v1/containers/{id}/sbom/latest`: an image's latest SBOM — the repositories' rule
/// ([`latest_sbom`]) over the image's fifty newest scans. The screen read the image's scans, then their details
/// one by one, five at most, because a scan's summary does not say whether it carries one.
///
/// Every refusal is the same 404: a hidden image, an absent one — and one with no completed scan carrying an
/// SBOM in the window, since there is then nothing to name. A visible image's answer always has `scan`.
pub(in crate::routes) async fn container_latest_sbom(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<LatestSbom>> {
    let container = ContainerId(query_param::path_id(&id)?);
    Ok(Json(
        service::container_latest_sbom(&state, &allowance, container).await?,
    ))
}

/// `GET /api/v1/scans/{id}/provenance`: how the scan was made (decision 0049 §4) — the commit or the image
/// digest, each scanner's image, version, times, exit code, details and whether its output is kept. No output,
/// no signature: anybody who sees the scan reads it, since it carries nothing its findings' reader does not
/// already rely on. `reported: false` with no tools is a scan whose executor recorded nothing, not one where
/// nothing ran.
pub(in crate::routes) async fn provenance(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<ScanProvenance>> {
    let id = query_param::path_id(&id)?;
    Ok(Json(service::provenance(&state, &allowance, id).await?))
}

/// `GET /api/v1/scans/{id}/evidence`: the scan's signed evidence bundle (decision 0049 §4) — `evidence.json`,
/// its detached signature by the platform's key as the project export signs, the SBOM and every kept output,
/// `VERIFY.txt`. **The scan first, then the role** (`scans_service::evidence`): absent and hidden answer the
/// same 404, and only then is the governor refused 403 — so that the refusal says nothing of whether the scan
/// exists. Audited `SCAN_EVIDENCE_EXPORTED` (VECTI-SEC-041) once the zip exists.
pub(in crate::routes) async fn evidence(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount, ExportScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = query_param::path_id(&id)?;
    let content = service::evidence(&state, &Actor::from(&caller), &allowance, id).await?;
    let file_name = bundle::file_name(id);
    let mut response = (StatusCode::OK, content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // `ContentDisposition.attachment().filename(name, UTF_8)` as Spring 7 writes it for an ASCII name.
    let disposition = HeaderValue::from_str(&format!(
        "attachment; filename=\"{file_name}\"; filename*=UTF-8''{file_name}"
    ))
    .map_err(|e| ApiError::internal(&e))?;
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    Ok(response)
}

/// `GET /api/v1/scans/{id}/evidence/{tool}`: one scanner's kept raw output from a scan (decision 0049 §2),
/// decompressed and verified against its recorded SHA-256 and size before serving.
///
/// **Visibility first, then role, then the record** (`scans_service::tool_evidence`): an absent or hidden
/// scan answers `404 Scan not found.`, the platform governor answers `403` after the scan is proven visible,
/// and an absent scanner step or an unkept output answers `404` naming why — never an empty body (decision
/// 0007). Audited `SCAN_EVIDENCE_EXPORTED`.
pub(in crate::routes) async fn tool_evidence(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount, ExportScope>,
    Path((id, tool_name)): Path<(segment::Id, String)>,
) -> ApiResult<Response> {
    let id = query_param::path_id(&id)?;
    let (bytes, file_name) =
        service::tool_evidence(&state, &Actor::from(&caller), &allowance, id, &tool_name).await?;
    let disposition = HeaderValue::from_str(&format!(
        "attachment; filename=\"{file_name}\"; filename*=UTF-8''{file_name}"
    ))
    .map_err(|e| ApiError::internal(&e))?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    )
        .into_response())
}
