//! `/api/v1/scans` — the history, one scan's detail, its SBOM, its provenance and its signed evidence —
//! and a repository's or an image's latest SBOM. **CI/CD contracts**: Java's paging (`limit` brought within 1–200, an
//! `offset` on a page boundary), names and sentences.
//!
//! **The detail is the scan's findings, not the target's backlog**: an issue seen three scans ago and
//! still open belongs to the backlog; a scan reports what it observed that day.

use crate::auth::{AnyAccount, Caller, ExportScope, ReadScope};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::segment;
use crate::signing::Store;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::project_export::may_export;
use vectispire_domain::query_param;
use vectispire_domain::scan_evidence::EvidenceTool;
use vectispire_domain::scan_evidence_bundle::ToolProvenanceExt;
use vectispire_domain::scan_evidence_bundle::{
    self as bundle, ScanFacts, ScanProvenance, ToolProvenance,
};
use vectispire_domain::scan_history::{ScanHistoryFilter, ScanHistoryParams};
use vectispire_domain::scan_view::LatestSbomExt;
use vectispire_domain::scan_view::ScanDetailExt;
use vectispire_domain::scan_view::ScanSummaryExt;
use vectispire_domain::scan_view::{
    LATEST_SBOM_WINDOW, LatestSbom, ScanDetail, ScanRecord, ScanSummary,
};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::{api_inventory, scan_evidence, scans, targets};

/// The history's ceiling: a larger `limit` is brought within, as it always was.
const MAX_HISTORY: i32 = 200;
/// The one sentence a refused scan gets, absent or hidden: ids are sequential, and two wordings
/// would let a restricted reader enumerate every scan of the deployment.
const SCAN_NOT_FOUND: &str = "Scan not found.";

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
    let order = match query
        .sort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => scans::ScanOrder::default(),
        Some(raw) => scans::ScanOrder::parse(raw).ok_or_else(|| {
            ApiError::bad_request(format!(
                "Unknown sort \"{raw}\". Expected one of: {}, each with a leading - to reverse it.",
                scans::ScanSort::ALL
                    .map(scans::ScanSort::wire_name)
                    .join(", ")
            ))
        })?,
    };
    let narrowing = ScanHistoryFilter::parse(&ScanHistoryParams {
        status: query.status.as_deref(),
        branch: query.branch.as_deref(),
        from: query.from.as_deref(),
        to: query.to.as_deref(),
        new_issues: query_param::boolean("new_issues", query.new_issues.as_deref())?,
    })
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let visible = caller.allowance(&state).await?.visibility;
    let page = scans::history(
        &state.db, &visible, repository, container, &narrowing, window, order,
    )
    .await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(
        page.iter()
            .map(|scan| ScanSummary::of(scan, &names))
            .collect(),
    ))
}

/// The scan, or the same 404 whether it is absent or hidden.
async fn visible_scan(state: &AppState, visible: &Visibility, id: i64) -> ApiResult<ScanRecord> {
    scans::find(&state.db, vectispire_kernel::ids::ScanId(id))
        .await?
        .filter(|scan| visible.permits_row(scan.target()))
        .ok_or_else(|| ApiError::not_found(SCAN_NOT_FOUND))
}

/// `GET /api/v1/scans/{id}`: the scan, its most severe five hundred findings and how many it had.
pub(in crate::routes) async fn detail(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<ScanDetail>> {
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    let scan = visible_scan(&state, &visible, id).await?;
    let (findings, total) = scans::findings(&state.db, vectispire_kernel::ids::ScanId(id)).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(ScanDetail::of(&scan, &names, findings, total)))
}

/// `GET /api/v1/scans/{id}/sbom`: the SBOM exactly as the cataloguer wrote it — Syft's JSON, byte for
/// byte, as an attachment. 404 when the scan produced none: an empty document would claim it
/// inventoried nothing.
pub(in crate::routes) async fn sbom(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    visible_scan(&state, &visible, id).await?;
    let document = scans::sbom(&state.db, vectispire_kernel::ids::ScanId(id))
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
pub(in crate::routes) async fn latest_sbom(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<LatestSbom>> {
    let repository = RepositoryId(query_param::path_id(&id)?);
    let visible = caller.allowance(&state).await?.visibility;
    visible.require(ScanTarget::Repository(repository))?;
    if !api_inventory::repository_exists(&state.db, repository).await? {
        return Err(ApiError::not_found("Target not found."));
    }
    let window = ListWindow::new(LATEST_SBOM_WINDOW, 0)?;
    let history = scans::history(
        &state.db,
        &visible,
        Some(repository.0),
        None,
        &ScanHistoryFilter::default(),
        window,
        scans::ScanOrder::default(),
    )
    .await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(LatestSbom::of(&history, &names)))
}

/// `GET /api/v1/containers/{id}/sbom/latest`: an image's latest SBOM — the repositories' rule
/// ([`latest_sbom`]) over the image's fifty newest scans. The screen read the image's scans, then their details
/// one by one, five at most, because a scan's summary does not say whether it carries one.
///
/// Every refusal is the same 404: a hidden image, an absent one — and one with no completed scan carrying an
/// SBOM in the window, since there is then nothing to name. A visible image's answer always has `scan`.
pub(in crate::routes) async fn container_latest_sbom(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<LatestSbom>> {
    let container = ContainerId(query_param::path_id(&id)?);
    let visible = caller.allowance(&state).await?.visibility;
    visible.require(ScanTarget::Container(container))?;
    let window = ListWindow::new(LATEST_SBOM_WINDOW, 0)?;
    // An absent image has no scans: the history is empty and the answer is the 404 below, no lookup needed.
    let history = scans::history(
        &state.db,
        &visible,
        None,
        Some(container.0),
        &ScanHistoryFilter::default(),
        window,
        scans::ScanOrder::default(),
    )
    .await?;
    let names = targets::names(&state.db).await?;
    let answer = LatestSbom::of(&history, &names);
    if answer.scan.is_none() {
        return Err(ApiError::not_found("This image has no SBOM."));
    }
    Ok(Json(answer))
}

/// What a scan's provenance says: `t_scan`'s side and each record, the target named as the history names it.
fn provenance_of(
    scan: &ScanRecord,
    names: &vectispire_domain::target_names::TargetNames,
    read: &scan_evidence::Read,
) -> ScanProvenance {
    ScanProvenance {
        scan_id: scan.id,
        target_kind: if scan.repo_id.is_some() {
            "repository"
        } else {
            "container"
        }
        .to_owned(),
        target_id: scan.repo_id.or(scan.container_id),
        target_name: names.of(scan.repo_id, scan.container_id),
        branch: scan.branch.clone(),
        scanned_commit: read.examined.scanned_commit.clone(),
        image_digest: read.examined.scanned_image_digest.clone(),
        reported: read.examined.evidence_reported,
        tools: read.records.iter().map(ToolProvenance::of).collect(),
    }
}

/// The scan's evidence as stored, or the same 404 as an absent scan — the row was deleted between the two reads.
async fn evidence_read(
    state: &AppState,
    id: i64,
    with_outputs: bool,
) -> ApiResult<scan_evidence::Read> {
    scan_evidence::read(&state.db, id, with_outputs)
        .await?
        .ok_or_else(|| ApiError::not_found(SCAN_NOT_FOUND))
}

/// `GET /api/v1/scans/{id}/provenance`: how the scan was made (decision 0049 §4) — the commit or the image
/// digest, each scanner's image, version, times, exit code, details and whether its output is kept. No output,
/// no signature: anybody who sees the scan reads it, since it carries nothing its findings' reader does not
/// already rely on. `reported: false` with no tools is a scan whose executor recorded nothing, not one where
/// nothing ran.
pub(in crate::routes) async fn provenance(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Json<ScanProvenance>> {
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    let scan = visible_scan(&state, &visible, id).await?;
    let read = evidence_read(&state, id, false).await?;
    let names = targets::names(&state.db).await?;
    Ok(Json(provenance_of(&scan, &names, &read)))
}

/// The governor's refusal, in Java's words: a role is no secret, and it comes after the scan's 404.
const EVIDENCE_REFUSED: &str = "A scan's evidence is taken by a write account or an auditor; the platform governor's role acts on nothing a project holds.";

/// `GET /api/v1/scans/{id}/evidence`: the scan's signed evidence bundle (decision 0049 §4) — `evidence.json`,
/// its detached signature by the platform's key as the project export signs, the SBOM and every kept output,
/// `VERIFY.txt`. **The scan first, then the role**: absent and hidden answer the same 404, and only then is
/// the governor refused 403 — so that the refusal says nothing of whether the scan exists. Audited
/// `SCAN_EVIDENCE_EXPORTED` (VECTI-SEC-041) once the zip exists.
///
/// The outputs travel as they are stored: each gzip member's deflate stream becomes its zip entry, never
/// inflated here — the request holds the compressed bytes, bounded by the cap when they were stored, and no
/// temporary file (ARCHITECTURE.md, "Differences with Java").
pub(in crate::routes) async fn evidence(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ExportScope>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Response> {
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    let scan = visible_scan(&state, &visible, id).await?;
    if !may_export(caller.account.role) {
        return Err(ApiError::forbidden(EVIDENCE_REFUSED));
    }
    let read = evidence_read(&state, id, true).await?;
    let names = targets::names(&state.db).await?;
    let provenance = provenance_of(&scan, &names, &read);
    // Checked before anything is signed: a stored output that no longer matches its digest would have the
    // signature vouch for a file it does not describe.
    let parts = bundle::parts(read.sbom.as_deref(), &read.records)
        .map_err(|tampered| ApiError::internal(&tampered))?;
    let status = scan.status.to_string();
    let facts = ScanFacts {
        status: &status,
        created_at: scan.created_at,
        sub_path: scan.sub_path.as_deref(),
    };
    // One key for the manifest's `signing_key_id` and its signature: a rotation between two lookups would have
    // the manifest name a key that did not sign it.
    let key = state
        .documents
        .signing
        .material(Store::from(&state))
        .await?;
    let key_id = key.key_id();
    let manifest = bundle::manifest(
        &provenance,
        facts,
        &read.records,
        &parts,
        state.clock.now(),
        crate::checklist_document::PRODUCT_VERSION,
        &key_id,
    )
    .map_err(|e| ApiError::internal(&e))?;
    let signature = key.sign(&manifest);
    let sha256 = sha256_hex(&manifest);
    let carried = if parts.is_empty() {
        "none".to_owned()
    } else {
        parts
            .iter()
            .map(|part| part.path.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let content = tokio::task::spawn_blocking(move || bundle::zip(&manifest, &signature, parts))
        .await
        .map_err(|e| ApiError::internal(&e))?;
    // The digest first: the SIEM event carries the description bounded, and a long target name must not push out
    // the one value a SOC matches the file it later finds against.
    state
        .audit(caller.record(
            AuditOperation::ScanEvidenceExported,
            id.to_string(),
            format!(
                "Scan evidence downloaded, evidence.json SHA-256 {sha256}: scan {id} of {} \"{}\", {}, files {}, signed with key {key_id}.",
                provenance.target_kind,
                provenance.target_name,
                if provenance.reported {
                    format!("{} scanner run(s)", provenance.tools.len())
                } else {
                    "no evidence reported".to_owned()
                },
                carried
            ),
        ))
        .await;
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
/// **Visibility first, then role, then the record**: an absent or hidden scan answers `404 Scan not found.`,
/// the platform governor answers `403` after the scan is proven visible, and an absent scanner step or an
/// unkept output answers `404` naming why — never an empty body (decision 0007). Audited
/// `SCAN_EVIDENCE_EXPORTED`.
pub(in crate::routes) async fn tool_evidence(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ExportScope>,
    Path((id, tool_name)): Path<(segment::Id, String)>,
) -> ApiResult<Response> {
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    let scan = visible_scan(&state, &visible, id).await?;
    if !may_export(caller.account.role) {
        return Err(ApiError::forbidden(EVIDENCE_REFUSED));
    }
    let tool = EvidenceTool::from_wire(&tool_name)
        .ok_or_else(|| ApiError::not_found("No evidence for that scanner."))?;
    let read = scan_evidence::read_tool(&state.db, id, tool)
        .await?
        .ok_or_else(|| ApiError::not_found(SCAN_NOT_FOUND))?;
    let (bytes, sha256) = match read {
        scan_evidence::ToolRead::Sbom(Some(sbom)) => {
            let bytes = sbom.into_bytes();
            let sha256 = sha256_hex(&bytes);
            (bytes, sha256)
        }
        scan_evidence::ToolRead::Sbom(None) => {
            return Err(ApiError::not_found("This scan produced no SBOM."));
        }
        scan_evidence::ToolRead::Tool {
            reported: false, ..
        } => {
            return Err(ApiError::not_found(
                "The executor that ran this scan reported no evidence.",
            ));
        }
        scan_evidence::ToolRead::Tool {
            reported: true,
            record: None,
        } => {
            return Err(ApiError::not_found(
                "This scan recorded no run for that scanner.",
            ));
        }
        scan_evidence::ToolRead::Tool {
            record: Some(record),
            ..
        } => {
            let record = *record;
            let absent_reason = record.raw_absent_reason.clone();
            let recorded_sha256 = record.raw_sha256.clone();
            let bytes =
                tokio::task::spawn_blocking(move || bundle::inflate_record(&record))
                    .await
                    .map_err(|e| ApiError::internal(&e))?
                    .map_err(|tampered| ApiError::internal(&tampered))?
                    .ok_or_else(|| {
                        ApiError::not_found(absent_reason.unwrap_or_else(|| {
                            "No raw output is kept for this scanner.".to_owned()
                        }))
                    })?;
            let sha256 = recorded_sha256.unwrap_or_else(|| sha256_hex(&bytes));
            (bytes, sha256)
        }
    };
    let names = targets::names(&state.db).await?;
    let target_kind = if scan.repo_id.is_some() {
        "repository"
    } else {
        "container"
    };
    let target_name = names.of(scan.repo_id, scan.container_id);
    let file_name = format!("vectispire-scan-{id}-{}", tool.file_name());
    state
        .audit(caller.record(
            AuditOperation::ScanEvidenceExported,
            id.to_string(),
            format!(
                "Raw scanner output downloaded, SHA-256 {sha256}: scan {id} of {target_kind} \"{target_name}\", scanner {}, file {file_name}.",
                tool.wire_name(),
            ),
        ))
        .await;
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
