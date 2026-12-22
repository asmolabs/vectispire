//! A project's reports and their documents' standing — Java's `ProjectReportsController`,
//! `ReportDocumentsController`, `ReportRunService` and `ReportDocumentStatusService` (decisions 0035 §2–§4,
//! 0042). Screen routes, session only.
//!
//! **A request queues a run** for the control plane's executor ([`crate::reports`]), refused before anything
//! is queued for a plugin not switched on (404, the same words for one not registered), disabled, without an
//! approved manifest, an installation without a container endpoint (409 `report-executor-unavailable`, as a
//! Java installation whose built-in worker is switched off), and a run of the same plugin for the project
//! already pending or running. Read back with what came of it; a produced run's package is downloaded as
//! stored: an attachment, `nosniff`, `Content-Security-Policy: sandbox`, and `Vectispire-Document-Status`
//! saying whether the installation still stands by it. The guard, the reads, the queueing and the audit
//! entries are `project_reports_service`'s.

use crate::auth::{Actor, AnyAccount, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::project_reports_service as service;
use crate::routes::accounts::{ListQuery, path_id};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::report_runs::{self as runs, DocumentStatus, RunView, Standing};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(in crate::routes) struct ReportRequest {
    plugin_id: Option<String>,
}

/// `POST /api/v1/projects/{id}/reports`: the project, the role, the plugin's name, the executor — then queued,
/// 202 with the run, pending. Audited `REPORT_REQUESTED`.
pub(in crate::routes) async fn request(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    headers: HeaderMap,
    Body(body): Body<ReportRequest>,
) -> ApiResult<crate::openapi::Accepted<RunView>> {
    let project = path_id(&raw, "project")?;
    // The requester's locale as a run keeps it: nothing past a BCP 47 tag's usual length.
    let locale = vectispire_domain::project_export::locale(
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    )
    .filter(|l| l.len() <= 35);
    Ok(crate::openapi::Accepted(
        service::request(
            &state,
            &Actor::from(&caller),
            &allowance,
            project,
            body.plugin_id,
            locale.as_deref(),
        )
        .await?,
    ))
}

/// `GET /api/v1/projects/{id}/reports`: newest first, the latest 200 — or one window of them.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RunView>>> {
    let project = path_id(&raw, "project")?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(
        service::list(&state, &allowance, project, window).await?,
    ))
}

fn run_id(raw: &str) -> ApiResult<i64> {
    path_id(raw, "report run")
}

/// `GET /api/v1/projects/{id}/reports/{run}`.
pub(in crate::routes) async fn read(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path((raw, raw_run)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<Json<RunView>> {
    let project = path_id(&raw, "project")?;
    let run_id = run_id(&raw_run)?;
    Ok(Json(
        service::read(&state, &allowance, project, run_id).await?,
    ))
}

/// `GET /api/v1/projects/{id}/reports/{run}/document`: a produced run's package as stored — to save, never
/// to render. Audited `REPORT_DOWNLOADED`; the governor's download, whom the export is refused to, signals
/// `VECTI-SEC-032` as well.
pub(in crate::routes) async fn document(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, raw_run)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<Response> {
    let project = path_id(&raw, "project")?;
    let run_id = run_id(&raw_run)?;
    let package =
        service::document(&state, &Actor::from(&caller), &allowance, project, run_id).await?;
    let file_name = format!("report-{run_id}-{}.zip", package.plugin_id);
    let mut response = (StatusCode::OK, package.content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    headers.insert(
        "vectispire-document-status",
        HeaderValue::from_static(if package.withdrawn {
            Standing::Withdrawn.wire_name()
        } else {
            Standing::Upheld.wire_name()
        }),
    );
    // A plugin id is `[a-z0-9-]`, checked at registration: nothing in the name can split the header.
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{file_name}\"; filename*=UTF-8''{file_name}"
    )) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// `GET /api/v1/report-documents/{sha256}`: whether this installation still stands by a document — only
/// productions of projects the caller sees whole, and whose runs carried nothing it does not see, are shown;
/// anything else answers `unknown`, alike.
pub(in crate::routes) async fn status(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<String>,
) -> ApiResult<Json<DocumentStatus>> {
    let digest = runs::document_digest(&raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(service::status(&state, &allowance, digest).await?))
}
