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
//! saying whether the installation still stands by it.

use crate::auth::{AnyAccount, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::routes::accounts::{ListQuery, path_id};
use crate::routes::report_plugins::require_whole_project;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::project_export::{GOVERNOR_REFUSED, may_export};
use vectispire_domain::report_runs::RunViewExt;
use vectispire_domain::report_runs::{
    self as runs, DocumentStatus, Production, RequestRefused, RunState, RunView, Standing,
};
use vectispire_domain::siem::SecurityEventType;
use vectispire_storage::report_runs as store;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(in crate::routes) struct ReportRequest {
    plugin_id: Option<String>,
}

/// `POST /api/v1/projects/{id}/reports`: the project, the role, the plugin's name, the executor — then queued,
/// 202 with the run, pending. Audited `REPORT_REQUESTED`.
pub(in crate::routes) async fn request(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
    headers: HeaderMap,
    Body(body): Body<ReportRequest>,
) -> ApiResult<crate::openapi::Accepted<RunView>> {
    let project = path_id(&raw, "project")?;
    let allowance = caller.allowance(&state).await?;
    let project_name = require_whole_project(&state, &allowance, project).await?;
    if !may_export(caller.account.role) {
        return Err(ApiError::forbidden(GOVERNOR_REFUSED));
    }
    let Some(plugin) = body
        .plugin_id
        .filter(|p| !p.chars().all(vectispire_kernel::text::is_java_whitespace))
    else {
        return Err(ApiError::bad_request(
            "A report request names the report plugin to render it with (pluginId).",
        ));
    };
    if !state.work.reports.has_executor() {
        return Err(RequestRefused::ExecutorUnavailable.into());
    }
    // The requester's locale as a run keeps it: nothing past a BCP 47 tag's usual length.
    let locale = vectispire_domain::project_export::locale(
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    )
    .filter(|l| l.len() <= 35);
    let asked = store::NewRun {
        project_id: project,
        project_name: &project_name,
        plugin_id: &plugin,
        // At the precision the column keeps: the 202 states it, the provenance reads it back from the row.
        requested_at: state.clock.now().truncated_to_micros(),
        requested_by: &caller.account.username,
        requested_by_id: caller.account.id,
        requester_locale: locale.as_deref(),
    };
    let run = match store::request(&state.db, &asked).await? {
        store::Requested::Queued(run) => run,
        store::Requested::NotSwitchedOn => {
            return Err(RequestRefused::NotSwitchedOn { plugin, project }.into());
        }
        store::Requested::Disabled => return Err(RequestRefused::Disabled(plugin).into()),
        store::Requested::NotApproved => return Err(RequestRefused::NotApproved(plugin).into()),
        store::Requested::InProgress => {
            return Err(RequestRefused::InProgress { plugin, project }.into());
        }
    };
    state
        .audit(caller.record(
            AuditOperation::ReportRequested,
            run.id.to_string(),
            runs::requested_description(&plugin, &project_name, project, run.id),
        ))
        .await;
    Ok(crate::openapi::Accepted(RunView::of(&run, None)))
}

impl From<RequestRefused> for ApiError {
    fn from(refused: RequestRefused) -> Self {
        match refused.code() {
            None => Self::not_found(refused.to_string()),
            Some(code) => {
                let mut error = Self::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    refused.to_string(),
                );
                code.clone_into(&mut error.code);
                error
            }
        }
    }
}

/// `GET /api/v1/projects/{id}/reports`: newest first, the latest 200 — or one window of them.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RunView>>> {
    let project = path_id(&raw, "project")?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let allowance = caller.allowance(&state).await?;
    require_whole_project(&state, &allowance, project).await?;
    let page = store::runs(&state.db, project, window).await?;
    let digests: Vec<String> = page
        .iter()
        .filter_map(|r| r.manifest_digest.clone())
        .collect();
    let withdrawn = store::withdrawals(&state.db, &digests).await?;
    Ok(Json(
        page.iter()
            .map(|run| {
                RunView::of(
                    run,
                    run.manifest_digest.as_ref().and_then(|d| withdrawn.get(d)),
                )
            })
            .collect(),
    ))
}

fn run_id(raw: &str) -> ApiResult<i64> {
    path_id(raw, "report run")
}

/// `GET /api/v1/projects/{id}/reports/{run}`.
pub(in crate::routes) async fn read(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path((raw, raw_run)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<Json<RunView>> {
    let project = path_id(&raw, "project")?;
    let run_id = run_id(&raw_run)?;
    let allowance = caller.allowance(&state).await?;
    require_whole_project(&state, &allowance, project).await?;
    let run = store::run(&state.db, project, run_id)
        .await?
        .ok_or_else(|| ApiError::not_found(runs::no_run(run_id)))?;
    let withdrawn = store::withdrawals(&state.db, run.manifest_digest.as_slice()).await?;
    Ok(Json(RunView::of(
        &run,
        run.manifest_digest.as_ref().and_then(|d| withdrawn.get(d)),
    )))
}

/// `GET /api/v1/projects/{id}/reports/{run}/document`: a produced run's package as stored — to save, never
/// to render. Audited `REPORT_DOWNLOADED`; the governor's download, whom the export is refused to, signals
/// `VECTI-SEC-032` as well.
pub(in crate::routes) async fn document(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path((raw, raw_run)): Path<(segment::Id, segment::Id)>,
) -> ApiResult<Response> {
    let project = path_id(&raw, "project")?;
    let run_id = run_id(&raw_run)?;
    let allowance = caller.allowance(&state).await?;
    require_whole_project(&state, &allowance, project).await?;
    let run = store::run(&state.db, project, run_id)
        .await?
        .filter(|run| {
            runs::targets_seen_by(run.export_targets.as_deref(), &allowance.visibility, false)
        })
        .ok_or_else(|| ApiError::not_found(runs::no_run(run_id)))?;
    let run_state = RunState::from_wire(&run.state)
        .ok_or_else(|| ApiError::internal(&format!("Run {run_id} is in an unknown state.")))?;
    if run_state != RunState::Produced {
        return Err(ApiError::not_found(runs::no_document(run_id, run_state)));
    }
    let (content, package_sha256) = store::document(&state.db, run_id)
        .await?
        .ok_or_else(|| ApiError::not_found(runs::purged(&run)))?;
    let withdrawal = store::withdrawals(&state.db, run.manifest_digest.as_slice())
        .await?
        .into_values()
        .next();
    let project_name = run.project_name.as_deref().unwrap_or("null");
    let output = run.output_sha256.as_deref().unwrap_or("null");
    let record = if may_export(caller.account.role) {
        caller.record(
            AuditOperation::ReportDownloaded,
            run_id.to_string(),
            format!(
                "Report downloaded, run {run_id}: output {output}, package {package_sha256}; report plugin \"{}\", project \"{project_name}\" ({project}){}",
                run.plugin_id,
                withdrawal.as_ref().map_or_else(
                    || ".".to_owned(),
                    |w| format!(
                        "; served as withdrawn, its manifest withdrawn at {}.",
                        w.withdrawn_at.map_or_else(|| "null".to_owned(), |at| at.java_string())
                    )
                )
            ),
        )
    } else {
        caller
            .record(
                AuditOperation::ReportDownloaded,
                run_id.to_string(),
                format!(
                    "Governor's report download, export.json SHA-256 {}: run {run_id}, package {package_sha256}{}; project {project} \"{project_name}\", report plugin \"{}\".",
                    run.export_sha256.as_deref().unwrap_or("null"),
                    if withdrawal.is_some() { ", served as withdrawn" } else { "" },
                    run.plugin_id
                ),
            )
            .signalling(SecurityEventType::ProjectExported)
    };
    state.audit(record).await;
    let file_name = format!("report-{run_id}-{}.zip", run.plugin_id);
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
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    headers.insert(
        "vectispire-document-status",
        HeaderValue::from_static(if withdrawal.is_some() {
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
    caller: Caller<AnyAccount>,
    Path(raw): Path<String>,
) -> ApiResult<Json<DocumentStatus>> {
    let digest = runs::document_digest(&raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let allowance = caller.allowance(&state).await?;
    let produced = store::produced_with_digest(&state.db, &digest).await?;
    let mut seen_whole: std::collections::BTreeMap<i64, bool> = std::collections::BTreeMap::new();
    let mut visible = Vec::new();
    for run in produced {
        let whole = match seen_whole.get(&run.project_id) {
            Some(known) => *known,
            None => {
                // Hidden is not seen; a failure to read is a failure, never "not seen".
                let known = match require_whole_project(&state, &allowance, run.project_id).await {
                    Ok(_) => true,
                    Err(hidden) if hidden.status == StatusCode::NOT_FOUND => false,
                    Err(failure) => return Err(failure),
                };
                seen_whole.insert(run.project_id, known);
                known
            }
        };
        if whole
            && runs::targets_seen_by(run.export_targets.as_deref(), &allowance.visibility, false)
        {
            visible.push(run);
        }
    }
    let digests: Vec<String> = visible
        .iter()
        .filter_map(|r| r.manifest_digest.clone())
        .collect();
    let withdrawn = store::withdrawals(&state.db, &digests).await?;
    let mut productions = Vec::with_capacity(visible.len());
    for run in &visible {
        productions.push(Production::of(
            run,
            &digest,
            store::document_kept(&state.db, run.id).await?,
            run.manifest_digest.as_ref().and_then(|d| withdrawn.get(d)),
        ));
    }
    Ok(Json(DocumentStatus::of(digest, productions)))
}
