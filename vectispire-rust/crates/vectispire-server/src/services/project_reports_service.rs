//! A project's reports and their documents' standing — what `routes::project_reports` calls (Java's
//! `ReportRunService` and `ReportDocumentStatusService`; decisions 0035 §2–§4, 0042).
//!
//! **A request queues a run** for the control plane's executor ([`crate::reports`]), refused before anything
//! is queued — in this order: a project not seen whole (404), a role the export is refused to (403), no
//! plugin named (400), an installation without a container endpoint (409 `report-executor-unavailable`, as a
//! Java installation whose built-in worker is switched off), then, in the storage's one transaction, a plugin
//! not switched on (404, the same words for one not registered), disabled, without an approved manifest, and
//! a run of the same plugin for the project already pending or running.
//!
//! **The whole project, or nothing**: every function starts with [`require_whole_project`], with the allowance
//! the request was admitted with.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::project_scope::require_whole_project;
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::project_export::{GOVERNOR_REFUSED, may_export};
use vectispire_domain::report_runs::RunViewExt;
use vectispire_domain::report_runs::{
    self as runs, DocumentStatus, Production, RequestRefused, RunState, RunView,
};
use vectispire_domain::siem::SecurityEventType;
use vectispire_storage::report_runs as store;
use vectispire_storage::visibility::Allowance;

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

/// A run queued, pending, for `plugin_id` — the project, the role, the plugin's name, the executor, then the
/// storage's refusals. Audited `REPORT_REQUESTED`. `locale`: the requester's, as the run keeps it.
pub(crate) async fn request(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project: i64,
    plugin_id: Option<String>,
    locale: Option<&str>,
) -> ApiResult<RunView> {
    let project_name = require_whole_project(state, allowance, project).await?;
    if !may_export(actor.role) {
        return Err(ApiError::forbidden(GOVERNOR_REFUSED));
    }
    let Some(plugin) =
        plugin_id.filter(|p| !p.chars().all(vectispire_kernel::text::is_java_whitespace))
    else {
        return Err(ApiError::bad_request(
            "A report request names the report plugin to render it with (pluginId).",
        ));
    };
    if !state.work.reports.has_executor() {
        return Err(RequestRefused::ExecutorUnavailable.into());
    }
    let asked = store::NewRun {
        project_id: project,
        project_name: &project_name,
        plugin_id: &plugin,
        // At the precision the column keeps: the 202 states it, the provenance reads it back from the row.
        requested_at: state.clock.now().truncated_to_micros(),
        requested_by: &actor.username,
        requested_by_id: actor.id,
        requester_locale: locale,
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
        .audit(actor.record(
            AuditOperation::ReportRequested,
            run.id.to_string(),
            runs::requested_description(&plugin, &project_name, project, run.id),
        ))
        .await;
    Ok(RunView::of(&run, None))
}

/// The project's runs, newest first, the latest 200 — or one window of them.
pub(crate) async fn list(
    state: &AppState,
    allowance: &Allowance,
    project: i64,
    window: Option<ListWindow>,
) -> ApiResult<Vec<RunView>> {
    require_whole_project(state, allowance, project).await?;
    let page = store::runs(&state.db, project, window).await?;
    let digests: Vec<String> = page
        .iter()
        .filter_map(|r| r.manifest_digest.clone())
        .collect();
    let withdrawn = store::withdrawals(&state.db, &digests).await?;
    Ok(page
        .iter()
        .map(|run| {
            RunView::of(
                run,
                run.manifest_digest.as_ref().and_then(|d| withdrawn.get(d)),
            )
        })
        .collect())
}

/// One run, with whether its manifest was withdrawn since.
pub(crate) async fn read(
    state: &AppState,
    allowance: &Allowance,
    project: i64,
    run_id: i64,
) -> ApiResult<RunView> {
    require_whole_project(state, allowance, project).await?;
    let run = store::run(&state.db, project, run_id)
        .await?
        .ok_or_else(|| ApiError::not_found(runs::no_run(run_id)))?;
    let withdrawn = store::withdrawals(&state.db, run.manifest_digest.as_slice()).await?;
    Ok(RunView::of(
        &run,
        run.manifest_digest.as_ref().and_then(|d| withdrawn.get(d)),
    ))
}

/// A produced run's package as stored, and what its download is served with.
#[derive(Debug)]
pub(crate) struct Package {
    pub content: Vec<u8>,
    pub plugin_id: String,
    /// Whether the manifest it was produced under was withdrawn since: served all the same, and said so.
    pub withdrawn: bool,
}

/// A produced run's package — to save, never to render. Audited `REPORT_DOWNLOADED`; the governor's download,
/// whom the export is refused to, signals `VECTI-SEC-032` as well.
pub(crate) async fn document(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project: i64,
    run_id: i64,
) -> ApiResult<Package> {
    require_whole_project(state, allowance, project).await?;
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
    let record = if may_export(actor.role) {
        actor.record(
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
        actor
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
    Ok(Package {
        content,
        withdrawn: withdrawal.is_some(),
        plugin_id: run.plugin_id,
    })
}

/// Whether this installation still stands by the document of `digest` — only productions of projects the
/// caller sees whole, and whose runs carried nothing it does not see, are shown; anything else answers
/// `unknown`, alike.
pub(crate) async fn status(
    state: &AppState,
    allowance: &Allowance,
    digest: String,
) -> ApiResult<DocumentStatus> {
    let produced = store::produced_with_digest(&state.db, &digest).await?;
    let mut seen_whole: std::collections::BTreeMap<i64, bool> = std::collections::BTreeMap::new();
    let mut visible = Vec::new();
    for run in produced {
        let whole = match seen_whole.get(&run.project_id) {
            Some(known) => *known,
            None => {
                // Hidden is not seen; a failure to read is a failure, never "not seen".
                let known = match require_whole_project(state, allowance, run.project_id).await {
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
    Ok(DocumentStatus::of(digest, productions))
}
