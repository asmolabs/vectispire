//! `/api/v1/history` — the detection-and-triage trail of the repositories a caller may see (Java's
//! `HistoryController` and `HistoryQueryService`): the list, one repository's dossier, and its CSV.
//!
//! **Every entry point takes the caller's visibility** and refuses a repository they were not given in the
//! words an absent one gets — 404, "Target not found." — so the screen and the CSV cannot disagree about
//! who may read them. **The CSV's bytes are Java's** (`triage_history::csv`, JVM-proven); it is an
//! attachment, not a document a browser renders in the tab. **The PDF says what Java's says**
//! (`report::history`, read back against the JVM's in `tests/java_parity_pdf.rs`), over the same 200 scans.

use crate::auth::{AnyAccount, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::target::{RepositoryId, ScanTarget};
use vectispire_domain::triage_history::{
    self, Dossier, InvalidScanLimit, MAX_SCANS, RepositoryFacts, RepositoryHistory, ScanHistory,
};
use vectispire_storage::triage_history as store;

impl From<InvalidScanLimit> for ApiError {
    fn from(error: InvalidScanLimit) -> Self {
        Self::bad_request(error.to_string())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /api/v1/history/repositories`: the repositories the caller may see, most recently scanned first,
/// never-scanned last, ties by id — ordered before any row is built, the page cut after the allowance.
pub async fn repositories(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(params): Params<ListParams>,
) -> ApiResult<Json<Vec<RepositoryHistory>>> {
    let window = ListWindow::requested(
        query_param::long("limit", params.limit.as_deref())?,
        query_param::long("offset", params.offset.as_deref())?,
    )?;
    let visible = caller.allowance(&state).await?.visibility;
    let mut ordered = store::visible_repositories(&state.db, &visible).await?;
    triage_history::order(&mut ordered);
    let page = window.map_or(ordered.clone(), |w| w.cut(&ordered));
    let mut rows = Vec::with_capacity(page.len());
    for (id, _) in page {
        // Gone between the two reads: left out, as a list read a moment later would.
        if let Some(facts) = store::repository(&state.db, id).await? {
            rows.push(RepositoryHistory::from(&facts));
        }
    }
    Ok(Json(rows))
}

/// The repository, if the caller sees it and it is filed — "Target not found." for both otherwise.
async fn visible(
    state: &AppState,
    caller: &Caller<AnyAccount>,
    raw: &str,
) -> ApiResult<RepositoryFacts> {
    let id = query_param::path_id(raw)?;
    caller
        .allowance(state)
        .await?
        .visibility
        .require(ScanTarget::Repository(RepositoryId(id)))?;
    store::repository(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Target not found."))
}

async fn scan_rows(state: &AppState, repository: i64, limit: u32) -> ApiResult<Vec<ScanHistory>> {
    let scans = store::scans(&state.db, repository, limit).await?;
    let ids: Vec<i64> = scans.iter().map(|s| s.id).collect();
    let (observed, issues, events) = store::observations(&state.db, &ids).await?;
    Ok(triage_history::scan_rows(
        &scans, &observed, &issues, &events,
    ))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DossierParams {
    limit: Option<String>,
}

/// `GET /api/v1/history/repositories/{id}?limit=`: one repository, its scans (50 unless asked, 1 to 200) and
/// every decision on the issues they observed.
pub async fn dossier(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<String>,
    Params(params): Params<DossierParams>,
) -> ApiResult<Json<Dossier>> {
    let limit = triage_history::scan_limit(query_param::long("limit", params.limit.as_deref())?)?;
    let facts = visible(&state, &caller, &id).await?;
    let scans = scan_rows(&state, facts.id, limit).await?;
    Ok(Json(Dossier {
        repository: RepositoryHistory::from(&facts),
        scans,
        generated_at: state.clock.now(),
    }))
}

/// `GET /api/v1/history/repositories/{id}/export.csv`: the trail as rows, over its last 200 scans.
pub async fn csv(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let facts = visible(&state, &caller, &id).await?;
    let scans = scan_rows(&state, facts.id, MAX_SCANS).await?;
    let body = triage_history::csv(&RepositoryHistory::from(&facts), &scans);
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv"));
    let disposition = format!(
        "attachment; filename=\"vectispire-history-{}.csv\"",
        facts.id
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).map_err(|e| ApiError::internal(&e))?,
    );
    Ok(response)
}

/// `GET /api/v1/history/repositories/{id}/export.pdf`: the trail as a document for somebody who has to be
/// convinced and does not have Vectispire — what was decided first, over the last 200 scans.
pub async fn pdf(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let facts = visible(&state, &caller, &id).await?;
    let scans = scan_rows(&state, facts.id, MAX_SCANS).await?;
    let document = vectispire_domain::report::history::document(
        &RepositoryHistory::from(&facts),
        &scans,
        state.clock.now(),
        &state.brand,
    );
    let body = crate::pdf::render_blocking(document).await?;
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    let disposition = format!(
        "attachment; filename=\"vectispire-history-{}.pdf\"",
        facts.id
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).map_err(|e| ApiError::internal(&e))?,
    );
    Ok(response)
}
