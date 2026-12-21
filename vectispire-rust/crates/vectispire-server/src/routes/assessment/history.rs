//! `/api/v1/history` — the detection-and-triage trail of the repositories a caller may see (Java's
//! `HistoryController` and `HistoryQueryService`): the list, one repository's dossier, and its CSV.
//!
//! **Every entry point takes the caller's visibility** and refuses a repository they were not given in the
//! words an absent one gets — 404, "Target not found." — so the screen and the CSV cannot disagree about
//! who may read them. **The CSV's bytes are Java's** (`triage_history::csv`, JVM-proven); it is an
//! attachment, not a document a browser renders in the tab. **The PDF says what Java's says**
//! (`report::history`, read back against the JVM's in `tests/java_parity_pdf.rs`), over the same 200 scans.

use crate::auth::{AnyAccount, Caller, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage_history::{
    self, Dossier, InvalidScanLimit, MAX_SCANS, RepositoryFacts, RepositoryHistory, ScanHistory,
};
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::triage_history as store;

impl From<InvalidScanLimit> for ApiError {
    fn from(error: InvalidScanLimit) -> Self {
        Self::bad_request(error.to_string())
    }
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct ListParams {
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /api/v1/history/repositories`: the repositories the caller may see, most recently scanned first,
/// never-scanned last, ties by id — the visibility, the order and the page in one statement, then the page's
/// rows read together (`triage_history::repositories`), not four statements a repository.
pub(in crate::routes) async fn repositories(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<ListParams>,
) -> ApiResult<Json<Vec<RepositoryHistory>>> {
    let window = ListWindow::requested(
        query_param::long("limit", params.limit.as_deref())?,
        query_param::long("offset", params.offset.as_deref())?,
    )?;
    let visible = allowance.visibility;
    let page = store::visible_page(&state.db, &visible, window).await?;
    // One gone between the two reads is left out, as a list read a moment later would.
    let rows = store::repositories(&state.db, &page).await?;
    Ok(Json(rows.iter().map(RepositoryHistory::from).collect()))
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

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct DossierParams {
    limit: Option<String>,
}

/// `GET /api/v1/history/repositories/{id}?limit=`: one repository, its scans (50 unless asked, 1 to 200) and
/// every decision on the issues they observed.
pub(in crate::routes) async fn dossier(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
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
pub(in crate::routes) async fn csv(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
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
pub(in crate::routes) async fn pdf(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(id): Path<segment::Id>,
) -> ApiResult<Response> {
    let facts = visible(&state, &caller, &id).await?;
    let scans = scan_rows(&state, facts.id, MAX_SCANS).await?;
    let document = vectispire_domain::report::history::document(
        &RepositoryHistory::from(&facts),
        &scans,
        state.clock.now(),
        &state.documents.brand,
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
