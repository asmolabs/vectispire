//! The detection-and-triage trail of the repositories a caller may see — what `routes::history` calls
//! (Java's `HistoryQueryService`): the list, one repository's dossier, and the trail its CSV and PDF write.
//!
//! **Every entry point takes the caller's [`Allowance`]** and refuses a repository they were not given in the
//! words an absent one gets — 404, "Target not found." — so the screen and the CSV cannot disagree about
//! who may read them.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage_history::{
    self, Dossier, MAX_SCANS, RepositoryFacts, RepositoryHistory, ScanHistory,
};
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::triage_history as store;
use vectispire_storage::visibility::Allowance;

/// The repositories the caller may see, most recently scanned first, never-scanned last, ties by id — the
/// visibility, the order and the page in one statement, then the page's rows read together
/// (`triage_history::repositories`), not four statements a repository.
pub(crate) async fn repositories(
    state: &AppState,
    allowance: &Allowance,
    window: Option<ListWindow>,
) -> ApiResult<Vec<RepositoryHistory>> {
    let page = store::visible_page(&state.db, &allowance.visibility, window).await?;
    // One gone between the two reads is left out, as a list read a moment later would.
    let rows = store::repositories(&state.db, &page).await?;
    Ok(rows.iter().map(RepositoryHistory::from).collect())
}

/// The repository, if the caller sees it and it is filed — "Target not found." for both otherwise.
async fn visible(state: &AppState, allowance: &Allowance, id: i64) -> ApiResult<RepositoryFacts> {
    allowance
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

/// One repository, its newest `limit` scans and every decision on the issues they observed.
pub(crate) async fn dossier(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
    limit: u32,
) -> ApiResult<Dossier> {
    let facts = visible(state, allowance, id).await?;
    let scans = scan_rows(state, facts.id, limit).await?;
    Ok(Dossier {
        repository: RepositoryHistory::from(&facts),
        scans,
        generated_at: state.clock.now(),
    })
}

/// The trail an export writes down: the repository and its last [`MAX_SCANS`] scans.
pub(crate) async fn trail(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<(RepositoryFacts, Vec<ScanHistory>)> {
    let facts = visible(state, allowance, id).await?;
    let scans = scan_rows(state, facts.id, MAX_SCANS).await?;
    Ok((facts, scans))
}
