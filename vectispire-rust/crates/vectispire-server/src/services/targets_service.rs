//! The inventory's lists — repositories and images — as their reader sees them.

use crate::error::ApiResult;
use crate::state::AppState;
use vectispire_domain::api::RepositorySummary;
use vectispire_domain::duplicates::{self, DuplicateTarget, Filing};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_view::ContainerSummary;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::RepositoryId;
use vectispire_storage::targets;
use vectispire_storage::visibility::Allowance;

/// The whole list when asked nothing, as before paging existed; a page when asked one — cut from what the
/// caller sees, the visibility applied first, in the statement.
pub(crate) async fn repositories(
    state: &AppState,
    allowance: &Allowance,
    window: Option<ListWindow>,
) -> ApiResult<Vec<RepositorySummary>> {
    Ok(targets::list_repositories(&state.db, &allowance.visibility, window).await?)
}

/// The images, under the repositories' rule.
pub(crate) async fn containers(
    state: &AppState,
    allowance: &Allowance,
    window: Option<ListWindow>,
) -> ApiResult<Vec<ContainerSummary>> {
    Ok(targets::list_containers(&state.db, &allowance.visibility, window).await?)
}

/// The repositories filed more than once on one branch and sub-path, grouped — of those the caller sees —
/// each group oldest first; every group, or one page of groups, never a group cut in two, which would read
/// as a target filed once.
pub(crate) async fn duplicates(
    state: &AppState,
    allowance: &Allowance,
    window: Option<ListWindow>,
) -> ApiResult<Vec<DuplicateTarget>> {
    let visibility = &allowance.visibility;
    let seen: Vec<Filing> = vectispire_storage::duplicates::filings(&state.db)
        .await?
        .into_iter()
        .filter(|f| visibility.permits(ScanTarget::Repository(RepositoryId(f.id))))
        .collect();
    // Grouping needs every filing the caller sees, so the groups are computed whole before the window
    // is cut from them; only the page's repositories are then read as the list shows them.
    let every = duplicates::groups(&seen);
    let groups = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let on_page = Visibility::only(
        groups
            .iter()
            .flat_map(|(_, ids)| ids.iter())
            .map(|id| ScanTarget::Repository(RepositoryId(*id))),
    );
    let mut summaries: std::collections::HashMap<i64, RepositorySummary> =
        targets::list_repositories(&state.db, &visibility.clone().and(on_page), None)
            .await?
            .into_iter()
            .map(|summary| (summary.id, summary))
            .collect();
    Ok(groups
        .into_iter()
        .map(|(identity, ids)| DuplicateTarget {
            repository: identity.repository,
            branch: identity.branch,
            sub_path: identity.sub_path,
            targets: ids.iter().filter_map(|id| summaries.remove(id)).collect(),
        })
        .collect())
}
