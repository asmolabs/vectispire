//! The licence inventory, its summary and conflicts, and the policy — what `routes::licenses` calls (Java's
//! `LicenseService`). Read by every account, **each within their own estate**: a named target they may not
//! see is a 404, an inventory asked of no target is narrowed to theirs, and the estate's summary and
//! conflicts — counts no route can narrow afterwards — are a 404 for a restricted reader.
//!
//! **The named target is judged before the page**: a hidden target is a 404 whatever window came with it, so
//! the functions that cut a page take `limit` and `offset` as sent and judge them after the visibility.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::license_inventory::LicenseConflictExt;
use vectispire_domain::license_inventory::{
    self as inventory, LicenseConflict, LicenseEntry, LicensePolicyView, LicenseSummary, NewPolicy,
};
use vectispire_domain::license_policy;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::licenses::{self as store, Scans};
use vectispire_storage::scorecard;
use vectispire_storage::visibility::Allowance;

/// The target a request names: a repository, else an image, else the estate.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asked {
    pub repository: Option<i64>,
    pub container: Option<i64>,
}

/// The visibility in force, having refused a named target the caller cannot see — 404, never 403.
fn allowed(allowance: &Allowance, asked: Asked) -> ApiResult<&Visibility> {
    let visibility = &allowance.visibility;
    if let Some(id) = asked.repository {
        visibility.require(ScanTarget::Repository(RepositoryId(id)))?;
    }
    if let Some(id) = asked.container {
        visibility.require(ScanTarget::Container(ContainerId(id)))?;
    }
    Ok(visibility)
}

/// A restricted reader asking about the estate: refused, never answered with the estate's counts.
fn require_estate_or_target(visibility: &Visibility, asked: Asked) -> ApiResult<()> {
    if asked.repository.is_none()
        && asked.container.is_none()
        && visibility != &Visibility::Everything
    {
        return Err(ApiError::not_found("Not found."));
    }
    Ok(())
}

/// The inventory the reader may see — a named target's, or the estate's narrowed to their allowance —
/// judged by the policy in force, named after the targets' names of the moment, in the screen's order.
async fn read(
    state: &AppState,
    visibility: &Visibility,
    asked: Asked,
) -> ApiResult<Vec<LicenseEntry>> {
    let scans = match (asked.repository, asked.container) {
        (Some(id), _) => Scans::Repository(id),
        (None, Some(id)) => Scans::Container(id),
        (None, None) => Scans::Visible(visibility.clone()),
    };
    let rows = store::rows(&state.db, scans).await?;
    let (raws, unreadable) = license_policy::entries(&rows.scans, &rows.components, &rows.findings);
    for scan in unreadable {
        tracing::warn!(
            scan = scan.scan_id,
            "the SBOM is unreadable: its licences are missing from the inventory"
        );
    }
    let policy = scorecard::license_policy(&state.db).await?;
    let names = store::target_names(&state.db).await?;
    Ok(inventory::ordered(inventory::judged(raws, &policy, &names))
        .into_iter()
        .filter(|entry| visibility.permits_row(entry.target()))
        .collect())
}

/// The inventory, whole or one page of it.
pub(crate) async fn inventory(
    state: &AppState,
    allowance: &Allowance,
    asked: Asked,
    limit: Option<i64>,
    offset: Option<i64>,
) -> ApiResult<Vec<LicenseEntry>> {
    let visibility = allowed(allowance, asked)?;
    let window = ListWindow::requested(limit, offset)?;
    let entries = read(state, visibility, asked).await?;
    Ok(match window {
        Some(window) => window.cut(&entries),
        None => entries,
    })
}

/// The inventory counted — a named target's, or the estate's for a reader of the whole estate.
pub(crate) async fn summary(
    state: &AppState,
    allowance: &Allowance,
    asked: Asked,
) -> ApiResult<LicenseSummary> {
    let visibility = allowed(allowance, asked)?;
    require_estate_or_target(visibility, asked)?;
    let entries = read(state, visibility, asked).await?;
    Ok(LicenseSummary::from(entries.as_slice()))
}

/// The conflicts, on the summary's terms; a page is cut from the inventory's order. `proprietary`: whether
/// the target is released under a proprietary licence.
pub(crate) async fn conflicts(
    state: &AppState,
    allowance: &Allowance,
    asked: Asked,
    limit: Option<i64>,
    offset: Option<i64>,
    proprietary: bool,
) -> ApiResult<Vec<LicenseConflict>> {
    let visibility = allowed(allowance, asked)?;
    require_estate_or_target(visibility, asked)?;
    let window = ListWindow::requested(limit, offset)?;
    let conflicts: Vec<LicenseConflict> = read(state, visibility, asked)
        .await?
        .iter()
        .filter_map(|entry| LicenseConflict::of(entry, proprietary))
        .collect();
    Ok(match window {
        Some(window) => window.cut(&conflicts),
        None => conflicts,
    })
}

/// The policy's row, or the default when there is none.
pub(crate) async fn policy(state: &AppState) -> ApiResult<LicensePolicyView> {
    let policy = scorecard::license_policy(&state.db).await?;
    Ok(LicensePolicyView::from(&policy))
}

/// The policy stored, then audited.
pub(crate) async fn update_policy(
    state: &AppState,
    actor: &Actor,
    policy: &NewPolicy,
) -> ApiResult<LicensePolicyView> {
    let (categories, allowed, disallowed) = policy.columns();
    store::save_policy(
        &state.db,
        &categories,
        &allowed,
        &disallowed,
        state.clock.now(),
    )
    .await?;
    state
        .audit(actor.record(
            AuditOperation::SettingUpdated,
            "license_policy",
            policy.audit_description(),
        ))
        .await;
    Ok(LicensePolicyView::from(policy))
}
