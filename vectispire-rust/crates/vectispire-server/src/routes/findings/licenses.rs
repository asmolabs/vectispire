//! `/api/v1/licenses` — the licence inventory, its summary and conflicts, the compatibility matrix and
//! the policy (Java's `LicenseController`). Read by every account, **each within their own estate**: a
//! named target they may not see is a 404, an inventory asked of no target is narrowed to theirs, and the
//! estate's summary and conflicts — counts no route can narrow afterwards — are a 404 for a restricted
//! reader. The policy is the security leads' to change, audited as Java audits it.
//!
//! **A screen's routes**: camelCase, `repositoryId` and `containerId` for Java's `repo_id` and
//! `container_id`, and **one order** — target, package, version — whether or not a page is asked, where
//! Java answered an unpaged inventory in a hash map's order.

use crate::auth::{AnyAccount, Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::license_inventory::LicenseConflictExt;
use vectispire_domain::license_inventory::{
    self as inventory, CompatibilityCell, LicenseConflict, LicenseEntry, LicensePolicyRequest,
    LicensePolicyView, LicenseSummary, NewPolicy, UnstorablePolicy,
};
use vectispire_domain::license_policy;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::licenses::{self as store, Scans};
use vectispire_storage::scorecard;

impl From<UnstorablePolicy> for ApiError {
    fn from(error: UnstorablePolicy) -> Self {
        Self::bad_request(error.0)
    }
}

/// The target a request names, and its page.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct InventoryQuery {
    repository_id: Option<i64>,
    container_id: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
    /// Conflicts only: whether the target is released under a proprietary licence (Java's default).
    proprietary: Option<bool>,
}

/// The allowance in force, having refused a named target the caller cannot see — 404, never 403.
async fn allowed(
    state: &AppState,
    caller: &Caller<AnyAccount>,
    query: &InventoryQuery,
) -> ApiResult<Visibility> {
    let visibility = caller.allowance(state).await?.visibility;
    if let Some(id) = query.repository_id {
        visibility.require(ScanTarget::Repository(RepositoryId(id)))?;
    }
    if let Some(id) = query.container_id {
        visibility.require(ScanTarget::Container(ContainerId(id)))?;
    }
    Ok(visibility)
}

/// The inventory the reader may see — a named target's, or the estate's narrowed to their allowance —
/// judged by the policy in force, named after the targets' names of the moment, in the screen's order.
async fn read(
    state: &AppState,
    visibility: &Visibility,
    query: &InventoryQuery,
) -> ApiResult<Vec<LicenseEntry>> {
    let scans = match (query.repository_id, query.container_id) {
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

/// A restricted reader asking about the estate: refused, never answered with the estate's counts.
fn require_estate_or_target(visibility: &Visibility, query: &InventoryQuery) -> ApiResult<()> {
    if query.repository_id.is_none()
        && query.container_id.is_none()
        && visibility != &Visibility::Everything
    {
        return Err(ApiError::not_found("Not found."));
    }
    Ok(())
}

/// `GET /api/v1/licenses/inventory`.
pub(in crate::routes) async fn inventory(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<InventoryQuery>,
) -> ApiResult<Json<Vec<LicenseEntry>>> {
    let visibility = allowed(&state, &caller, &query).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let entries = read(&state, &visibility, &query).await?;
    Ok(Json(match window {
        Some(window) => window.cut(&entries),
        None => entries,
    }))
}

/// `GET /api/v1/licenses/summary`.
pub(in crate::routes) async fn summary(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<InventoryQuery>,
) -> ApiResult<Json<LicenseSummary>> {
    let visibility = allowed(&state, &caller, &query).await?;
    require_estate_or_target(&visibility, &query)?;
    let entries = read(&state, &visibility, &query).await?;
    Ok(Json(LicenseSummary::from(entries.as_slice())))
}

/// `GET /api/v1/licenses/conflicts`: on the summary's terms; a page is cut from the inventory's order.
pub(in crate::routes) async fn conflicts(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<InventoryQuery>,
) -> ApiResult<Json<Vec<LicenseConflict>>> {
    let visibility = allowed(&state, &caller, &query).await?;
    require_estate_or_target(&visibility, &query)?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    let proprietary = query.proprietary.unwrap_or(true);
    let conflicts: Vec<LicenseConflict> = read(&state, &visibility, &query)
        .await?
        .iter()
        .filter_map(|entry| LicenseConflict::of(entry, proprietary))
        .collect();
    Ok(Json(match window {
        Some(window) => window.cut(&conflicts),
        None => conflicts,
    }))
}

/// `GET /api/v1/licenses/matrix`.
pub(in crate::routes) async fn matrix(_caller: Caller<AnyAccount>) -> Json<Vec<CompatibilityCell>> {
    Json(inventory::matrix())
}

/// `GET /api/v1/licenses/policy`: the row, or the default when there is none.
pub(in crate::routes) async fn policy(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<LicensePolicyView>> {
    let policy = scorecard::license_policy(&state.db).await?;
    Ok(Json(LicensePolicyView::from(&policy)))
}

/// `PUT /api/v1/licenses/policy`: stored, then audited.
pub(in crate::routes) async fn update_policy(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(request): Body<LicensePolicyRequest>,
) -> ApiResult<Json<LicensePolicyView>> {
    let policy = NewPolicy::try_from(&request)?;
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
        .audit(caller.record(
            AuditOperation::SettingUpdated,
            "license_policy",
            policy.audit_description(),
        ))
        .await;
    Ok(Json(LicensePolicyView::from(&policy)))
}
