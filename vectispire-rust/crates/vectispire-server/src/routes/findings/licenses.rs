//! `/api/v1/licenses` — the licence inventory, its summary and conflicts, the compatibility matrix and
//! the policy (Java's `LicenseController`). Read by every account, **each within their own estate**: a
//! named target they may not see is a 404, an inventory asked of no target is narrowed to theirs, and the
//! estate's summary and conflicts — counts no route can narrow afterwards — are a 404 for a restricted
//! reader. The policy is the security leads' to change, audited as Java audits it.
//!
//! **A screen's routes**: camelCase, `repositoryId` and `containerId` for Java's `repo_id` and
//! `container_id`, and **one order** — target, package, version — whether or not a page is asked, where
//! Java answered an unpaged inventory in a hash map's order.
//!
//! The reads, the refusals of a hidden target and the policy's write are `licenses_service`'s.

use crate::auth::{Actor, AnyAccount, Caller, Scoped, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::licenses_service::{self as service, Asked};
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use vectispire_domain::license_inventory::{
    self as inventory, CompatibilityCell, LicenseConflict, LicenseEntry, LicensePolicyRequest,
    LicensePolicyView, LicenseSummary, NewPolicy, UnstorablePolicy,
};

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

impl InventoryQuery {
    const fn asked(&self) -> Asked {
        Asked {
            repository: self.repository_id,
            container: self.container_id,
        }
    }
}

/// `GET /api/v1/licenses/inventory`.
pub(in crate::routes) async fn inventory(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<InventoryQuery>,
) -> ApiResult<Json<Vec<LicenseEntry>>> {
    Ok(Json(
        service::inventory(&state, &allowance, query.asked(), query.limit, query.offset).await?,
    ))
}

/// `GET /api/v1/licenses/summary`.
pub(in crate::routes) async fn summary(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<InventoryQuery>,
) -> ApiResult<Json<LicenseSummary>> {
    Ok(Json(
        service::summary(&state, &allowance, query.asked()).await?,
    ))
}

/// `GET /api/v1/licenses/conflicts`: on the summary's terms; a page is cut from the inventory's order.
pub(in crate::routes) async fn conflicts(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<InventoryQuery>,
) -> ApiResult<Json<Vec<LicenseConflict>>> {
    Ok(Json(
        service::conflicts(
            &state,
            &allowance,
            query.asked(),
            query.limit,
            query.offset,
            query.proprietary.unwrap_or(true),
        )
        .await?,
    ))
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
    Ok(Json(service::policy(&state).await?))
}

/// `PUT /api/v1/licenses/policy`: stored, then audited.
pub(in crate::routes) async fn update_policy(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(request): Body<LicensePolicyRequest>,
) -> ApiResult<Json<LicensePolicyView>> {
    let policy = NewPolicy::try_from(&request)?;
    Ok(Json(
        service::update_policy(&state, &Actor::from(&caller), &policy).await?,
    ))
}
