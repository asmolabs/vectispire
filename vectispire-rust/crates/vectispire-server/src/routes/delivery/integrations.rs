//! `/api/v1/integrations` — the integrations' registry (decision 0040; Java's `IntegrationsController` and
//! `IntegrationAdministrationService`): read by every account, whose screens filter their forms with it, and
//! switched by the platform governor alone. **Screen routes**: Java's paths and fields (already camelCase).
//!
//! **Each switch is a governance gesture**: audited `INTEGRATION_ENABLED_CHANGED`, which the SIEM receives as
//! a security setting change (`VECTI-SEC-019`); the same state again records nothing. Written after the
//! switch has committed, so it never records a change that rolled back. Switching off what a configuration
//! uses is refused 409 `integration-in-use`, nothing changed and nothing recorded.

use crate::auth::{AnyAccount, Caller, PlatformGovernor};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::integrations::IntegrationEnabledExt;
use vectispire_domain::integrations::{
    Integration, IntegrationEnabled, IntegrationView, switched_sentence,
};
use vectispire_storage::integrations as store;

/// `GET /api/v1/integrations`: every integration this version knows, with whether it is on. Who switched
/// it is governance's trail, shown to the roles that read governance only.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<Vec<IntegrationView>>> {
    let rows = store::rows(&state.db).await?;
    Ok(Json(IntegrationView::registry(
        &rows,
        caller.account.role.has_global_security_scope(),
    )))
}

/// `PUT /api/v1/integrations/{key}/enabled`: switched on or off; 404 for a key no integration has.
pub(in crate::routes) async fn set_enabled(
    State(state): State<AppState>,
    caller: Caller<PlatformGovernor>,
    Path(key): Path<String>,
    Body(body): Body<IntegrationEnabled>,
) -> ApiResult<Json<IntegrationView>> {
    let integration =
        Integration::by_key(&key).ok_or_else(|| ApiError::not_found("Integration not found."))?;
    let enabled = body.wanted()?;
    let switched = store::switch(
        &state.db,
        integration,
        enabled,
        &caller.account.username,
        state.clock.now(),
    )
    .await??;
    if switched.changed {
        state
            .audit(caller.record(
                AuditOperation::IntegrationEnabledChanged,
                integration.key(),
                switched_sentence(integration, enabled),
            ))
            .await;
    }
    Ok(Json(switched.view))
}
