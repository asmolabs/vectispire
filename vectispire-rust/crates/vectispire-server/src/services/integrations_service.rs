//! The integrations' registry (decision 0040; Java's `IntegrationAdministrationService`) — what
//! `routes::integrations` calls: read by every account, switched by the platform governor alone.
//!
//! **Each switch is a governance gesture**: audited `INTEGRATION_ENABLED_CHANGED`, which the SIEM receives as
//! a security setting change (`VECTI-SEC-019`); the same state again records nothing. Written after the
//! switch has committed, so it never records a change that rolled back. Switching off what a configuration
//! uses is refused 409 `integration-in-use`, nothing changed and nothing recorded.

use crate::auth::Actor;
use crate::error::ApiResult;
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::integrations::{Integration, IntegrationView, switched_sentence};
use vectispire_storage::integrations as store;

/// Every integration this version knows, with whether it is on. Who switched it is governance's trail,
/// shown to the roles that read governance only.
pub(crate) async fn list(state: &AppState, actor: &Actor) -> ApiResult<Vec<IntegrationView>> {
    let rows = store::rows(&state.db).await?;
    Ok(IntegrationView::registry(
        &rows,
        actor.role.has_global_security_scope(),
    ))
}

/// The integration switched on or off under the actor's account name, audited when it changed anything.
pub(crate) async fn set_enabled(
    state: &AppState,
    actor: &Actor,
    integration: Integration,
    enabled: bool,
) -> ApiResult<IntegrationView> {
    let switched = store::switch(
        &state.db,
        integration,
        enabled,
        &actor.username,
        state.clock.now(),
    )
    .await??;
    if switched.changed {
        state
            .audit(actor.record(
                AuditOperation::IntegrationEnabledChanged,
                integration.key(),
                switched_sentence(integration, enabled),
            ))
            .await;
    }
    Ok(switched.view)
}
