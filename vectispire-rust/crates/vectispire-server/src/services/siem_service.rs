//! The SIEM export's configuration — what `routes::siem` calls (Java's `SiemController`): the stored
//! configuration read, a save audited and signalled, the health check sent. The export itself — its
//! transports, its checks, the collector being left told — is [`crate::siem`]'s.

use crate::auth::Actor;
use crate::error::ApiResult;
use crate::siem::{self, Exporter, SyslogSender};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::siem::{
    SINGLETON_ID, SecurityEventType, SiemConfigRequest, SiemConfigView, SiemTestRequest, TestResult,
};
use vectispire_storage::siem as store;

/// The stored configuration, or the defaults before the first save.
pub(crate) async fn config(state: &AppState) -> ApiResult<SiemConfigView> {
    Ok(store::config(&state.db)
        .await?
        .as_ref()
        .map(SiemConfigView::from)
        .unwrap_or_default())
}

/// The configuration saved. Audited — never the header — and signalled `VECTI-SEC-019`, which reaches
/// the collector this very save configured when it is on: a SOC should hear about the export being
/// repointed, at the new collector as at the old one.
pub(crate) async fn save(
    state: &AppState,
    actor: &Actor,
    request: &SiemConfigRequest,
) -> ApiResult<SiemConfigView> {
    let syslog = SyslogSender::new();
    let exporter = Exporter::of(state, &syslog);
    let who = siem::Actor {
        username: &actor.username,
        ip_address: Some(&actor.client.address),
        user_agent: actor.client.user_agent.as_deref(),
    };
    let saved = siem::save(&exporter, request, who, state.clock.now()).await?;
    // The entry and its SIEM event commit together: the audit append carries the signal.
    let record = actor
        .record(
            AuditOperation::SettingUpdated,
            SINGLETON_ID.to_string(),
            saved.description.clone(),
        )
        .signalling(SecurityEventType::SecuritySettingChanged);
    state.audit(record).await;
    Ok(saved.view)
}

/// The health check sent at once: an outcome, not an error.
pub(crate) async fn test(state: &AppState, request: &SiemTestRequest) -> ApiResult<TestResult> {
    let syslog = SyslogSender::new();
    let exporter = Exporter::of(state, &syslog);
    siem::test_connection(&exporter, request, state.clock.now()).await
}
