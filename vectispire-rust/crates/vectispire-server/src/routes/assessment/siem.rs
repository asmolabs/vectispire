//! The SIEM export's screen routes — Java's `SiemController`: read by a governance reader, changed and
//! tested by a security lead. Screen routes, so camelCase and an instant as an instant
//! (`ARCHITECTURE.md`, "Differences with Java").

use crate::auth::{Caller, GovernanceReader, SecurityLead};
use crate::error::ApiResult;
use crate::extract::Body;
use crate::siem::{self, Actor, Exporter, SyslogSender};
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::siem::{
    SINGLETON_ID, SecurityEventType, SiemConfigRequest, SiemConfigView, SiemTestRequest, TestResult,
};
use vectispire_storage::siem as store;

/// `GET /api/v1/siem/config`: the stored configuration, or the defaults before the first save.
pub(in crate::routes) async fn config(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<SiemConfigView>> {
    Ok(Json(
        store::config(&state.db)
            .await?
            .as_ref()
            .map(SiemConfigView::from)
            .unwrap_or_default(),
    ))
}

/// `PUT /api/v1/siem/config`. Audited — never the header — and signalled `VECTI-SEC-019`, which reaches
/// the collector this very save configured when it is on: a SOC should hear about the export being
/// repointed, at the new collector as at the old one.
pub(in crate::routes) async fn save(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(request): Body<SiemConfigRequest>,
) -> ApiResult<Json<SiemConfigView>> {
    let syslog = SyslogSender::new();
    let exporter = Exporter::of(&state, &syslog);
    let actor = Actor {
        username: &caller.account.username,
        ip_address: Some(&caller.client.address),
        user_agent: caller.client.user_agent.as_deref(),
    };
    let saved = siem::save(&exporter, &request, actor, state.clock.now()).await?;
    // The entry and its SIEM event commit together: the audit append carries the signal.
    let record = caller
        .record(
            AuditOperation::SettingUpdated,
            SINGLETON_ID.to_string(),
            saved.description.clone(),
        )
        .signalling(SecurityEventType::SecuritySettingChanged);
    state.audit(record).await;
    Ok(Json(saved.view))
}

/// `POST /api/v1/siem/test`: sends the health check at once, and answers an outcome.
pub(in crate::routes) async fn test(
    State(state): State<AppState>,
    _caller: Caller<SecurityLead>,
    Body(request): Body<SiemTestRequest>,
) -> ApiResult<Json<TestResult>> {
    let syslog = SyslogSender::new();
    let exporter = Exporter::of(&state, &syslog);
    Ok(Json(
        siem::test_connection(&exporter, &request, state.clock.now()).await?,
    ))
}
