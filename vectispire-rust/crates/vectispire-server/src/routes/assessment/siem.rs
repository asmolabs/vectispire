//! The SIEM export's screen routes — Java's `SiemController`: read by a governance reader, changed and
//! tested by a security lead. Screen routes, so camelCase and an instant as an instant
//! (`ARCHITECTURE.md`, "Differences with Java"). The read, the save and its audit entry are
//! `siem_service`'s.

use crate::auth::{Actor, Caller, GovernanceReader, SecurityLead};
use crate::error::ApiResult;
use crate::extract::Body;
use crate::siem_service as service;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::siem::{SiemConfigRequest, SiemConfigView, SiemTestRequest, TestResult};

/// `GET /api/v1/siem/config`: the stored configuration, or the defaults before the first save.
pub(in crate::routes) async fn config(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<SiemConfigView>> {
    Ok(Json(service::config(&state).await?))
}

/// `PUT /api/v1/siem/config`. Audited — never the header — and signalled `VECTI-SEC-019`, which reaches
/// the collector this very save configured when it is on: a SOC should hear about the export being
/// repointed, at the new collector as at the old one.
pub(in crate::routes) async fn save(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(request): Body<SiemConfigRequest>,
) -> ApiResult<Json<SiemConfigView>> {
    Ok(Json(
        service::save(&state, &Actor::from(&caller), &request).await?,
    ))
}

/// `POST /api/v1/siem/test`: sends the health check at once, and answers an outcome.
pub(in crate::routes) async fn test(
    State(state): State<AppState>,
    _caller: Caller<SecurityLead>,
    Body(request): Body<SiemTestRequest>,
) -> ApiResult<Json<TestResult>> {
    Ok(Json(service::test(&state, &request).await?))
}
