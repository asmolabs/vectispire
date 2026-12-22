//! `/api/v1/threat-intel` and `/api/v1/epss` — where the KEV catalogue and the EPSS file stand, the
//! synchronisation a lead asks for between the scheduled ones, one CVE looked up, and the fleet ranked by
//! exploitation (Java's `ThreatIntelController`, `EpssController`, `EpssPrioritizationService`).
//!
//! **The feeds are public catalogues, read whole**: a lookup answers from the tables and tells no third party
//! which CVE somebody here was asking about. **The ranking is the caller's estate**, narrowed in the statement;
//! a settled triage is left out of it, as the gate leaves it out. **A synchronisation is outbound, repeatable
//! and rate-limited by whoever serves it** — a lead's, not a reader's, audited once per feed whichever screen
//! asked ([`crate::threat_feeds::sync`]).
//!
//! **A screen's routes**: camelCase; an identifier nothing recorded is a 404 problem.
//!
//! The reads, the synchronisation's audit entries and the ranking are `threat_intel_service`'s.

use crate::auth::{Actor, AnyAccount, Caller, GovernanceReader, Scoped, SecurityLead};
use crate::error::ApiResult;
use crate::state::AppState;
use crate::threat_intel_service as service;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::component_search::SearchTerm;
use vectispire_domain::threat_intel::{FleetSummary, Origin, ThreatIntelRecord, ThreatIntelStatus};

/// `GET /api/v1/threat-intel/status`: both feeds' state.
pub(in crate::routes) async fn status(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<ThreatIntelStatus>> {
    Ok(Json(service::status(&state).await?))
}

/// `POST /api/v1/threat-intel/sync`: the catalogue, then the file, from the threat intelligence screen.
pub(in crate::routes) async fn sync(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
) -> Json<ThreatIntelStatus> {
    let actor = Actor::from(&caller);
    Json(service::synchronised(&state, &actor, Origin::ThreatIntelligenceScreen).await)
}

/// `POST /api/v1/epss/sync`: the same synchronisation, from the EPSS screen.
pub(in crate::routes) async fn sync_from_epss(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
) -> Json<ThreatIntelStatus> {
    let actor = Actor::from(&caller);
    Json(service::synchronised(&state, &actor, Origin::EpssScreen).await)
}

/// `GET /api/v1/epss/cve/{cve}`: what the two feeds recorded about one CVE — 404 when neither recorded
/// anything, which is not "not exploited" before a synchronisation, nor a probability of zero.
pub(in crate::routes) async fn lookup(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
    Path(cve): Path<String>,
) -> ApiResult<Json<ThreatIntelRecord>> {
    let wanted = SearchTerm::optional(Some(&cve), "cve")?;
    Ok(Json(service::lookup(&state, wanted.as_ref()).await?))
}

/// `GET /api/v1/epss/priorities`: the open, unsettled issues the caller may see, ranked by exploitation.
pub(in crate::routes) async fn priorities(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
) -> ApiResult<Json<FleetSummary>> {
    Ok(Json(service::priorities(&state, &allowance).await?))
}
