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

use crate::auth::{AnyAccount, Caller, GovernanceReader, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::component_search::SearchTerm;
use vectispire_domain::threat_intel::FleetSummaryExt;
use vectispire_domain::threat_intel::ThreatIntelRecordExt;
use vectispire_domain::threat_intel::{FleetSummary, Origin, ThreatIntelRecord, ThreatIntelStatus};
use vectispire_storage::threat_feeds as store;

/// `GET /api/v1/threat-intel/status`: both feeds' state.
pub(in crate::routes) async fn status(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<ThreatIntelStatus>> {
    Ok(Json(store::status(&state.db, state.clock.now()).await?))
}

async fn synchronised(
    state: &AppState,
    caller: &Caller<SecurityLead>,
    origin: Origin,
) -> ThreatIntelStatus {
    crate::threat_feeds::sync(
        state,
        |description| {
            caller.record(
                AuditOperation::ThreatIntelSynced,
                "threat_intel",
                description,
            )
        },
        origin,
    )
    .await
}

/// `POST /api/v1/threat-intel/sync`: the catalogue, then the file, from the threat intelligence screen.
pub(in crate::routes) async fn sync(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
) -> Json<ThreatIntelStatus> {
    Json(synchronised(&state, &caller, Origin::ThreatIntelligenceScreen).await)
}

/// `POST /api/v1/epss/sync`: the same synchronisation, from the EPSS screen.
pub(in crate::routes) async fn sync_from_epss(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
) -> Json<ThreatIntelStatus> {
    Json(synchronised(&state, &caller, Origin::EpssScreen).await)
}

/// `GET /api/v1/epss/cve/{cve}`: what the two feeds recorded about one CVE — 404 when neither recorded
/// anything, which is not "not exploited" before a synchronisation, nor a probability of zero.
pub(in crate::routes) async fn lookup(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
    Path(cve): Path<String>,
) -> ApiResult<Json<ThreatIntelRecord>> {
    let not_recorded = || ApiError::not_found("Neither feed records this identifier.");
    let wanted = SearchTerm::optional(Some(&cve), "cve")?.ok_or_else(not_recorded)?;
    let id = wanted.as_str().to_owned();
    let (mut listed, mut scores, read) =
        store::lookup(&state.db, std::slice::from_ref(&id)).await?;
    let lower = id.to_lowercase();
    ThreatIntelRecord::of(
        listed.remove(&lower),
        scores.remove(&id.to_uppercase()),
        read,
    )
    .map(Json)
    .ok_or_else(not_recorded)
}

/// `GET /api/v1/epss/priorities`: the open, unsettled issues the caller may see, ranked by exploitation.
pub(in crate::routes) async fn priorities(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<FleetSummary>> {
    let visible = caller.allowance(&state).await?.visibility;
    let names = vectispire_storage::targets::names(&state.db).await?;
    let rows = store::ranked_rows(&state.db, &visible, &names).await?;
    let identifiers: Vec<String> = rows.iter().filter_map(|r| r.identifier.clone()).collect();
    let (listed, scores, read) = store::lookup(&state.db, &identifiers).await?;
    let intel = identifiers
        .iter()
        .map(|id| vectispire_kernel::text::java_trim(id).to_lowercase())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(|lower| {
            let record = ThreatIntelRecord::of(
                listed.get(&lower).cloned(),
                scores.get(&lower.to_uppercase()).cloned(),
                read,
            )?;
            Some((lower, record))
        })
        .collect();
    Ok(Json(FleetSummary::of(rows, &intel)))
}
