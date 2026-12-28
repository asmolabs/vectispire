//! The KEV catalogue and the EPSS file as the screens read them — what `routes::threat_intel` calls (Java's
//! `ThreatIntelController`, `EpssController`, `EpssPrioritizationService`).
//!
//! **The feeds are public catalogues, read whole**: a lookup answers from the tables and tells no third party
//! which CVE somebody here was asking about. **The ranking is the caller's estate**, narrowed in the statement
//! by the [`Allowance`] the request was admitted with; a settled triage is left out of it, as the gate leaves
//! it out. A synchronisation is audited once per feed whichever screen asked ([`crate::threat_feeds::sync`]).

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::component_search::SearchTerm;
use vectispire_domain::threat_intel::FleetSummaryExt;
use vectispire_domain::threat_intel::ThreatIntelRecordExt;
use vectispire_domain::threat_intel::{FleetSummary, Origin, ThreatIntelRecord, ThreatIntelStatus};
use vectispire_storage::threat_feeds as store;
use vectispire_storage::visibility::Allowance;

/// Both feeds' state.
pub(crate) async fn status(state: &AppState) -> ApiResult<ThreatIntelStatus> {
    Ok(store::status(&state.db, state.clock.now()).await?)
}

/// The catalogue, then the file, synchronised for `actor` from the screen `origin` names.
pub(crate) async fn synchronised(
    state: &AppState,
    actor: &Actor,
    origin: Origin,
) -> ThreatIntelStatus {
    crate::threat_feeds::sync(
        state,
        |description| {
            actor.record(
                AuditOperation::ThreatIntelSynced,
                "threat_intel",
                description,
            )
        },
        origin,
    )
    .await
}

/// What the two feeds recorded about one CVE — 404 when neither recorded anything, which is not "not
/// exploited" before a synchronisation, nor a probability of zero. `wanted`: `None` for a blank identifier,
/// which neither feed records.
pub(crate) async fn lookup(
    state: &AppState,
    wanted: Option<&SearchTerm>,
) -> ApiResult<ThreatIntelRecord> {
    let not_recorded = || ApiError::not_found("Neither feed records this identifier.");
    let wanted = wanted.ok_or_else(not_recorded)?;
    let id = wanted.as_str().to_owned();
    let (mut listed, mut scores, read) =
        store::lookup(&state.db, std::slice::from_ref(&id)).await?;
    let lower = id.to_lowercase();
    ThreatIntelRecord::of(
        listed.remove(&lower),
        scores.remove(&id.to_uppercase()),
        read,
    )
    .ok_or_else(not_recorded)
}

/// The open, unsettled issues the caller may see, ranked by exploitation.
pub(crate) async fn priorities(state: &AppState, allowance: &Allowance) -> ApiResult<FleetSummary> {
    let visible = &allowance.visibility;
    let names = vectispire_storage::targets::names(&state.db).await?;
    let rows = store::ranked_rows(&state.db, visible, &names).await?;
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
    Ok(FleetSummary::of(rows, &intel))
}
