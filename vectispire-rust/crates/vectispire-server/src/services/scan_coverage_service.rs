//! Is the perimeter complete? (lot I §2, `vectispire_domain::scan_coverage`) — what `routes::scan_coverage`
//! answers.
//!
//! **Who reads it**: any account, over the targets it sees — the visibility in the statement, a hidden target's
//! own route answering 404 as an absent one does —, and the audit reader over every target: completeness is
//! the question an auditor asks, and the report carries dates and names, never a finding.
//!
//! **The inventory reads each forge's latest listing** — the discovery the connection's worker made through the
//! pinned outbound door (`forges::worker`) — and never calls a forge on a page view: a listing of thousands of
//! repositories takes minutes and spends the forge's rate limit, and a GET that did so would be the cheapest
//! way to exhaust it. A forge whose latest listing failed, or that was never listed, is `unknown`, its missing
//! repositories absent rather than empty; the listing's date stands beside what it says.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::scan_coverage::{
    self as coverage, CoverageReport, ForgeInventoryReport, StateFilter, TargetCoverage,
};
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Duration;
use vectispire_storage::scan_coverage as store;
use vectispire_storage::visibility::Allowance;

/// What the reader sees: the allowance its request was admitted with, or every target for the audit reader,
/// whose grants are none.
fn visible(actor: &Actor, allowance: &Allowance) -> Visibility {
    if actor.role.is_confined_to_audit_log() {
        return Visibility::Everything;
    }
    allowance.visibility.clone()
}

/// Every visible target's coverage, of one kind or both.
async fn covered(
    state: &AppState,
    visible: &Visibility,
    kind: Option<TargetKind>,
    days: i64,
) -> ApiResult<Vec<TargetCoverage>> {
    let mut targets = store::targets(&state.db, visible).await?;
    if let Some(kind) = kind {
        targets.retain(|named| named.target.kind() == kind);
    }
    let sightings = store::sightings(&state.db, visible).await?;
    Ok(coverage::coverage(
        &targets,
        &sightings,
        state.clock.now(),
        days,
    ))
}

/// What a report is narrowed to: the target's kind, the state its flags must show, and the window, in days,
/// past which a scanner's last success is stale.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asked {
    pub kind: Option<TargetKind>,
    pub filter: Option<StateFilter>,
    pub days: i64,
}

/// For every target the reader sees, when each scanner last succeeded and last failed, its standing against
/// the window, and the target's flags — the counts over all of them, then one page of those the filter admits.
pub(crate) async fn report(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    asked: Asked,
    window: ListWindow,
) -> ApiResult<CoverageReport> {
    let visible = visible(actor, allowance);
    let covered = covered(state, &visible, asked.kind, asked.days).await?;
    Ok(coverage::report(
        covered,
        asked.filter,
        window,
        state.clock.now(),
        asked.days,
    ))
}

/// The same, every target the filter admits — what the CSV holds.
pub(crate) async fn targets(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    asked: Asked,
) -> ApiResult<Vec<TargetCoverage>> {
    let visible = visible(actor, allowance);
    let mut covered = covered(state, &visible, asked.kind, asked.days).await?;
    if let Some(filter) = asked.filter {
        covered.retain(|t| filter.admits(&t.flags));
    }
    Ok(covered)
}

/// One target's — 404 for one the reader does not see, as for one that does not exist.
pub(crate) async fn target(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    target: ScanTarget,
    days: i64,
) -> ApiResult<TargetCoverage> {
    visible(actor, allowance).require(target)?;
    let only = Visibility::only([target]);
    let named = store::targets(&state.db, &only)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::not_found("Target not found."))?;
    let sightings = store::sightings(&state.db, &only).await?;
    let window_start = state.clock.now() - Duration::days(days);
    Ok(coverage::target_coverage(
        &named,
        sightings.get(&target),
        window_start,
    ))
}

/// Each forge connection's latest listing against the targets — the repositories no target files, or
/// `unknown` when the forge was never listed or its latest listing failed.
pub(crate) async fn forges(state: &AppState, days: i64) -> ApiResult<ForgeInventoryReport> {
    let now = state.clock.now();
    let window_start = now - Duration::days(days);
    let forges = store::forge_listings(&state.db)
        .await?
        .into_iter()
        .map(|listing| coverage::inventory(listing, window_start))
        .collect();
    Ok(ForgeInventoryReport {
        generated_at: now,
        stale_after_days: days,
        forges,
    })
}
