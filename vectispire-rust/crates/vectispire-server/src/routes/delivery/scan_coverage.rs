//! `/api/v1/scan-coverage…` — is the perimeter complete? (lot I §2, `vectispire_domain::scan_coverage`). Screen
//! routes, sessions only, camelCase.
//!
//! **Who reads it**: any account, over the targets it sees — the visibility in the statement, a hidden target's
//! own route answering 404 as an absent one does —, and the audit reader over every target: completeness is
//! the question an auditor asks, and the report carries dates and names, never a finding. The forges' inventory
//! lists repositories no target files, which no grant covers: the roles that see every target, and the audit
//! reader; another account is refused 403, a matter of role.
//!
//! **The inventory reads each forge's latest listing** — the discovery the connection's worker made through the
//! pinned outbound door (`forges::worker`) — and never calls a forge on a page view: a listing of thousands of
//! repositories takes minutes and spends the forge's rate limit, and a GET that did so would be the cheapest
//! way to exhaust it. A forge whose latest listing failed, or that was never listed, is `unknown`, its missing
//! repositories absent rather than empty; the listing's date stands beside what it says.

use crate::auth::{Caller, CoverageReader, EstateInventoryReader, Requirement};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::routes::exports::attachment;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::response::Response;
use serde::Deserialize;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::scan_coverage::{
    self as coverage, CoverageReport, ForgeInventoryReport, StateFilter, TargetCoverage,
};
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Duration;
use vectispire_storage::scan_coverage as store;

/// The report's filters.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct ReportQuery {
    /// A scanner whose last success is older than this many days is stale (1 to 3650; 30 when absent).
    stale_after_days: Option<i64>,
    /// `never_scanned`, `scanner_never_run`, `failing`, `stale`, or `covered` (no flag); every target when absent.
    state: Option<String>,
    /// `repository` or `container`; both when absent.
    kind: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// The CSV's filters: the report's, without the window — the file holds every target the filter admits.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct ExportQuery {
    stale_after_days: Option<i64>,
    state: Option<String>,
    kind: Option<String>,
}

/// The window alone.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct WindowQuery {
    stale_after_days: Option<i64>,
}

/// What the caller sees: its grants, or every target for the audit reader, whose grants are none.
async fn visible<R: Requirement>(state: &AppState, caller: &Caller<R>) -> ApiResult<Visibility> {
    if caller.account.role.is_confined_to_audit_log() {
        return Ok(Visibility::Everything);
    }
    Ok(caller.allowance(state).await?.visibility)
}

fn window_days(requested: Option<i64>) -> ApiResult<i64> {
    coverage::stale_after_days(requested).map_err(|e| ApiError::bad_request(e.to_string()))
}

fn state_filter(requested: Option<&str>) -> ApiResult<Option<StateFilter>> {
    requested
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            StateFilter::from_wire(s.trim()).ok_or_else(|| {
                ApiError::bad_request(format!(
                    "Unknown state \"{}\": never_scanned, scanner_never_run, failing, stale or covered.",
                    s.chars().take(40).collect::<String>()
                ))
            })
        })
        .transpose()
}

fn kind_filter(requested: Option<&str>) -> ApiResult<Option<TargetKind>> {
    requested
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            TargetKind::from_wire(s.trim()).ok_or_else(|| {
                ApiError::bad_request(format!(
                    "Unknown target kind: {}. Expected \"repository\" or \"container\".",
                    s.chars().take(40).collect::<String>()
                ))
            })
        })
        .transpose()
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

/// `GET /api/v1/scan-coverage`: for every target the caller sees, when each scanner last succeeded and last
/// failed, its standing against the window, and the target's flags — the counts over all of them, then one
/// page of those the filter admits (100 by default).
pub(in crate::routes) async fn report(
    State(state): State<AppState>,
    caller: Caller<CoverageReader>,
    Params(query): Params<ReportQuery>,
) -> ApiResult<Json<CoverageReport>> {
    let days = window_days(query.stale_after_days)?;
    let filter = state_filter(query.state.as_deref())?;
    let kind = kind_filter(query.kind.as_deref())?;
    let window = ListWindow::with_default(query.limit, query.offset, 100)?;
    let visible = visible(&state, &caller).await?;
    let covered = covered(&state, &visible, kind, days).await?;
    Ok(Json(coverage::report(
        covered,
        filter,
        window,
        state.clock.now(),
        days,
    )))
}

/// `GET /api/v1/scan-coverage.csv`: the same, every target the filter admits, a row per target and scanner.
pub(in crate::routes) async fn report_csv(
    State(state): State<AppState>,
    caller: Caller<CoverageReader>,
    Params(query): Params<ExportQuery>,
) -> ApiResult<Response> {
    let days = window_days(query.stale_after_days)?;
    let filter = state_filter(query.state.as_deref())?;
    let kind = kind_filter(query.kind.as_deref())?;
    let visible = visible(&state, &caller).await?;
    let mut covered = covered(&state, &visible, kind, days).await?;
    if let Some(filter) = filter {
        covered.retain(|t| filter.admits(&t.flags));
    }
    attachment(
        coverage::targets_csv(&covered).into_bytes(),
        "text/csv;charset=utf-8",
        "scan-coverage.csv",
    )
}

/// `GET /api/v1/targets/{kind}/{id}/scan-coverage`: one target's — 404 for one the caller does not see, as for
/// one that does not exist.
pub(in crate::routes) async fn target(
    State(state): State<AppState>,
    caller: Caller<CoverageReader>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<WindowQuery>,
) -> ApiResult<Json<TargetCoverage>> {
    let id = query_param::path_id(&id)?;
    let kind = kind_filter(Some(&kind))?.ok_or_else(|| ApiError::bad_request("A target kind."))?;
    let days = window_days(query.stale_after_days)?;
    let target = ScanTarget::of(kind, id);
    visible(&state, &caller).await?.require(target)?;
    let only = Visibility::only([target]);
    let named = store::targets(&state.db, &only)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::not_found("Target not found."))?;
    let sightings = store::sightings(&state.db, &only).await?;
    let window_start = state.clock.now() - Duration::days(days);
    Ok(Json(coverage::target_coverage(
        &named,
        sightings.get(&target),
        window_start,
    )))
}

async fn inventory(state: &AppState, days: i64) -> ApiResult<ForgeInventoryReport> {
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

/// `GET /api/v1/scan-coverage/forges`: each forge connection's latest listing against the targets — the
/// repositories no target files, or `unknown` when the forge was never listed or its latest listing failed.
pub(in crate::routes) async fn forges(
    State(state): State<AppState>,
    _caller: Caller<EstateInventoryReader>,
    Params(query): Params<WindowQuery>,
) -> ApiResult<Json<ForgeInventoryReport>> {
    let days = window_days(query.stale_after_days)?;
    Ok(Json(inventory(&state, days).await?))
}

/// `GET /api/v1/scan-coverage/forges.csv`: the same, a row per missing repository and one per forge with none
/// or unknown.
pub(in crate::routes) async fn forges_csv(
    State(state): State<AppState>,
    _caller: Caller<EstateInventoryReader>,
    Params(query): Params<WindowQuery>,
) -> ApiResult<Response> {
    let days = window_days(query.stale_after_days)?;
    let report = inventory(&state, days).await?;
    attachment(
        coverage::forges_csv(&report).into_bytes(),
        "text/csv;charset=utf-8",
        "scan-coverage-forges.csv",
    )
}
