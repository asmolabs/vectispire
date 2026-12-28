//! The posture views — Java's `DashboardController`, `ScorecardController` (but the badge, `badges`),
//! `SecurityDebtController`, `QualityController`, `GateController.overview` and `ScopeComplianceController`.
//!
//! **Every figure is narrowed to what the caller sees before it is computed**: each read takes the
//! caller's visibility into its statement; a route naming one target refuses it with
//! `visibility.require(target)?` — 404, never 403 — before anything is read about it.
//!
//! `GET /api/v1/projects/{id}/compliance` and `GET /api/v1/solutions/{id}/compliance` are **CI/CD
//! contracts** (a `read` key's): Java's fields, `null`s and sentences, the scorecard JVM-proven
//! (`parity/Scorecards.java`). The rest are screen routes, designed with the screens
//! (`ARCHITECTURE.md`, "Differences with Java").
//!
//! The reads and the refusals of a hidden target are `posture_service`'s; every reader comes as [`Scoped`],
//! its allowance handed on.

use crate::auth::{Administrator, AnyAccount, Caller, GovernanceReader, ReadScope, Scoped};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::posture_service as service;
use crate::routes::get;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::posture::analytics::PostureTrendAnalytics;
use vectispire_domain::posture::dashboard::DashboardOverview;
use vectispire_domain::posture::quality::QualityOverview;
use vectispire_domain::posture::release::ReleaseCheck;
use vectispire_domain::posture::remediation::{
    self, LimitRefused, RemediationCoverage, RemediationDistribution, SecurityDebtReport,
};
use vectispire_domain::posture::security::SecurityOverview;
use vectispire_domain::posture::trends::{Trends, WindowDays, WindowRefused};
use vectispire_domain::query_param;
use vectispire_domain::scope_compliance::ScopeCompliance;
use vectispire_domain::scorecard::simulation::{ScoreSimulation, SimulationQuery};
use vectispire_domain::scorecard::{self as cards, PortfolioScorecard, SecurityScorecard, Weights};
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// Every posture route, merged into the router by `routes::router`.
pub(in crate::routes) fn routes() -> crate::routes::Routes {
    crate::routes::Routes::new()
        .route("/api/v1/dashboard", get(dashboard))
        .route("/api/v1/dashboard/trends", get(trends))
        .route(
            "/api/v1/dashboard/posture-analytics",
            get(posture_analytics),
        )
        .route("/api/v1/security/overview", get(security_overview))
        .route("/api/v1/targets/{kind}/{id}/release", get(release))
        .route("/api/v1/quality/overview", get(quality_overview))
        .route("/api/v1/scorecards/global", get(portfolio))
        .route("/api/v1/scorecards/simulation", get(simulation))
        .route("/api/v1/scorecards/repositories/{id}", get(repository_card))
        .route("/api/v1/scorecards/containers/{id}", get(container_card))
        .route("/api/v1/remediation/debt", get(debt))
        .route(
            "/api/v1/remediation/high-impact-fixes",
            get(high_impact_fixes),
        )
        .route("/api/v1/remediation/coverage", get(coverage))
        .route("/api/v1/remediation/distribution", get(distribution))
        .route("/api/v1/projects/{id}/compliance", get(project_compliance))
        .route(
            "/api/v1/solutions/{id}/compliance",
            get(solution_compliance),
        )
        .route("/api/v1/compliance/history", get(compliance_history))
        .route(
            "/api/v1/compliance/evidence-bundle.zip",
            get(crate::routes::evidence_bundle::export),
        )
}

impl From<WindowRefused> for ApiError {
    fn from(error: WindowRefused) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<LimitRefused> for ApiError {
    fn from(error: LimitRefused) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<cards::simulation::WeightRefusal> for ApiError {
    fn from(error: cards::simulation::WeightRefusal) -> Self {
        Self::bad_request(error.to_string())
    }
}

// ---------------------------------------------------------------------------------- the dashboard

/// `GET /api/v1/dashboard`: the gate's posture, the backlog by severity, the quality figure apart, the
/// failing targets and the latest scans — every one of them the caller's.
pub(in crate::routes) async fn dashboard(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
) -> ApiResult<Json<DashboardOverview>> {
    Ok(Json(service::dashboard(&state, &allowance).await?))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct DaysQuery {
    days: Option<i64>,
}

/// `GET /api/v1/dashboard/trends?days=`: the backlog's three series over `days` UTC days (90 by default,
/// 1 to 365), and the mean time to resolve what was resolved in them.
pub(in crate::routes) async fn trends(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<DaysQuery>,
) -> ApiResult<Json<Trends>> {
    let window = WindowDays::parse(query.days, 90, 1)?;
    Ok(Json(service::trends(&state, &allowance, window).await?))
}

/// `GET /api/v1/dashboard/posture-analytics?days=`: the window's curve and mean times (30 days by
/// default, 7 to 365), and the all-time maturity ranking graded by the cards.
pub(in crate::routes) async fn posture_analytics(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<DaysQuery>,
) -> ApiResult<Json<PostureTrendAnalytics>> {
    let window = WindowDays::parse(query.days, 30, 7)?;
    Ok(Json(
        service::posture_analytics(&state, &allowance, window).await?,
    ))
}

// --------------------------------------------------------------------------- security and quality

/// `GET /api/v1/security/overview`: every target the caller sees, judged by the gate as `POST /gate`
/// judges it.
pub(in crate::routes) async fn security_overview(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
) -> ApiResult<Json<SecurityOverview>> {
    Ok(Json(service::security_overview(&state, &allowance).await?))
}

/// `GET /api/v1/targets/{kind}/{id}/release`: "can I release?" — one target's line of the security overview,
/// and the rules it was judged by.
///
/// **The one read of governance a developer has, and only for a target they already see**: the rules, never who
/// set them or the note left with them, and a target out of sight answers 404 as an absent one does, before
/// anything about it is read. No verdict is recorded: this is the overview's reading, which records none either —
/// the register holds what a pipeline was answered, not what somebody looked at.
pub(in crate::routes) async fn release(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path((kind, id)): Path<(String, segment::Id)>,
) -> ApiResult<Json<ReleaseCheck>> {
    let id = query_param::path_id(&id)?;
    let kind = TargetKind::from_wire(&kind).ok_or_else(|| {
        ApiError::bad_request(format!(
            "Unknown target kind: {}. Expected \"repository\" or \"container\".",
            kind.chars().take(64).collect::<String>()
        ))
    })?;
    Ok(Json(
        service::release(&state, &allowance, ScanTarget::of(kind, id)).await?,
    ))
}

/// `GET /api/v1/quality/overview`: the open quality backlog's most frequent rules, files and repositories,
/// over the repositories the caller sees.
pub(in crate::routes) async fn quality_overview(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
) -> ApiResult<Json<QualityOverview>> {
    Ok(Json(service::quality_overview(&state, &allowance).await?))
}

// ----------------------------------------------------------------------------------- the scorecards

/// `GET /api/v1/scorecards/global`: how many of the caller's targets read each grade, the weakest, and
/// the risk points of everything open — no grade of its own (decision 0036).
pub(in crate::routes) async fn portfolio(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
) -> ApiResult<Json<PortfolioScorecard>> {
    Ok(Json(service::portfolio(&state, &allowance).await?))
}

/// `GET /api/v1/scorecards/repositories/{id}`.
pub(in crate::routes) async fn repository_card(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<SecurityScorecard>> {
    let target = ScanTarget::Repository(RepositoryId(query_param::path_id(&raw)?));
    Ok(Json(
        service::target_card(&state, &allowance, target).await?,
    ))
}

/// `GET /api/v1/scorecards/containers/{id}`.
pub(in crate::routes) async fn container_card(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<SecurityScorecard>> {
    let target = ScanTarget::Container(ContainerId(query_param::path_id(&raw)?));
    Ok(Json(
        service::target_card(&state, &allowance, target).await?,
    ))
}

/// `GET /api/v1/scorecards/simulation`: **experimental**, administrators only — every visible target's,
/// project's and solution's score under the production formula beside a candidate's. Nothing is written.
/// Still narrowed to the caller, so the day the role admits a narrower reader nothing leaks.
pub(in crate::routes) async fn simulation(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<Administrator>,
    Params(query): Params<SimulationQuery>,
) -> ApiResult<Json<ScoreSimulation>> {
    let weights = Weights::try_from(query)?;
    Ok(Json(
        service::simulation(&state, &allowance, weights).await?,
    ))
}

// --------------------------------------------------------------------------------- the remediation

/// One target to narrow a remediation view to, or none — at most one.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::routes) struct RemediationQuery {
    repository_id: Option<i64>,
    container_id: Option<i64>,
    limit: Option<i64>,
    days: Option<i64>,
}

impl RemediationQuery {
    /// The target the view is narrowed to, if one is named — never both.
    fn target(&self) -> ApiResult<Option<ScanTarget>> {
        match (self.repository_id, self.container_id) {
            (Some(_), Some(_)) => Err(ApiError::bad_request(
                "Name a repository or an image, not both.",
            )),
            (Some(id), None) => Ok(Some(ScanTarget::Repository(RepositoryId(id)))),
            (None, Some(id)) => Ok(Some(ScanTarget::Container(ContainerId(id)))),
            (None, None) => Ok(None),
        }
    }
}

/// `GET /api/v1/remediation/debt`: the open, unsettled backlog costed, and the ten fixes worth most.
pub(in crate::routes) async fn debt(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<SecurityDebtReport>> {
    let target = query.target()?;
    Ok(Json(service::debt(&state, &allowance, target).await?))
}

/// `GET /api/v1/remediation/high-impact-fixes?limit=`: the work order alone, 1 to 50 lines (ten by
/// default).
pub(in crate::routes) async fn high_impact_fixes(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<Vec<remediation::HighImpactFix>>> {
    let wanted = remediation::fixes_wanted(query.limit)?;
    let target = query.target()?;
    Ok(Json(
        service::high_impact_fixes(&state, &allowance, target, wanted).await?,
    ))
}

/// `GET /api/v1/remediation/coverage`: what an upgrade can close, and which families it cannot.
pub(in crate::routes) async fn coverage(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<RemediationCoverage>> {
    let target = query.target()?;
    Ok(Json(service::coverage(&state, &allowance, target).await?))
}

/// `GET /api/v1/remediation/distribution?days=`: per severity, the share within the deadline, the median,
/// the ninetieth percentile and the open tail (90 days by default, 7 to 365).
pub(in crate::routes) async fn distribution(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<RemediationDistribution>> {
    let window = WindowDays::parse(query.days, 90, 7)?;
    let target = query.target()?;
    Ok(Json(
        service::distribution(&state, &allowance, target, window).await?,
    ))
}

// ------------------------------------------------------------------ a project's and a solution's

/// `GET /api/v1/projects/{id}/compliance` — a CI/CD contract: "Project not found." for a project that
/// does not exist and one the caller sees nothing of.
pub(in crate::routes) async fn project_compliance(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ScopeCompliance>> {
    let id = query_param::path_id(&raw)?;
    Ok(Json(
        service::project_compliance(&state, &allowance, id).await?,
    ))
}

/// `GET /api/v1/solutions/{id}/compliance` — a CI/CD contract: over the targets filed in the solution's
/// projects; "Solution not found." for one that does not exist and one the caller sees nothing of.
pub(in crate::routes) async fn solution_compliance(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ScopeCompliance>> {
    let id = query_param::path_id(&raw)?;
    Ok(Json(
        service::solution_compliance(&state, &allowance, id).await?,
    ))
}

// ----------------------------------------------------------------------------- the progression

/// `GET /api/v1/compliance/history`: every framework's monthly captures, each attributed to what plausibly
/// moved it. A governance reader's: a capture describes the whole estate as the deployment saw it, and
/// narrowing it per reader would give each a different past.
pub(in crate::routes) async fn compliance_history(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Vec<vectispire_domain::compliance::history::Series>>> {
    Ok(Json(service::compliance_history(&state).await?))
}
