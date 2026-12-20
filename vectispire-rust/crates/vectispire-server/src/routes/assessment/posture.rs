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

use crate::auth::{Administrator, AnyAccount, Caller, GovernanceReader, ReadScope};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::routes::compliance;
use crate::routes::get;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use std::collections::BTreeSet;
use vectispire_domain::compliance::SummaryScope;
use vectispire_domain::compliance::summary;
use vectispire_domain::day::Day;
use vectispire_domain::exports::cyclonedx::{ProjectNotFound, VisibleScope};
use vectispire_domain::issue::FindingType;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::posture::analytics::{self, PostureTrendAnalytics};
use vectispire_domain::posture::dashboard::{DashboardOverview, DashboardReads, RECENT_SCANS};
use vectispire_domain::posture::quality::QualityOverview;
use vectispire_domain::posture::release::{self, ReleaseCheck};
use vectispire_domain::posture::remediation::RemediationCoverageExt;
use vectispire_domain::posture::remediation::{
    self, LimitRefused, RemediationCoverage, RemediationDistribution, SecurityDebtReport,
};
use vectispire_domain::posture::security::SecurityOverview;
use vectispire_domain::posture::security::SecurityOverviewExt;
use vectispire_domain::posture::security::TargetView;
use vectispire_domain::posture::trends::{self, Trends, WindowDays, WindowRefused};
use vectispire_domain::query_param;
use vectispire_domain::scope::{self, Allowance, Scope, SolutionNotFound};
use vectispire_domain::scope_compliance::ScopeCompliance;
use vectispire_domain::scope_compliance::ScopeComplianceExt;
use vectispire_domain::scorecard::simulation::{ScoreSimulation, SimulationQuery, SimulationReads};
use vectispire_domain::scorecard::{
    self as cards, Names, PortfolioScorecard, ScopeReads, SecurityScorecard, Subject, Weights,
};
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_storage::{gate, issues, posture as store, scans, settings, solutions};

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

impl From<SolutionNotFound> for ApiError {
    fn from(error: SolutionNotFound) -> Self {
        Self::not_found(error.to_string())
    }
}

impl From<cards::simulation::WeightRefusal> for ApiError {
    fn from(error: cards::simulation::WeightRefusal) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// Each target's name of the moment.
async fn names(state: &AppState) -> ApiResult<Names> {
    Ok(Names(gate::target_names(&state.db).await?))
}

/// The open backlog past its deadlines, within `visible`.
async fn overdue(state: &AppState, visible: &Visibility) -> ApiResult<i64> {
    let sla = issues::remediation_sla(&state.db).await?;
    Ok(store::overdue(&state.db, visible, &sla, state.clock.now()).await?)
}

/// Where each visible target stands, judged by the gate.
async fn postures(
    state: &AppState,
    visible: &Visibility,
) -> ApiResult<Vec<summary::TargetPosture>> {
    let input = vectispire_storage::compliance::overview(&state.db, visible).await?;
    Ok(summary::overview(&input)?)
}

// ---------------------------------------------------------------------------------- the dashboard

/// `GET /api/v1/dashboard`: the gate's posture, the backlog by severity, the quality figure apart, the
/// failing targets and the latest scans — every one of them the caller's.
pub(in crate::routes) async fn dashboard(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<DashboardOverview>> {
    let visible = caller.allowance(&state).await?.visibility;
    let postures = postures(&state, &visible).await?;
    let window = ListWindow::new(i64::from(RECENT_SCANS), 0)?;
    let recent = scans::history(
        &state.db,
        &visible,
        None,
        None,
        &vectispire_domain::scan_history::ScanHistoryFilter::default(),
        window,
        scans::ScanOrder::default(),
    )
    .await?;
    Ok(Json(DashboardOverview::from(DashboardReads {
        postures: &postures,
        overdue: overdue(&state, &visible).await?,
        backlog_by_severity: store::backlog_by_severity(&state.db, &visible).await?,
        quality_total: store::open_of_type(&state.db, &visible, FindingType::Quality.wire_name())
            .await?,
        recent: &recent,
        names: &names(&state).await?,
    })))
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
    caller: Caller<AnyAccount>,
    Params(query): Params<DaysQuery>,
) -> ApiResult<Json<Trends>> {
    let window = WindowDays::parse(query.days, 90, 1)?;
    let visible = caller.allowance(&state).await?.visibility;
    let today = Day::of(state.clock.now());
    let since = today.minus_days(i64::from(window.get()) - 1).start();
    let lifespans = store::lifespans_since(&state.db, &visible, Some(since)).await?;
    let changed = settings::get(&state.db, trends::SCORE_FORMULA_CHANGED_ON).await?;
    Ok(Json(trends::over(
        &lifespans,
        today,
        window,
        trends::formula_changed_on(changed.as_deref()),
    )))
}

/// `GET /api/v1/dashboard/posture-analytics?days=`: the window's curve and mean times (30 days by
/// default, 7 to 365), and the all-time maturity ranking graded by the cards.
pub(in crate::routes) async fn posture_analytics(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<DaysQuery>,
) -> ApiResult<Json<PostureTrendAnalytics>> {
    let window = WindowDays::parse(query.days, 30, 7)?;
    let visible = caller.allowance(&state).await?.visibility;
    let now = state.clock.now();
    let issues =
        store::observations(&state.db, &visible, analytics::window_start(window, now)).await?;
    let graded = graded(&state, &visible).await?;
    let resolutions = store::resolutions(&state.db, &visible).await?;
    Ok(Json(analytics::calculate(
        window,
        now,
        &issues,
        &graded.whole.grades,
        &resolutions,
        &names(&state).await?,
    )))
}

/// Every visible target graded as its own card grades it, and the licence entries of the whole read.
struct Grading {
    whole: cards::Graded,
    licence_total: u64,
}

async fn graded(state: &AppState, visible: &Visibility) -> ApiResult<Grading> {
    let rows = store::grading_rows(&state.db, visible).await?;
    let completed = store::completed_targets(&state.db, visible).await?;
    let violations = store::violations(&state.db, visible).await?;
    Ok(Grading {
        whole: cards::grade_each(&rows, &completed, &violations.by_target),
        licence_total: violations.total,
    })
}

// --------------------------------------------------------------------------- security and quality

/// `GET /api/v1/security/overview`: every target the caller sees, judged by the gate as `POST /gate`
/// judges it.
pub(in crate::routes) async fn security_overview(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<SecurityOverview>> {
    let visible = caller.allowance(&state).await?.visibility;
    Ok(Json(SecurityOverview::of(
        &postures(&state, &visible).await?,
    )))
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
    caller: Caller<AnyAccount>,
    Path((kind, id)): Path<(String, segment::Id)>,
) -> ApiResult<Json<ReleaseCheck>> {
    let id = query_param::path_id(&id)?;
    let kind = TargetKind::from_wire(&kind).ok_or_else(|| {
        ApiError::bad_request(format!(
            "Unknown target kind: {}. Expected \"repository\" or \"container\".",
            kind.chars().take(64).collect::<String>()
        ))
    })?;
    let target = ScanTarget::of(kind, id);
    caller.allowance(&state).await?.visibility.require(target)?;
    let posture = postures(&state, &Visibility::only([target]))
        .await?
        .into_iter()
        .find(|posture| posture.target == target)
        .ok_or_else(|| ApiError::not_found(format!("No {} with id {id}.", kind.wire_name())))?;
    Ok(Json(ReleaseCheck {
        rules: release::rules_of(&posture.policy),
        target: TargetView::from(&posture),
    }))
}

/// `GET /api/v1/quality/overview`: the open quality backlog's most frequent rules, files and repositories,
/// over the repositories the caller sees.
pub(in crate::routes) async fn quality_overview(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<QualityOverview>> {
    let visible = caller.allowance(&state).await?.visibility;
    Ok(Json(store::quality(&state.db, &visible).await?))
}

// ----------------------------------------------------------------------------------- the scorecards

/// `GET /api/v1/scorecards/global`: how many of the caller's targets read each grade, the weakest, and
/// the risk points of everything open — no grade of its own (decision 0036).
pub(in crate::routes) async fn portfolio(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<PortfolioScorecard>> {
    let visible = caller.allowance(&state).await?.visibility;
    let names = names(&state).await?;
    let targets: BTreeSet<ScanTarget> = names
        .0
        .keys()
        .copied()
        .filter(|target| visible.permits(*target))
        .collect();
    let graded = graded(&state, &visible).await?;
    Ok(Json(cards::portfolio(
        &targets,
        &graded.whole,
        graded.licence_total,
        overdue(&state, &visible).await?,
        &names,
    )))
}

/// A target's own card — refused as a hidden target before anything about it is read, and an absent one
/// in the same words.
async fn target_card(
    state: &AppState,
    caller: &Caller<AnyAccount>,
    target: ScanTarget,
) -> ApiResult<Json<SecurityScorecard>> {
    let visible = caller.allowance(state).await?.visibility;
    visible.require(target)?;
    let names = names(state).await?;
    let name = names
        .0
        .get(&target)
        .cloned()
        .ok_or_else(|| ApiError::not_found("Target not found."))?;
    let only = Visibility::only([target]);
    let rows: Vec<_> = store::grading_rows(&state.db, &only)
        .await?
        .into_iter()
        .map(|r| r.row)
        .collect();
    let licences = store::violations(&state.db, &only)
        .await?
        .by_target
        .get(&target)
        .copied()
        .unwrap_or(0);
    Ok(Json(cards::target_card(
        Subject {
            id: target.id(),
            kind: target.kind().wire_name().to_owned(),
            name,
        },
        &rows,
        licences,
        store::has_completed_scan(&state.db, target).await?,
        overdue(state, &only).await?,
    )))
}

/// `GET /api/v1/scorecards/repositories/{id}`.
pub(in crate::routes) async fn repository_card(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<SecurityScorecard>> {
    let id = query_param::path_id(&raw)?;
    target_card(&state, &caller, ScanTarget::Repository(RepositoryId(id))).await
}

/// `GET /api/v1/scorecards/containers/{id}`.
pub(in crate::routes) async fn container_card(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<SecurityScorecard>> {
    let id = query_param::path_id(&raw)?;
    target_card(&state, &caller, ScanTarget::Container(ContainerId(id))).await
}

/// `GET /api/v1/scorecards/simulation`: **experimental**, administrators only — every visible target's,
/// project's and solution's score under the production formula beside a candidate's. Nothing is written.
/// Still narrowed to the caller, so the day the role admits a narrower reader nothing leaks.
pub(in crate::routes) async fn simulation(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Params(query): Params<SimulationQuery>,
) -> ApiResult<Json<ScoreSimulation>> {
    let weights = Weights::try_from(query)?;
    let allowance = caller.allowance(&state).await?;
    let visible = &allowance.visibility;
    let estate = solutions::estate(&state.db).await?;
    let reads = SimulationReads {
        rows: store::grading_rows(&state.db, visible).await?,
        completed: store::completed_targets(&state.db, visible).await?,
        violations: store::violations(&state.db, visible).await?.by_target,
        names: names(&state).await?,
        scopes: scope::visible_scopes(
            &estate,
            Allowance {
                visibility: visible,
                granted_projects: &allowance.granted_projects,
            },
        ),
    };
    Ok(Json(cards::simulation::simulate(&reads, weights)))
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

/// The visibility a remediation view is computed over: the caller's, or one target of it — refused as
/// absent when hidden.
async fn remediation_scope(
    state: &AppState,
    caller: &Caller<AnyAccount>,
    query: &RemediationQuery,
) -> ApiResult<Visibility> {
    let visible = caller.allowance(state).await?.visibility;
    let target = match (query.repository_id, query.container_id) {
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "Name a repository or an image, not both.",
            ));
        }
        (Some(id), None) => Some(ScanTarget::Repository(RepositoryId(id))),
        (None, Some(id)) => Some(ScanTarget::Container(ContainerId(id))),
        (None, None) => None,
    };
    match target {
        None => Ok(visible),
        Some(target) => {
            visible.require(target)?;
            Ok(Visibility::only([target]))
        }
    }
}

/// The ranked fixes, at most `wanted`.
async fn ranked_fixes(
    state: &AppState,
    visible: &Visibility,
    wanted: u32,
) -> ApiResult<Vec<remediation::HighImpactFix>> {
    let ranked = remediation::ranked(store::package_weights(&state.db, visible).await?, wanted);
    let packages: Vec<String> = ranked.iter().map(|w| w.package_name.clone()).collect();
    let details = store::package_details(&state.db, visible, &packages).await?;
    Ok(remediation::fixes(&ranked, &details, &names(state).await?))
}

/// `GET /api/v1/remediation/debt`: the open, unsettled backlog costed, and the ten fixes worth most.
pub(in crate::routes) async fn debt(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<SecurityDebtReport>> {
    let visible = remediation_scope(&state, &caller, &query).await?;
    let fixes = ranked_fixes(&state, &visible, remediation::MOST_LEVERAGE).await?;
    Ok(Json(remediation::debt(
        &store::severity_type_counts(&state.db, &visible).await?,
        fixes,
    )))
}

/// `GET /api/v1/remediation/high-impact-fixes?limit=`: the work order alone, 1 to 50 lines (ten by
/// default).
pub(in crate::routes) async fn high_impact_fixes(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<Vec<remediation::HighImpactFix>>> {
    let wanted = remediation::fixes_wanted(query.limit)?;
    let visible = remediation_scope(&state, &caller, &query).await?;
    Ok(Json(ranked_fixes(&state, &visible, wanted).await?))
}

/// `GET /api/v1/remediation/coverage`: what an upgrade can close, and which families it cannot.
pub(in crate::routes) async fn coverage(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<RemediationCoverage>> {
    let visible = remediation_scope(&state, &caller, &query).await?;
    Ok(Json(RemediationCoverage::of(
        &store::open_families(&state.db, &visible).await?,
    )))
}

/// `GET /api/v1/remediation/distribution?days=`: per severity, the share within the deadline, the median,
/// the ninetieth percentile and the open tail (90 days by default, 7 to 365).
pub(in crate::routes) async fn distribution(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
    Params(query): Params<RemediationQuery>,
) -> ApiResult<Json<RemediationDistribution>> {
    let window = WindowDays::parse(query.days, 90, 7)?;
    let visible = remediation_scope(&state, &caller, &query).await?;
    Ok(Json(distribution_of(&state, &visible, window).await?))
}

/// The distribution over `visible` — the route's and the evidence bundle's.
pub(crate) async fn distribution_of(
    state: &AppState,
    visible: &Visibility,
    window: WindowDays,
) -> ApiResult<RemediationDistribution> {
    let now = state.clock.now();
    let sla = issues::remediation_sla(&state.db).await?;
    let since = analytics::window_start(window, now);
    Ok(remediation::distribution(
        window,
        &sla,
        &store::resolved_durations(&state.db, visible, since).await?,
        &store::open_backlog(&state.db, visible, &sla, now).await?,
    ))
}

// ------------------------------------------------------------------ a project's and a solution's

/// The scope's compliance and score, both over its visible targets.
async fn scope_compliance(state: &AppState, scope: &Scope) -> ApiResult<Json<ScopeCompliance>> {
    let visible = scope.visibility();
    let summary = compliance::estate(state, &visible)
        .await?
        .summary(SummaryScope::Estate);
    let reads = ScopeReads {
        rows: store::grading_rows(&state.db, &visible).await?,
        violations: store::violations(&state.db, &visible).await?.by_target,
        completed: store::completed_targets(&state.db, &visible).await?,
        overdue: overdue(state, &visible).await?,
        names: names(state).await?,
    };
    Ok(Json(ScopeCompliance::of(
        scope,
        summary,
        cards::scope_card(scope, &reads),
    )))
}

/// `GET /api/v1/projects/{id}/compliance` — a CI/CD contract: "Project not found." for a project that
/// does not exist and one the caller sees nothing of.
pub(in crate::routes) async fn project_compliance(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ScopeCompliance>> {
    let id = query_param::path_id(&raw)?;
    let allowance = caller.allowance(&state).await?;
    let members = solutions::project(&state.db, id)
        .await?
        .ok_or(ProjectNotFound)?;
    let project = VisibleScope::require(
        id,
        Some(members.row.name.clone()),
        &members.targets(),
        &allowance.visibility,
        allowance.granted_projects.contains(&id),
    )?;
    scope_compliance(&state, &Scope::from(project)).await
}

/// `GET /api/v1/solutions/{id}/compliance` — a CI/CD contract: over the targets filed in the solution's
/// projects; "Solution not found." for one that does not exist and one the caller sees nothing of.
pub(in crate::routes) async fn solution_compliance(
    State(state): State<AppState>,
    caller: Caller<AnyAccount, ReadScope>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ScopeCompliance>> {
    let id = query_param::path_id(&raw)?;
    let allowance = caller.allowance(&state).await?;
    let estate = solutions::estate(&state.db).await?;
    let solution = scope::solution(
        &estate,
        id,
        Allowance {
            visibility: &allowance.visibility,
            granted_projects: &allowance.granted_projects,
        },
    )?;
    scope_compliance(&state, &solution).await
}

// ----------------------------------------------------------------------------- the progression

/// `GET /api/v1/compliance/history`: every framework's monthly captures, each attributed to what plausibly
/// moved it. A governance reader's: a capture describes the whole estate as the deployment saw it, and
/// narrowing it per reader would give each a different past.
pub(in crate::routes) async fn compliance_history(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Vec<vectispire_domain::compliance::history::Series>>> {
    let snapshots = vectispire_storage::compliance_history::snapshots(&state.db).await?;
    Ok(Json(vectispire_domain::compliance::history::history(
        &snapshots,
    )))
}
