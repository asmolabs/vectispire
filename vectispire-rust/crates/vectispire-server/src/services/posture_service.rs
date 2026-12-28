//! The posture views' reads — what `routes::posture` calls (Java's `DashboardService`, `ScorecardService`,
//! `SecurityDebtService`, `QualityService`, `ScopeComplianceService`).
//!
//! **Every figure is narrowed to what the caller sees before it is computed**: each function takes the
//! [`Allowance`] the request was admitted with and hands its visibility to the statement; one naming a target
//! refuses it with `visibility.require(target)?` — 404, never 403 — before anything is read about it.

use crate::compliance_service;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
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
    self, RemediationCoverage, RemediationDistribution, SecurityDebtReport,
};
use vectispire_domain::posture::security::SecurityOverview;
use vectispire_domain::posture::security::SecurityOverviewExt;
use vectispire_domain::posture::security::TargetView;
use vectispire_domain::posture::trends::{self, Trends, WindowDays};
use vectispire_domain::scope::{self, Scope, SolutionNotFound};
use vectispire_domain::scope_compliance::ScopeCompliance;
use vectispire_domain::scope_compliance::ScopeComplianceExt;
use vectispire_domain::scorecard::simulation::{ScoreSimulation, SimulationReads};
use vectispire_domain::scorecard::{
    self as cards, Names, PortfolioScorecard, ScopeReads, SecurityScorecard, Subject, Weights,
};
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{gate, issues, posture as store, scans, settings, solutions};

impl From<SolutionNotFound> for ApiError {
    fn from(error: SolutionNotFound) -> Self {
        Self::not_found(error.to_string())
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

/// The gate's posture, the backlog by severity, the quality figure apart, the failing targets and the latest
/// scans — every one of them the caller's.
pub(crate) async fn dashboard(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<DashboardOverview> {
    let visible = &allowance.visibility;
    let postures = postures(state, visible).await?;
    let window = ListWindow::new(i64::from(RECENT_SCANS), 0)?;
    let recent = scans::history(
        &state.db,
        visible,
        None,
        None,
        &vectispire_domain::scan_history::ScanHistoryFilter::default(),
        window,
        scans::ScanOrder::default(),
    )
    .await?;
    Ok(DashboardOverview::from(DashboardReads {
        postures: &postures,
        overdue: overdue(state, visible).await?,
        backlog_by_severity: store::backlog_by_severity(&state.db, visible).await?,
        quality_total: store::open_of_type(&state.db, visible, FindingType::Quality.wire_name())
            .await?,
        recent: &recent,
        names: &names(state).await?,
    }))
}

/// The backlog's three series over `window` UTC days, and the mean time to resolve what was resolved in
/// them.
pub(crate) async fn trends(
    state: &AppState,
    allowance: &Allowance,
    window: WindowDays,
) -> ApiResult<Trends> {
    let today = Day::of(state.clock.now());
    let since = today.minus_days(i64::from(window.get()) - 1).start();
    let lifespans = store::lifespans_since(&state.db, &allowance.visibility, Some(since)).await?;
    let changed = settings::get(&state.db, trends::SCORE_FORMULA_CHANGED_ON).await?;
    Ok(trends::over(
        &lifespans,
        today,
        window,
        trends::formula_changed_on(changed.as_deref()),
    ))
}

/// The window's curve and mean times, and the all-time maturity ranking graded by the cards.
pub(crate) async fn posture_analytics(
    state: &AppState,
    allowance: &Allowance,
    window: WindowDays,
) -> ApiResult<PostureTrendAnalytics> {
    let visible = &allowance.visibility;
    let now = state.clock.now();
    let issues =
        store::observations(&state.db, visible, analytics::window_start(window, now)).await?;
    let graded = graded(state, visible).await?;
    let resolutions = store::resolutions(&state.db, visible).await?;
    Ok(analytics::calculate(
        window,
        now,
        &issues,
        &graded.whole.grades,
        &resolutions,
        &names(state).await?,
    ))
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

/// Every target the caller sees, judged by the gate as `POST /gate` judges it.
pub(crate) async fn security_overview(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<SecurityOverview> {
    Ok(SecurityOverview::of(
        &postures(state, &allowance.visibility).await?,
    ))
}

/// "Can I release?" — one target's line of the security overview, and the rules it was judged by.
///
/// **The one read of governance a developer has, and only for a target they already see**: the rules, never who
/// set them or the note left with them, and a target out of sight answers 404 as an absent one does, before
/// anything about it is read. No verdict is recorded: this is the overview's reading, which records none either —
/// the register holds what a pipeline was answered, not what somebody looked at.
pub(crate) async fn release(
    state: &AppState,
    allowance: &Allowance,
    target: ScanTarget,
) -> ApiResult<ReleaseCheck> {
    allowance.visibility.require(target)?;
    let posture = postures(state, &Visibility::only([target]))
        .await?
        .into_iter()
        .find(|posture| posture.target == target)
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "No {} with id {}.",
                target.kind().wire_name(),
                target.id()
            ))
        })?;
    Ok(ReleaseCheck {
        rules: release::rules_of(&posture.policy),
        target: TargetView::from(&posture),
    })
}

/// The open quality backlog's most frequent rules, files and repositories, over the repositories the caller
/// sees.
pub(crate) async fn quality_overview(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<QualityOverview> {
    Ok(store::quality(&state.db, &allowance.visibility).await?)
}

// ----------------------------------------------------------------------------------- the scorecards

/// How many of the caller's targets read each grade, the weakest, and the risk points of everything open —
/// no grade of its own (decision 0036).
pub(crate) async fn portfolio(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<PortfolioScorecard> {
    let visible = &allowance.visibility;
    let names = names(state).await?;
    let targets: BTreeSet<ScanTarget> = names
        .0
        .keys()
        .copied()
        .filter(|target| visible.permits(*target))
        .collect();
    let graded = graded(state, visible).await?;
    Ok(cards::portfolio(
        &targets,
        &graded.whole,
        graded.licence_total,
        overdue(state, visible).await?,
        &names,
    ))
}

/// A target's own card — refused as a hidden target before anything about it is read, and an absent one
/// in the same words.
pub(crate) async fn target_card(
    state: &AppState,
    allowance: &Allowance,
    target: ScanTarget,
) -> ApiResult<SecurityScorecard> {
    allowance.visibility.require(target)?;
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
    Ok(cards::target_card(
        Subject {
            id: target.id(),
            kind: target.kind().wire_name().to_owned(),
            name,
        },
        &rows,
        licences,
        store::has_completed_scan(&state.db, target).await?,
        overdue(state, &only).await?,
    ))
}

/// **Experimental**: every visible target's, project's and solution's score under the production formula
/// beside a candidate's. Nothing is written. Still narrowed to the caller, so the day the role admits a
/// narrower reader nothing leaks.
pub(crate) async fn simulation(
    state: &AppState,
    allowance: &Allowance,
    weights: Weights,
) -> ApiResult<ScoreSimulation> {
    let visible = &allowance.visibility;
    let estate = solutions::estate(&state.db).await?;
    let reads = SimulationReads {
        rows: store::grading_rows(&state.db, visible).await?,
        completed: store::completed_targets(&state.db, visible).await?,
        violations: store::violations(&state.db, visible).await?.by_target,
        names: names(state).await?,
        scopes: scope::visible_scopes(
            &estate,
            scope::Allowance {
                visibility: visible,
                granted_projects: &allowance.granted_projects,
            },
        ),
    };
    Ok(cards::simulation::simulate(&reads, weights))
}

// --------------------------------------------------------------------------------- the remediation

/// The visibility a remediation view is computed over: the caller's, or one target of it — refused as
/// absent when hidden.
fn remediation_scope(allowance: &Allowance, target: Option<ScanTarget>) -> ApiResult<Visibility> {
    match target {
        None => Ok(allowance.visibility.clone()),
        Some(target) => {
            allowance.visibility.require(target)?;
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

/// The open, unsettled backlog costed, and the ten fixes worth most — of the caller's estate, or of `target`.
pub(crate) async fn debt(
    state: &AppState,
    allowance: &Allowance,
    target: Option<ScanTarget>,
) -> ApiResult<SecurityDebtReport> {
    let visible = remediation_scope(allowance, target)?;
    let fixes = ranked_fixes(state, &visible, remediation::MOST_LEVERAGE).await?;
    Ok(remediation::debt(
        &store::severity_type_counts(&state.db, &visible).await?,
        fixes,
    ))
}

/// The work order alone, at most `wanted` lines.
pub(crate) async fn high_impact_fixes(
    state: &AppState,
    allowance: &Allowance,
    target: Option<ScanTarget>,
    wanted: u32,
) -> ApiResult<Vec<remediation::HighImpactFix>> {
    let visible = remediation_scope(allowance, target)?;
    ranked_fixes(state, &visible, wanted).await
}

/// What an upgrade can close, and which families it cannot.
pub(crate) async fn coverage(
    state: &AppState,
    allowance: &Allowance,
    target: Option<ScanTarget>,
) -> ApiResult<RemediationCoverage> {
    let visible = remediation_scope(allowance, target)?;
    Ok(RemediationCoverage::of(
        &store::open_families(&state.db, &visible).await?,
    ))
}

/// Per severity, the share within the deadline, the median, the ninetieth percentile and the open tail.
pub(crate) async fn distribution(
    state: &AppState,
    allowance: &Allowance,
    target: Option<ScanTarget>,
    window: WindowDays,
) -> ApiResult<RemediationDistribution> {
    let visible = remediation_scope(allowance, target)?;
    distribution_of(state, &visible, window).await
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
async fn scope_compliance(state: &AppState, scope: &Scope) -> ApiResult<ScopeCompliance> {
    let visible = scope.visibility();
    let summary = compliance_service::estate(state, &visible)
        .await?
        .summary(SummaryScope::Estate);
    let reads = ScopeReads {
        rows: store::grading_rows(&state.db, &visible).await?,
        violations: store::violations(&state.db, &visible).await?.by_target,
        completed: store::completed_targets(&state.db, &visible).await?,
        overdue: overdue(state, &visible).await?,
        names: names(state).await?,
    };
    Ok(ScopeCompliance::of(
        scope,
        summary,
        cards::scope_card(scope, &reads),
    ))
}

/// A project's compliance — a CI/CD contract: "Project not found." for a project that does not exist and one
/// the caller sees nothing of.
pub(crate) async fn project_compliance(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<ScopeCompliance> {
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
    scope_compliance(state, &Scope::from(project)).await
}

/// A solution's compliance — a CI/CD contract: over the targets filed in the solution's projects; "Solution
/// not found." for one that does not exist and one the caller sees nothing of.
pub(crate) async fn solution_compliance(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<ScopeCompliance> {
    let estate = solutions::estate(&state.db).await?;
    let solution = scope::solution(
        &estate,
        id,
        scope::Allowance {
            visibility: &allowance.visibility,
            granted_projects: &allowance.granted_projects,
        },
    )?;
    scope_compliance(state, &solution).await
}

// ----------------------------------------------------------------------------- the progression

/// Every framework's monthly captures, each attributed to what plausibly moved it.
pub(crate) async fn compliance_history(
    state: &AppState,
) -> ApiResult<Vec<vectispire_domain::compliance::history::Series>> {
    let snapshots = vectispire_storage::compliance_history::snapshots(&state.db).await?;
    Ok(vectispire_domain::compliance::history::history(&snapshots))
}
