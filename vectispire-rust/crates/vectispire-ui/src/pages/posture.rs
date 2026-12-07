//! The posture screens: the security overview (every target judged by the gate), the quality backlog's
//! shape, the scorecards (the grades' distribution, one target's card, an administrator's simulation), the
//! posture over time with the maturity ranking, and a project's or a solution's compliance and score.
//! Every figure is the server's, narrowed to the reader; the recommendations are said in the reader's
//! language from the card's figures, in the card's order.

use super::dashboard::{GradeDistribution, kind_word, rule_word};
use super::failure_text;
use super::{ComplianceMatrix, FrameworkControls};
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::posture::{self as words, Words};
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::posture::analytics::TargetMaturityScore;
use vectispire_domain::posture::quality::{Bucket, QualityOverview};
use vectispire_domain::posture::security::{ObservationView, PolicyView, TargetView};
use vectispire_domain::scope::{ScopeCompliance, ScopeKind};
use vectispire_domain::scorecard::SecurityScorecard;
use vectispire_domain::scorecard::simulation::{ScoreSimulation, SimulationQuery};
use vectispire_domain::target::ScanTarget;

const fn observation_word(lang: Lang, observation: ObservationView) -> &'static str {
    match observation {
        ObservationView::Ok => Words::ObservationOk,
        ObservationView::NeverScanned => Words::ObservationNeverScanned,
        ObservationView::LastScanFailed => Words::ObservationLastScanFailed,
        ObservationView::InProgress => Words::ObservationInProgress,
    }
    .get(lang)
}

fn policy_word(lang: Lang, policy: &PolicyView) -> String {
    let version = policy
        .version
        .map_or_else(|| "?".to_owned(), |v| v.to_string());
    match policy.source.as_str() {
        "built-in" => Words::PolicyBuiltIn.get(lang).to_owned(),
        "target" => fill(Words::PolicyTarget.get(lang), &[("version", &version)]),
        "global" => fill(Words::PolicyGlobal.get(lang), &[("version", &version)]),
        other => other.to_owned(),
    }
}

/// Every target the reader sees, judged by the gate — a pure component. `on_card` opens a target's card.
#[component]
pub fn SecurityTable(
    lang: Lang,
    targets: Vec<TargetView>,
    on_card: EventHandler<ScanTarget>,
) -> Element {
    let l = lang;
    rsx! {
        table {
            thead { tr {
                th { {Words::ColTarget.get(l)} }
                th { {Words::ColKind.get(l)} }
                th { {Words::ColVerdict.get(l)} }
                th { {Words::ColPolicy.get(l)} }
                th { {Words::ColObservation.get(l)} }
                th { {Words::ColLastScan.get(l)} }
                th { {Words::ColViolations.get(l)} }
                th {}
            } }
            tbody {
                for row in targets {
                    tr { key: "{row.kind.wire_name()}-{row.target_id}",
                        td { "{row.name}" }
                        td { {kind_word(l, row.kind)} }
                        td { class: if row.passed { "passed" } else { "failed" },
                            {if row.passed { Words::Passed.get(l) } else { Words::Failed.get(l) }} }
                        td { {policy_word(l, &row.policy)} }
                        td { {observation_word(l, row.observation)} }
                        td { {row.last_scan_at.map(|at| at.display_seconds()).unwrap_or_else(|| Words::Dash.get(l).to_owned())} }
                        td {
                            for (i, violation) in row.verdict.violations.iter().enumerate() {
                                span { key: "{i}", class: "rule-{violation.rule}", {rule_word(l, violation)} " " }
                            }
                        }
                        td { button { r#type: "button", onclick: {
                            let target = ScanTarget::of(row.kind, row.target_id);
                            move |_| on_card.call(target)
                        }, {Words::Open.get(l)} } }
                    }
                }
            }
        }
    }
}

/// A card's recommendations in the reader's language, in the card's own order.
#[must_use]
pub fn recommendations(lang: Lang, card: &SecurityScorecard) -> Vec<String> {
    let count = |n: u64| n.to_string();
    let mut said = Vec::new();
    if card.license_violation_count > 0 {
        said.push(fill(
            Words::RecommendLicences.get(lang),
            &[("count", &count(card.license_violation_count))],
        ));
    }
    if !card.has_attestation {
        said.push(Words::RecommendScan.get(lang).to_owned());
    }
    if card.open_kev_count > 0 {
        said.push(fill(
            Words::RecommendKev.get(lang),
            &[("count", &count(card.open_kev_count))],
        ));
    }
    if card.open_critical_count > 0 {
        said.push(fill(
            Words::RecommendCritical.get(lang),
            &[("count", &count(card.open_critical_count))],
        ));
    }
    if card.open_high_count > 0 {
        said.push(fill(
            Words::RecommendHigh.get(lang),
            &[("count", &count(card.open_high_count))],
        ));
    }
    if card.overdue_count > 0 {
        said.push(fill(
            Words::RecommendOverdue.get(lang),
            &[("count", &card.overdue_count.to_string())],
        ));
    }
    let never = card.total_targets.saturating_sub(card.observed_targets);
    if card.observed_targets > 0 && never > 0 {
        said.insert(
            0,
            fill(
                Words::RecommendCoverage.get(lang),
                &[
                    ("never", &never.to_string()),
                    ("observed", &card.observed_targets.to_string()),
                    ("total", &card.total_targets.to_string()),
                ],
            ),
        );
    }
    if said.is_empty() {
        said.push(Words::RecommendMaintain.get(lang).to_owned());
    }
    said
}

/// One card: the score and grade — or no data, never a hundred — the open figures, the coverage, the
/// weakest link of a scope, and what to do.
#[component]
pub fn ScorecardPanel(lang: Lang, card: SecurityScorecard) -> Element {
    let l = lang;
    let name = card.target_name.clone().unwrap_or_default();
    rsx! {
        article { class: "scorecard grade-{card.grade}",
            h3 { {fill(Words::CardOf.get(l), &[("name", &name)])} }
            p { class: "grade",
                strong { {words::grade(l, card.grade)} }
                if let Some(score) = card.score { " — {score}/100" }
                if let Some(points) = card.risk_points { " · " {Words::ColRiskPoints.get(l)} " {points:.1}" }
            }
            p { {fill(Words::CardOpen.get(l), &[
                ("critical", &card.open_critical_count.to_string()),
                ("high", &card.open_high_count.to_string()),
                ("kev", &card.open_kev_count.to_string()),
                ("overdue", &card.overdue_count.to_string()),
                ("licences", &card.license_violation_count.to_string()),
            ])} }
            p { {fill(Words::CardCoverage.get(l), &[
                ("observed", &card.observed_targets.to_string()),
                ("total", &card.total_targets.to_string()),
            ])} }
            if let Some(weakest) = &card.weakest_target {
                p { {fill(Words::WeakestTarget.get(l), &[("name", &weakest.target_name), ("score", &weakest.score.to_string())])} }
            }
            h4 { {Words::Recommendations.get(l)} }
            ul { for (i, line) in recommendations(l, &card).into_iter().enumerate() { li { key: "{i}", "{line}" } } }
        }
    }
}

#[component]
pub fn Security() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let overview = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.security_overview(&token).await }
        }
    });
    let mut chosen = use_signal(|| None::<ScanTarget>);
    let card = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let target = chosen();
            async move {
                match target {
                    Some(target) => Some(api.scorecard(&token, target).await),
                    None => None,
                }
            }
        }
    });
    rsx! {
        section {
            h1 { {Words::SecurityTitle.get(l)} }
            p { class: "subtitle", {Words::SecuritySubtitle.get(l)} }
            match &*overview.read() {
                None => rsx! { p { {Words::Loading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {Words::LoadFailed.get(l)} " " {failure_text(l, failure)} } },
                Some(Ok(overview)) => rsx! {
                    super::dashboard::PostureBanner { lang: l, posture: vectispire_domain::posture::dashboard::Posture { counts: overview.counts, overdue_count: 0 } }
                    SecurityTable { lang: l, targets: overview.targets.clone(), on_card: move |target| chosen.set(Some(target)) }
                },
            }
            match &*card.read() {
                Some(Some(Ok(card))) => rsx! { ScorecardPanel { lang: l, card: card.clone() } },
                Some(Some(Err(failure))) => rsx! { p { class: "error", {failure_text(l, failure)} } },
                _ => rsx! {},
            }
        }
    }
}

fn buckets(lang: Lang, title: Words, rows: &[Bucket]) -> Element {
    let l = lang;
    rsx! {
        h2 { {title.get(l)} }
        if rows.is_empty() { p { {Words::Nothing.get(l)} } }
        ol { for (i, row) in rows.iter().enumerate() { li { key: "{i}", code { "{row.label}" } " — " strong { "{row.count}" } } } }
    }
}

/// The quality backlog's shape — a pure component.
#[component]
pub fn QualityLists(lang: Lang, overview: QualityOverview) -> Element {
    let l = lang;
    rsx! {
        p { {fill(Words::QualityFigures.get(l), &[
            ("open", &overview.open_count.to_string()),
            ("rules", &overview.rule_count.to_string()),
            ("files", &overview.file_count.to_string()),
        ])} }
        {buckets(l, Words::QualityTopRules, &overview.top_rules)}
        {buckets(l, Words::QualityTopFiles, &overview.top_files)}
        {buckets(l, Words::QualityTopTargets, &overview.top_targets)}
    }
}

#[component]
pub fn Quality() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let overview = use_resource(move || {
        let api = api.clone();
        let token = token();
        async move { api.quality_overview(&token).await }
    });
    rsx! {
        section {
            h1 { {Words::QualityTitle.get(l)} }
            p { class: "subtitle", {Words::QualitySubtitle.get(l)} }
            match &*overview.read() {
                None => rsx! { p { {Words::Loading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {failure_text(l, failure)} } },
                Some(Ok(overview)) => rsx! { QualityLists { lang: l, overview: overview.clone() } },
            }
        }
    }
}

/// The maturity ranking: each target's card grade, what it closed and how fast — a pure component.
#[component]
pub fn Scoreboard(lang: Lang, rows: Vec<TargetMaturityScore>) -> Element {
    let l = lang;
    let dash = Words::Dash.get(l);
    rsx! {
        table {
            thead { tr {
                th { {Words::ColTarget.get(l)} }
                th { {Words::ColGrade.get(l)} }
                th { {Words::ColScore.get(l)} }
                th { {Words::ColRiskPoints.get(l)} }
                th { {words::severity(l, vectispire_domain::issue::Severity::Critical)} }
                th { {words::severity(l, vectispire_domain::issue::Severity::High)} }
                th { {Words::ColResolved.get(l)} }
                th { {Words::ColMttr.get(l)} }
            } }
            tbody {
                for row in rows {
                    tr { key: "{row.target_kind.wire_name()}-{row.target_id}",
                        td { "{row.target_name}" " (" {kind_word(l, row.target_kind)} ")" }
                        td { class: "grade-{row.maturity_grade}", {words::grade(l, row.maturity_grade)} }
                        td { {row.security_score.map_or_else(|| dash.to_owned(), |s| s.to_string())} }
                        td { {row.risk_points.map_or_else(|| dash.to_owned(), |p| format!("{p:.1}"))} }
                        td { "{row.open_critical}" }
                        td { "{row.open_high}" }
                        td { "{row.total_resolved}" }
                        td { {row.target_mttr_days.map_or_else(|| dash.to_owned(), |d| format!("{d:.1}"))} }
                    }
                }
            }
        }
    }
}

#[component]
pub fn PostureAnalytics() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let mut days = use_signal(|| 30_u32);
    let analytics = use_resource(move || {
        let api = api.clone();
        let token = token();
        let days = days();
        async move { api.posture_analytics(&token, days).await }
    });
    rsx! {
        section {
            h1 { {Words::AnalyticsTitle.get(l)} }
            nav { class: "window",
                for choice in [30_u32, 90, 365] {
                    button { key: "{choice}", r#type: "button", aria_pressed: days() == choice, onclick: move |_| days.set(choice),
                        {fill(Words::TrendDays.get(l), &[("days", &choice.to_string())])} }
                }
            }
            match &*analytics.read() {
                None => rsx! { p { {Words::Loading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {failure_text(l, failure)} } },
                Some(Ok(a)) => rsx! {
                    p { {fill(Words::AnalyticsFigures.get(l), &[
                        ("opened", &a.total_opened_in_window.to_string()),
                        ("resolved", &a.total_resolved_in_window.to_string()),
                        ("days", &a.window_days.to_string()),
                        ("rate", &format!("{:.1}", a.net_resolution_rate_percentage)),
                        ("mttr", &a.overall_mttr_days.map_or_else(|| Words::Dash.get(l).to_owned(), |d| format!("{d:.1}"))),
                    ])} }
                    h2 { {Words::ScoreboardTitle.get(l)} }
                    Scoreboard { lang: l, rows: a.target_scoreboard.clone() }
                },
            }
        }
    }
}

/// The simulation's two columns per target and per scope — a pure component.
#[component]
pub fn SimulationTable(lang: Lang, simulation: ScoreSimulation) -> Element {
    let l = lang;
    let dash = Words::Dash.get(l);
    let score = move |s: Option<i64>| s.map_or_else(|| dash.to_owned(), |s| s.to_string());
    rsx! {
        table {
            thead { tr {
                th { {Words::ColTarget.get(l)} }
                th { {Words::SimulationCurrent.get(l)} }
                th { {Words::SimulationCandidate.get(l)} }
                th { {Words::ColRiskPoints.get(l)} }
            } }
            tbody {
                for row in simulation.targets.iter() {
                    tr { key: "{row.target_kind}-{row.target_id}",
                        td { "{row.target_name}" }
                        td { {words::grade(l, row.current_grade)} " " {score(row.current_score)} }
                        td { {words::grade(l, row.candidate_grade)} " " {score(row.candidate_score)} }
                        td { {row.candidate_risk_points.map_or_else(|| dash.to_owned(), |p| format!("{p:.1}"))} }
                    }
                }
            }
        }
        h3 { {Words::SimulationScopes.get(l)} }
        table {
            thead { tr {
                th { {Words::ColTarget.get(l)} }
                th { {Words::SimulationCurrent.get(l)} }
                th { {Words::SimulationCandidate.get(l)} }
                th { {Words::SimulationWeakest.get(l)} }
            } }
            tbody {
                for row in simulation.scopes.iter() {
                    tr { key: "{row.kind}-{row.id}",
                        td { "{row.name}" if row.partial { " (" {Words::SimulationPartial.get(l)} ")" } }
                        td { {words::grade(l, row.current_grade)} " " {score(row.current_score)} }
                        td { {words::grade(l, row.candidate_grade)} " " {score(row.candidate_score)} }
                        td { {words::grade(l, row.weakest_grade)} " " {score(row.weakest_score)} }
                    }
                }
            }
        }
    }
}

/// A weight typed by an administrator: empty is the production one; anything unreadable is sent as is
/// for the server to refuse in words.
fn weight(text: &str) -> Option<f64> {
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.parse().unwrap_or(f64::NAN))
    }
}

#[component]
pub fn Scorecards() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let administers = session().is_some_and(|s| s.can_administer());
    let portfolio = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.portfolio(&token).await }
        }
    });
    let mut fields = use_signal(|| [const { String::new() }; 7]);
    let mut simulated = use_signal(|| None::<Result<ScoreSimulation, String>>);
    let run = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let f = fields();
            let query = SimulationQuery {
                exploited: weight(&f[0]),
                critical: weight(&f[1]),
                high: weight(&f[2]),
                medium: weight(&f[3]),
                low: weight(&f[4]),
                licence: weight(&f[5]),
                k: weight(&f[6]),
            };
            spawn(async move {
                let answer = api.simulation(&token(), &query).await;
                simulated.set(Some(answer.map_err(|failure| failure_text(l, &failure))));
            });
        }
    };
    let tree = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.solution_tree(&token).await }
        }
    });
    let names = [
        "exploited",
        "critical",
        "high",
        "medium",
        "low",
        "licence",
        "k",
    ];
    rsx! {
        section {
            h1 { {Words::ScorecardsTitle.get(l)} }
            p { class: "subtitle", {Words::ScorecardsSubtitle.get(l)} }
            match &*portfolio.read() {
                None => rsx! { p { {Words::Loading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {failure_text(l, failure)} } },
                Some(Ok(portfolio)) => rsx! { GradeDistribution { lang: l, portfolio: portfolio.clone() } },
            }
            if let Some(Ok(tree)) = &*tree.read() {
                h2 { {Words::SimulationScopes.get(l)} }
                ul { class: "scopes",
                    for solution in tree.solutions.iter() {
                        li { key: "s{solution.id}",
                            Link { to: Route::SolutionCompliance { id: solution.id }, "{solution.name}" }
                            ul {
                                for project in solution.projects.iter() {
                                    li { key: "p{project.id}",
                                        Link { to: Route::ProjectCompliance { id: project.id }, "{project.name}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if administers {
                h2 { {Words::SimulationTitle.get(l)} }
                p { class: "hint", {Words::SimulationHint.get(l)} }
                form { onsubmit: run,
                    for (i, name) in names.iter().enumerate() {
                        label { key: "{name}", "{name} "
                            input { r#type: "text", inputmode: "decimal", value: "{fields()[i]}",
                                oninput: move |e| fields.with_mut(|f| f[i] = e.value()) }
                        }
                    }
                    button { r#type: "submit", {Words::SimulationRun.get(l)} }
                }
                match simulated() {
                    Some(Ok(simulation)) => rsx! { SimulationTable { lang: l, simulation } },
                    Some(Err(message)) => rsx! { p { class: "error", role: "alert", "{message}" } },
                    None => rsx! {},
                }
            }
        }
    }
}

/// A project's or a solution's compliance and score: whole or partial in words, the scope's card, its
/// frameworks and its per-target matrix — a pure component.
#[component]
pub fn ScopeCompliancePanel(lang: Lang, scope: ScopeCompliance) -> Element {
    let l = lang;
    rsx! {
        h1 { {fill(Words::ScopeTitle.get(l), &[("name", &scope.name)])} }
        p { {fill(
            if scope.partial { Words::ScopePartial.get(l) } else { Words::ScopeWhole.get(l) },
            &[("count", &scope.target_count.to_string())],
        )} }
        ScorecardPanel { lang: l, card: scope.scorecard.clone() }
        for evaluation in scope.compliance.evaluations.iter() {
            FrameworkControls { key: "{evaluation.framework}", lang: l, evaluation: evaluation.clone() }
        }
        ComplianceMatrix { lang: l, rows: scope.compliance.targets.clone(), on_inspect: |_| {} }
    }
}

fn scope_page(kind: ScopeKind, id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let scope = use_resource(move || {
        let api = api.clone();
        let token = token();
        async move { api.scope_compliance(&token, kind, id).await }
    });
    rsx! {
        section {
            match &*scope.read() {
                None => rsx! { p { {Words::Loading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {failure_text(l, failure)} } },
                Some(Ok(scope)) => rsx! { ScopeCompliancePanel { lang: l, scope: scope.clone() } },
            }
        }
    }
}

#[component]
pub fn ProjectCompliance(id: i64) -> Element {
    scope_page(ScopeKind::Project, id)
}

#[component]
pub fn SolutionCompliance(id: i64) -> Element {
    scope_page(ScopeKind::Solution, id)
}
