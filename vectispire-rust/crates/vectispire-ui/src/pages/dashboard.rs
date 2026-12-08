//! The home page: where the estate the reader sees stands — the gate's banner, the open backlog by
//! severity (quality apart), the backlog over time, the targets failing their policy and the latest scans,
//! and the grades' distribution. **No figure is computed here**: each is the server's, narrowed to the
//! reader, so the home page and the detail screens cannot disagree.

use super::failure_text;
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::posture::{self as words, Words};
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_domain::api::ViolationView;
use vectispire_domain::issue::Severity;
use vectispire_domain::posture::dashboard::{FailingTarget, Posture, RecentScan};
use vectispire_domain::posture::trends::{TrendPoint, Trends};
use vectispire_domain::scorecard::PortfolioScorecard;
use vectispire_domain::target::TargetKind;

/// A target's kind in words.
pub(crate) const fn kind_word(lang: Lang, kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Repository => Words::Repository.get(lang),
        TargetKind::Container => Words::Container.get(lang),
    }
}

/// A violation's rule in words; a rule this interface does not know, as sent.
pub(crate) fn rule_word(lang: Lang, violation: &ViolationView) -> String {
    match violation.rule.as_str() {
        "kev" => Words::RuleKev.get(lang).to_owned(),
        "severity" => Words::RuleSeverity.get(lang).to_owned(),
        "coverage" => Words::RuleCoverage.get(lang).to_owned(),
        "observation" => Words::RuleObservation.get(lang).to_owned(),
        other => other.to_owned(),
    }
}

/// The gate's banner and the one figure about time — a pure component.
#[component]
pub fn PostureBanner(lang: Lang, posture: Posture) -> Element {
    let l = lang;
    let c = posture.counts;
    rsx! {
        div { class: "posture-banner",
            p { class: if c.failing_count > 0 { "failing" } else { "passing" },
                {fill(Words::PostureFailing.get(l), &[
                    ("failing", &c.failing_count.to_string()),
                    ("total", &c.total_count.to_string()),
                ])}
            }
            ul {
                li { {Words::PostureKev.get(l)} ": " strong { "{c.kev_count}" } }
                li { {Words::PostureNeverScanned.get(l)} ": " strong { "{c.never_scanned_count}" } }
                li { {Words::PostureLastScanFailed.get(l)} ": " strong { "{c.last_scan_failed_count}" } }
                li { {Words::PostureOverdue.get(l)} ": " strong { "{posture.overdue_count}" } }
            }
        }
    }
}

/// The open, unsettled backlog by severity, worst first; a severity nobody has is not listed.
#[component]
pub fn BacklogBySeverity(lang: Lang, counts: BTreeMap<String, i64>, quality: i64) -> Element {
    let l = lang;
    let rows: Vec<(Severity, i64)> = Severity::ALL
        .iter()
        .filter_map(|s| counts.get(s.wire_name()).map(|n| (*s, *n)))
        .collect();
    rsx! {
        h2 { {Words::BacklogTitle.get(l)} }
        if rows.is_empty() { p { {Words::Nothing.get(l)} } }
        ul { class: "backlog",
            for (severity, count) in rows {
                li { key: "{severity}", class: "severity-{severity}",
                    {words::severity(l, severity)}
                    ": " strong { "{count}" }
                }
            }
        }
        p { class: "hint", {Words::BacklogHint.get(l)} }
        p { {fill(Words::QualityApart.get(l), &[("count", &quality.to_string())])} }
    }
}

/// The open backlog over the window, as a line: drawn from the server's points, no number invented.
#[component]
pub fn TrendChart(lang: Lang, trends: Trends) -> Element {
    let l = lang;
    let width = 600.0_f64;
    let height = 120.0_f64;
    let top = trends
        .points
        .iter()
        .map(|p| p.open)
        .max()
        .unwrap_or(0)
        .max(1);
    #[allow(clippy::cast_precision_loss)]
    let step = width / (trends.points.len().max(2) - 1) as f64;
    #[allow(clippy::cast_precision_loss)]
    let line: Vec<String> = trends
        .points
        .iter()
        .enumerate()
        .map(|(i, p)| {
            format!(
                "{:.1},{:.1}",
                i as f64 * step,
                height - (p.open as f64 / top as f64) * height
            )
        })
        .collect();
    let first = trends
        .points
        .first()
        .map(|p: &TrendPoint| p.day.to_string())
        .unwrap_or_default();
    let last = trends
        .points
        .last()
        .map(|p| p.day.to_string())
        .unwrap_or_default();
    rsx! {
        figure { class: "trend",
            svg { view_box: "0 0 600 120", width: "600", height: "120", role: "img",
                "aria-label": Words::TrendTitle.get(l),
                polyline { fill: "none", stroke: "currentColor", stroke_width: "2", points: line.join(" ") }
            }
            figcaption {
                "{first} — {last} · max {top}"
                br {}
                match trends.mean_days_to_resolve {
                    Some(mean) => rsx! { {fill(Words::TrendMean.get(l), &[
                        ("days", &format!("{mean:.1}")),
                        ("count", &trends.resolved_in_window.to_string()),
                    ])} },
                    None => rsx! { {Words::TrendNoMean.get(l)} },
                }
                if let Some(day) = trends.score_formula_changed_on {
                    br {}
                    {fill(Words::TrendFormulaChanged.get(l), &[("day", &day.to_string())])}
                }
            }
        }
    }
}

/// The targets failing their policy, each with what the gate names.
#[component]
pub fn FailingTargets(lang: Lang, rows: Vec<FailingTarget>) -> Element {
    let l = lang;
    rsx! {
        h2 { {Words::FailingTitle.get(l)} }
        if rows.is_empty() { p { {Words::Nothing.get(l)} } }
        ul { class: "failing",
            for row in rows {
                li { key: "{row.kind.wire_name()}-{row.target_id}",
                    strong { "{row.name}" } " (" {kind_word(l, row.kind)} ")"
                    if !row.observed { " — " em { {Words::NotObserved.get(l)} } }
                    ul {
                        for (i, violation) in row.violations.iter().enumerate() {
                            li { key: "{i}", class: "rule-{violation.rule}",
                                {rule_word(l, violation)} ": "
                                {violation.identifier.clone().unwrap_or_default()} " "
                                small { "{violation.reason}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The reader's latest scans, named as they know the target.
#[component]
pub fn RecentScans(lang: Lang, rows: Vec<RecentScan>) -> Element {
    let l = lang;
    rsx! {
        h2 { {Words::RecentScansTitle.get(l)} }
        table {
            thead { tr {
                th { {Words::ColTarget.get(l)} }
                th { {Words::ColStatus.get(l)} }
                th { {Words::ColFindings.get(l)} }
                th { {Words::ColDate.get(l)} }
            } }
            tbody {
                for scan in rows {
                    tr { key: "{scan.id}",
                        td { Link { to: Route::ScanDetail { id: scan.id }, "{scan.target_name}" } }
                        td { class: "status-{scan.status}", "{scan.status}" }
                        td { "{scan.findings_count}" }
                        td { {scan.created_at.display_seconds()} }
                    }
                }
            }
        }
    }
}

/// How many targets read each grade, and the weakest — the estate has no grade of its own.
#[component]
pub fn GradeDistribution(lang: Lang, portfolio: PortfolioScorecard) -> Element {
    let l = lang;
    rsx! {
        p { {fill(Words::PortfolioFigures.get(l), &[
            ("observed", &portfolio.observed_targets.to_string()),
            ("total", &portfolio.total_targets.to_string()),
            ("points", &format!("{:.1}", portfolio.risk_points)),
        ])} }
        ul { class: "grades",
            for row in portfolio.grades.iter() {
                li { key: "{row.grade}", class: "grade-{row.grade}",
                    {words::grade(l, row.grade)} ": " strong { "{row.targets}" }
                }
            }
        }
        match &portfolio.weakest_target {
            Some(weakest) => rsx! { p { {fill(Words::WeakestTarget.get(l), &[
                ("name", &weakest.target_name),
                ("score", &weakest.score.to_string()),
            ])} } },
            None => rsx! { p { {Words::NoWeakest.get(l)} } },
        }
    }
}

#[component]
pub fn Dashboard() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let mut days = use_signal(|| 90_u32);
    let overview = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.dashboard(&token).await }
        }
    });
    let trends = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            let days = days();
            async move { api.trends(&token, days).await }
        }
    });
    let portfolio = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.portfolio(&token).await }
        }
    });
    rsx! {
        section {
            h1 { {crate::i18n::Text::MenuDashboard.get(l)} }
            p { class: "subtitle", {Words::DashboardSubtitle.get(l)} }
            match &*overview.read() {
                None => rsx! { p { {Words::Loading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert",
                    {Words::LoadFailed.get(l)} " " {failure_text(l, failure)} } },
                Some(Ok(overview)) => rsx! {
                    PostureBanner { lang: l, posture: overview.posture }
                    div { class: "cards",
                        div { class: "card",
                            BacklogBySeverity { lang: l, counts: overview.backlog_by_severity.clone(), quality: overview.quality_total }
                            Link { to: Route::Issues {}, {crate::i18n::Text::MenuIssues.get(l)} " \u{2192}" }
                        }
                        div { class: "card",
                            h2 { {Words::ScorecardsTitle.get(l)} }
                            match &*portfolio.read() {
                                Some(Ok(portfolio)) => rsx! { GradeDistribution { lang: l, portfolio: portfolio.clone() } },
                                Some(Err(failure)) => rsx! { p { class: "error", {failure_text(l, failure)} } },
                                None => rsx! { p { {Words::Loading.get(l)} } },
                            }
                        }
                        div { class: "card wide",
                            h2 { {Words::TrendTitle.get(l)} }
                            nav { class: "window",
                                for choice in [30_u32, 90, 365] {
                                    button { key: "{choice}", r#type: "button", aria_pressed: days() == choice,
                                        onclick: move |_| days.set(choice),
                                        {fill(Words::TrendDays.get(l), &[("days", &choice.to_string())])}
                                    }
                                }
                            }
                            match &*trends.read() {
                                Some(Ok(trends)) => rsx! { TrendChart { lang: l, trends: trends.clone() } },
                                Some(Err(failure)) => rsx! { p { class: "error", {failure_text(l, failure)} } },
                                None => rsx! { p { {Words::Loading.get(l)} } },
                            }
                        }
                        div { class: "card",
                            FailingTargets { lang: l, rows: overview.failing.clone() }
                        }
                        div { class: "card",
                            RecentScans { lang: l, rows: overview.recent_scans.clone() }
                        }
                    }
                },
            }
        }
    }
}
