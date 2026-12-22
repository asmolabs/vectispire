//! The home page: where the estate the reader sees stands — four key figures, the open backlog by severity as a
//! ring, the backlog over time, the targets failing their policy, the latest scans as recent activity, and the
//! grades' distribution. **No figure is computed here** beyond sums and shares of the server's own: each is the
//! server's, narrowed to the reader, so the home page and the detail screens cannot disagree.
//!
//! **What the visual system's sheet shows and this page does not**, for want of a source the page already reads
//! (no route was invented for it): the next deadline's distance, the share of critical issues with a fix, each
//! target's grade and last scan in the targets' table, and triage or evidence events in the activity. They are
//! listed in the interface's row of ARCHITECTURE.md.

use super::{BacklogLink, Loaded, severity_filter, use_api};
use crate::api::BacklogFilter;
use crate::app::{Route, use_lang};
use crate::charts;
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::posture::{self as words, Words};
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_contracts::api::ViolationView;
use vectispire_contracts::issue::Severity;
use vectispire_contracts::posture::dashboard::{
    DashboardOverview, FailingTarget, Posture, RecentScan,
};
use vectispire_contracts::posture::trends::Trends;
use vectispire_contracts::scan::ScanStatus;
use vectispire_contracts::scorecard::{PortfolioScorecard, SecurityGrade};
use vectispire_contracts::target::TargetKind;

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

/// A violation's reason in the reader's language. The server sends a rule and an English sentence; the
/// sentence is rebuilt here from the rule and the fields it was written from — the observation's from the very
/// constants the gate quotes (`Observation::refusal`), the severity's threshold and the coverage's languages read
/// back out of it. A sentence whose shape this does not recognise is shown as sent, never guessed at.
pub(crate) fn reason_words(lang: Lang, violation: &ViolationView) -> String {
    use vectispire_contracts::gate::Observation;
    let reason = violation.reason.as_str();
    let rebuilt = match violation.rule.as_str() {
        "kev" => Some(Words::ReasonKev.get(lang).to_owned()),
        "severity" => reason.rsplit_once(" >= threshold ").map(|(_, threshold)| {
            let severity = violation
                .severity
                .as_deref()
                .map(|s| super::words::severity(lang, Some(s)));
            fill(
                Words::ReasonSeverity.get(lang),
                &[
                    ("severity", &severity.unwrap_or_default()),
                    ("threshold", &super::words::severity(lang, Some(threshold))),
                ],
            )
        }),
        "coverage" => reason
            .strip_prefix("no installed rule covers ")
            .and_then(|rest| rest.split_once(" \u{2014} "))
            .map(|(languages, _)| {
                fill(Words::ReasonCoverage.get(lang), &[("languages", languages)])
            }),
        "observation" => [
            (Observation::NeverScanned, Words::ReasonNeverScanned),
            (Observation::LastScanFailed, Words::ReasonLastScanFailed),
            (Observation::InProgress, Words::ReasonInProgress),
        ]
        .into_iter()
        .find(|(observation, _)| observation.refusal() == Some(reason))
        .map(|(_, words)| words.get(lang).to_owned()),
        _ => None,
    };
    rebuilt.unwrap_or_else(|| reason.to_owned())
}

/// The severities a ring and a legend show, worst first: the security backlog's four, then what is left.
const RING: [Severity; 6] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Negligible,
    Severity::Unknown,
];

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
                li { {Words::PostureKev.get(l)} ": " strong { BacklogLink { filter: kev(), label: FilterWords::SeeKev.get(l).to_owned(), "{c.kev_count}" } } }
                li { {Words::PostureNeverScanned.get(l)} ": " strong { "{c.never_scanned_count}" } }
                li { {Words::PostureLastScanFailed.get(l)} ": " strong { "{c.last_scan_failed_count}" } }
                li { {Words::PostureOverdue.get(l)} ": " strong { BacklogLink { filter: past_deadline(), label: FilterWords::SeeOverdue.get(l).to_owned(), "{posture.overdue_count}" } } }
            }
        }
    }
}

/// The backlog's actively exploited issues, open.
fn kev() -> BacklogFilter {
    BacklogFilter {
        only_kev: true,
        ..BacklogFilter::default()
    }
}

/// The backlog's issues past their deadline — the server leaves settled triage out of `overdue` itself.
fn past_deadline() -> BacklogFilter {
    BacklogFilter {
        overdue: true,
        ..BacklogFilter::default()
    }
}

/// The open backlog's total: the sum of the server's counts by severity.
fn open_total(counts: &BTreeMap<String, i64>) -> u64 {
    counts
        .values()
        .map(|n| u64::try_from(*n).unwrap_or(0))
        .sum()
}

/// The four key figures: the open backlog with its line over the window, the critical ones and the actively
/// exploited, the targets failing their policy as a ring, those past their deadline.
#[component]
pub fn KeyFigures(
    lang: Lang,
    overview: DashboardOverview,
    trends: Option<Trends>,
    days: u32,
) -> Element {
    let l = lang;
    let open = open_total(&overview.backlog_by_severity);
    let critical = overview
        .backlog_by_severity
        .get(Severity::Critical.wire_name())
        .copied()
        .unwrap_or(0);
    let c = overview.posture.counts;
    let opens: Vec<u64> = trends
        .as_ref()
        .map(|t| t.points.iter().map(|p| p.open).collect())
        .unwrap_or_default();
    let spark = charts::line(&opens, 110.0, 34.0, 2.0, 0);
    let spark_area = charts::area(&opens, 110.0, 34.0, 2.0, 0);
    let spark_end = charts::last_point(&opens, 110.0, 34.0, 2.0, 0);
    // The window's movement: the last day's open count against the first's, both the server's.
    let delta = match (opens.first(), opens.last()) {
        (Some(first), Some(last)) if opens.len() > 1 => {
            Some(i128::from(*last) - i128::from(*first))
        }
        _ => None,
    };
    #[expect(clippy::cast_precision_loss)]
    let failing_share = if c.total_count == 0 {
        0.0
    } else {
        c.failing_count as f64 / c.total_count as f64
    };
    let overdue = u64::try_from(overview.posture.overdue_count).unwrap_or(0);
    #[expect(clippy::cast_precision_loss)]
    let overdue_share = if open == 0 {
        0.0
    } else {
        (overdue as f64 / open as f64).min(1.0)
    };
    rsx! {
        div { class: "kpis",
            div { class: "card kpi",
                p { class: "kpi-label", {Words::KpiOpen.get(l)} }
                div { class: "kpi-row",
                    p { class: "kpi-value", "{open}" }
                    if !spark.is_empty() {
                        svg { class: "spark", view_box: "0 0 110 34", "aria-hidden": "true",
                            defs {
                                linearGradient { id: "spark-area-fill", x1: "0", y1: "0", x2: "0", y2: "1",
                                    stop { class: "area-stop-top", offset: "0%" }
                                    stop { class: "area-stop-bottom", offset: "100%" }
                                }
                            }
                            path { class: "spark-area fade", d: spark_area }
                            path { class: "draw", d: spark, "pathLength": "1" }
                            if let Some((x, y)) = spark_end {
                                circle { class: "spark-dot fade", cx: format!("{x:.1}"), cy: format!("{y:.1}"), r: "2.4" }
                            }
                        }
                    }
                }
                if let Some(delta) = delta {
                    p { class: "kpi-note",
                        span { class: if delta > 0 { "delta worse" } else if delta < 0 { "delta better" } else { "delta" },
                            {if delta > 0 { format!("+{delta}") } else { delta.to_string() }}
                        }
                        " " {fill(Words::KpiOpenWindow.get(l), &[("days", &days.to_string())])}
                    }
                }
            }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::KpiCritical.get(l)} }
                div { class: "kpi-row",
                    p { class: "kpi-value",
                        BacklogLink { filter: severity_filter(Severity::Critical.wire_name()), label: FilterWords::SeeCritical.get(l).to_owned(), "{critical}" } }
                    if c.kev_count > 0 {
                        BacklogLink { filter: kev(), label: FilterWords::SeeKev.get(l).to_owned(),
                            span { class: "tag severity-critical",
                                {fill(Words::KpiKev.get(l), &[("count", &c.kev_count.to_string())])}
                            }
                        }
                    }
                }
                p { class: "kpi-note", {Words::KpiCriticalNote.get(l)} }
            }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::KpiFailing.get(l)} }
                div { class: "kpi-row",
                    p { class: "kpi-value",
                        "{c.failing_count}"
                        span { class: "kpi-of", {format!(" / {}", c.total_count)} }
                    }
                    svg { class: "ring kpi-mark", view_box: "0 0 64 64", "aria-hidden": "true",
                        circle { class: "track", cx: "32", cy: "32", r: "26" }
                        if c.failing_count > 0 {
                            circle { class: "fade failing", cx: "32", cy: "32", r: "26", "pathLength": "1",
                                stroke_dasharray: format!("{failing_share:.4} 1"),
                                transform: "rotate(-90 32 32)" }
                        }
                    }
                }
                p { class: "kpi-note", {fill(Words::KpiFailingNote.get(l), &[
                    ("never", &c.never_scanned_count.to_string()),
                    ("failed", &c.last_scan_failed_count.to_string()),
                ])} }
            }
            div { class: "card kpi",
                p { class: "kpi-label", {Words::PostureOverdue.get(l)} }
                div { class: "kpi-row",
                    p { class: "kpi-value", BacklogLink { filter: past_deadline(), label: FilterWords::SeeOverdue.get(l).to_owned(), "{overdue}" } }
                    svg { class: "bar kpi-mark", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                        rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                        rect { class: if overdue > 0 { "grow late" } else { "grow" }, x: "0", y: "0",
                            width: format!("{:.1}", overdue_share * 100.0), height: "6", rx: "3" }
                    }
                }
                p { class: "kpi-note", {fill(Words::KpiOverdueNote.get(l), &[("open", &open.to_string())])} }
            }
        }
    }
}

/// A count's share of `total`, in per cent for a bar's width: nothing out of nothing draws nothing.
fn share(count: i64, total: u64) -> u64 {
    let count = u64::try_from(count).unwrap_or(0);
    (count * 100)
        .checked_div(total)
        .map_or(0, |share| share.min(100))
}

/// The open, unsettled backlog by severity, worst first, as a ring and its legend; a severity nobody has is not
/// listed. The ring says nothing the legend does not: each count is written beside its shape and its word.
#[component]
pub fn BacklogBySeverity(lang: Lang, counts: BTreeMap<String, i64>, quality: i64) -> Element {
    let l = lang;
    let rows: Vec<(Severity, i64)> = RING
        .iter()
        .filter_map(|s| counts.get(s.wire_name()).map(|n| (*s, *n)))
        .collect();
    let total = open_total(&counts);
    let values: Vec<u64> = rows
        .iter()
        .map(|(_, n)| u64::try_from(*n).unwrap_or(0))
        .collect();
    let circumference = 2.0 * std::f64::consts::PI * 54.0;
    let arcs = charts::ring(&values, circumference, 3.0);
    let label = fill(
        Words::RingLabel.get(l),
        &[
            ("total", &total.to_string()),
            (
                "parts",
                &rows
                    .iter()
                    .map(|(s, n)| format!("{n} {}", words::severity(l, *s)))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        ],
    );
    rsx! {
        div { class: "card-head stacked",
            h2 { {Words::BacklogTitle.get(l)} }
            Link { to: NavigationTarget::Internal(super::backlog_address(&BacklogFilter::default())), class: "more-link",
                {crate::i18n::Text::MenuIssues.get(l)} " \u{2192}" }
        }
        if rows.is_empty() { p { {Words::Nothing.get(l)} } }
        div { class: "severity-ring",
            if !rows.is_empty() {
                svg { class: "ring", view_box: "0 0 140 140", role: "img", "aria-label": label,
                    defs {
                        mask { id: "severity-ring-sweep",
                            circle { class: "sweep", cx: "70", cy: "70", r: "54", fill: "none", stroke: "#fff",
                                stroke_width: "24", "pathLength": "1", stroke_dasharray: "1 1",
                                transform: "rotate(-90 70 70)" }
                        }
                    }
                    circle { class: "track", cx: "70", cy: "70", r: "54" }
                    g { mask: "url(#severity-ring-sweep)", transform: "rotate(-90 70 70)",
                        for ((severity, _), arc) in rows.iter().zip(arcs.iter()) {
                            circle { key: "{severity}", class: "segment severity-{severity}", cx: "70", cy: "70", r: "54",
                                stroke_dasharray: arc.dasharray(circumference), stroke_dashoffset: arc.dashoffset() }
                        }
                    }
                    text { class: "ring-total", x: "70", y: "67", text_anchor: "middle", "{total}" }
                    text { class: "ring-word", x: "70", y: "87", text_anchor: "middle", {Words::RingOpen.get(l)} }
                }
            }
            ul { class: "backlog",
                for (severity, count) in rows {
                    li { key: "{severity}", class: "severity-{severity}",
                        // A legend names, as the backlog's tags do: capitalised. The lower-case words are for sentences.
                        span { class: "backlog-name", {super::words::severity(l, Some(severity.wire_name()))} }
                        // The count beside it says the number; the bar draws its share of the open backlog.
                        svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                            rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                            rect { class: "grow", x: "0", y: "0", height: "6", rx: "3",
                                width: "{share(count, total)}" }
                        }
                        // The figure opens the list it counts: this severity, open, settled triage left out.
                        strong { BacklogLink { filter: severity_filter(severity.wire_name()),
                            label: fill(FilterWords::SeeSeverity.get(l), &[("severity", &words::severity(l, severity).to_lowercase())]),
                            "{count}" } }
                    }
                }
            }
        }
        div { class: "card-foot",
            p { class: "hint", {Words::BacklogHint.get(l)} }
            p { class: "hint", {fill(Words::QualityApart.get(l), &[("count", &quality.to_string())])} }
        }
    }
}

/// The open backlog over the window, and the resolutions summed over it, as two lines: drawn from the server's
/// points, no number invented. The figure's name says what the lines show, for a reader who does not see them.
#[component]
pub fn TrendChart(lang: Lang, trends: Trends) -> Element {
    let l = lang;
    // A window without a day is no chart: drawn, its axis read "1 1 1 1 0" over two blank dates.
    if trends.points.is_empty() {
        return rsx! { p { {Words::Nothing.get(l)} } };
    }
    let (w, h, pad) = (640.0_f64, 190.0_f64, 0.0_f64);
    let left = 36.0;
    let opens: Vec<u64> = trends.points.iter().map(|p| p.open).collect();
    let resolved =
        charts::cumulative(&trends.points.iter().map(|p| p.resolved).collect::<Vec<_>>());
    let top = charts::nice_top(
        opens
            .iter()
            .chain(resolved.iter())
            .copied()
            .max()
            .unwrap_or(0),
    );
    // The axis' five figures, a figure already said left blank: under four, integer steps repeat ("2 1 1 0 0").
    let ticks: Vec<String> = (0..=4_u64)
        .map(|i| top - i * top / 4)
        .scan(None, |previous, value| {
            let shown = (*previous != Some(value)).then(|| value.to_string());
            *previous = Some(value);
            Some(shown.unwrap_or_default())
        })
        .collect();
    let plot = w - left;
    let open_line = charts::line(&opens, plot, h, pad, top);
    let open_area = charts::area(&opens, plot, h, pad, top);
    let open_end = charts::last_point(&opens, plot, h, pad, top);
    let resolved_line = charts::line(&resolved, plot, h, pad, top);
    let first = trends
        .points
        .first()
        .map(|p| p.day.to_string())
        .unwrap_or_default();
    let last = trends
        .points
        .last()
        .map(|p| p.day.to_string())
        .unwrap_or_default();
    let label = fill(
        Words::TrendLabel.get(l),
        &[
            ("from", &opens.first().copied().unwrap_or(0).to_string()),
            ("to", &opens.last().copied().unwrap_or(0).to_string()),
            ("first", &first),
            ("last", &last),
            (
                "resolved",
                &resolved.last().copied().unwrap_or(0).to_string(),
            ),
        ],
    );
    rsx! {
        figure { class: "trend",
            p { class: "legend", "aria-hidden": "true",
                span { class: "key open", {Words::TrendOpen.get(l)} }
                span { class: "key resolved", {Words::TrendResolved.get(l)} }
            }
            // The axis' top figure sits above the plot's first line: the box starts above zero so it is not cut.
            svg { view_box: "0 -8 640 222", role: "img", "aria-label": label,
                defs {
                    linearGradient { id: "trend-area-fill", x1: "0", y1: "0", x2: "0", y2: "1",
                        stop { class: "area-stop-top", offset: "0%" }
                        stop { class: "area-stop-bottom", offset: "100%" }
                    }
                }
                g { class: "grid",
                    for i in 0..=4_u32 {
                        path { key: "{i}", d: format!("M{left} {:.1}H640", f64::from(i) * h / 4.0) }
                    }
                }
                g { class: "axis",
                    for (i, tick) in (0_u32..).zip(ticks.iter()) {
                        text { key: "{i}", x: "28", y: format!("{:.1}", f64::from(i).mul_add(h / 4.0, 4.0)), text_anchor: "end",
                            "{tick}"
                        }
                    }
                    text { x: "{left}", y: "210", "{first}" }
                    text { x: "640", y: "210", text_anchor: "end", "{last}" }
                }
                g { transform: format!("translate({left} 0)"),
                    path { class: "area fade", d: open_area }
                    path { class: "open draw", d: open_line, "pathLength": "1" }
                    path { class: "resolved fade", d: resolved_line }
                    if let Some((x, y)) = open_end {
                        circle { class: "trend-halo fade", cx: format!("{x:.1}"), cy: format!("{y:.1}"), r: "6" }
                        circle { class: "trend-dot fade", cx: format!("{x:.1}"), cy: format!("{y:.1}"), r: "3.2" }
                    }
                }
            }
            figcaption {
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

/// The targets failing their policy, as a table: each with what the gate names first.
#[component]
pub fn FailingTargets(lang: Lang, rows: Vec<FailingTarget>) -> Element {
    let l = lang;
    rsx! {
        div { class: "card-head",
            h2 { {Words::FailingTitle.get(l)} }
            Link { to: Route::Security {}, class: "more-link", {Words::AllTargets.get(l)} }
        }
        if rows.is_empty() {
            p { {Words::Nothing.get(l)} }
        } else {
            div { class: "table-flush",
                table { class: "failing",
                    thead { tr {
                        th { scope: "col", {Words::ColTarget.get(l)} }
                        th { scope: "col", {Words::ColVerdict.get(l)} }
                        th { scope: "col", {Words::ColViolations.get(l)} }
                    } }
                    tbody {
                        for row in rows {
                            tr { key: "{row.kind.wire_name()}-{row.target_id}",
                                th { scope: "row",
                                    "{row.name}"
                                    small { class: "muted", " \u{b7} " {kind_word(l, row.kind)} }
                                }
                                td { class: "verdict",
                                    span { class: "tag verdict-failing", {Words::Fails.get(l)} }
                                    if !row.observed { " " span { class: "tag quiet", {Words::NotObserved.get(l)} } }
                                }
                                td {
                                    ul { class: "violations",
                                        for (i, violation) in row.violations.iter().take(3).enumerate() {
                                            // One line each, its reason cut short; the whole stays in the title and the DOM.
                                            li { key: "{i}", class: "rule-{violation.rule}", title: reason_words(l, violation),
                                                {rule_word(l, violation)} " "
                                                if let Some(id) = violation.identifier.clone() { code { "{id}" } " " }
                                                small { {reason_words(l, violation)} }
                                            }
                                        }
                                        // The server carries the first few; the rest are the security screen's.
                                        if row.violation_count > row.violations.len().min(3) {
                                            li { class: "more",
                                                {fill(Words::MoreViolations.get(l), &[("count", &(row.violation_count - row.violations.len().min(3)).to_string())])}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A scan's state as a dot's class: done, failed, running (it breathes), waiting.
fn dot(status: Option<ScanStatus>) -> &'static str {
    match status {
        Some(ScanStatus::Completed) => "dot ok",
        Some(ScanStatus::Failed) => "dot failed",
        Some(ScanStatus::Scanning) => "dot running pulse",
        _ => "dot waiting",
    }
}

/// The reader's latest scans, as the recent activity: what happened to which target, and when.
#[component]
pub fn RecentScans(lang: Lang, rows: Vec<RecentScan>) -> Element {
    let l = lang;
    rsx! {
        h2 { {Words::RecentScansTitle.get(l)} }
        if rows.is_empty() { p { {Words::Nothing.get(l)} } }
        ol { class: "activity",
            for scan in rows {
                li { key: "{scan.id}",
                    span { class: dot(scan.status.known()), "aria-hidden": "true" }
                    // One line: what happened, cut short — a failed clone's message runs to five lines otherwise and
                    // pushes the card far below its neighbour. The whole message is the title and the scan's page.
                    span { class: "activity-what", title: scan.error.as_deref().map(|e| super::words::scan_error(l, e)).unwrap_or_default(),
                        Link { to: Route::ScanDetail { id: scan.id },
                            {fill(Words::ActivityScan.get(l), &[
                                ("status", &super::words::scan_status(l, scan.status.as_str())),
                                ("target", &scan.target_name),
                            ])}
                        }
                        small {
                            " \u{b7} "
                            match scan.error.as_deref() {
                                Some(error) if !error.is_empty() => rsx! { {super::words::scan_error(l, error)} },
                                _ => rsx! { {fill(Words::ActivityFindings.get(l), &[("count", &scan.findings_count.to_string())])} },
                            }
                        }
                    }
                    small { class: "activity-when", {super::words::minute(scan.created_at)} }
                }
            }
        }
    }
}

/// A grade's class: the stylesheet's `--grade-*` colour, the same in the bar, the legend and a badge.
#[must_use]
pub(super) fn grade_class(grade: SecurityGrade) -> String {
    format!(
        "grade-{}",
        grade.wire_name().replace('_', "").to_lowercase()
    )
}

/// How many targets read each grade, and the weakest — the estate has no grade of its own. The bar draws the
/// legend's counts, which are written beside each colour.
#[component]
pub fn GradeDistribution(lang: Lang, portfolio: PortfolioScorecard) -> Element {
    let l = lang;
    let total: u64 = portfolio.grades.iter().map(|g| g.targets).sum();
    let mut x = 0.0_f64;
    let segments: Vec<(String, f64, f64)> = portfolio
        .grades
        .iter()
        .filter(|g| g.targets > 0 && total > 0)
        .map(|g| {
            #[expect(clippy::cast_precision_loss)]
            let width = g.targets as f64 * 100.0 / total as f64;
            let at = x;
            x += width;
            (grade_class(g.grade), at, width)
        })
        .collect();
    rsx! {
        div { class: "portfolio",
            div { class: "portfolio-main",
                p { class: "hint", {fill(Words::PortfolioFigures.get(l), &[
                    ("observed", &portfolio.observed_targets.to_string()),
                    ("total", &portfolio.total_targets.to_string()),
                    ("points", &format!("{:.1}", portfolio.risk_points)),
                ])} }
                if !segments.is_empty() {
                    svg { class: "grade-bar", view_box: "0 0 100 8", preserve_aspect_ratio: "none", "aria-hidden": "true",
                        for (class, at, width) in segments {
                            rect { key: "{class}", class: "{class}", x: format!("{at:.2}"), y: "0",
                                width: format!("{:.2}", (width - 0.6).max(0.4)), height: "8" }
                        }
                    }
                }
                ul { class: "grades",
                    for row in portfolio.grades.iter() {
                        li { key: "{row.grade}", class: grade_class(row.grade),
                            {words::grade(l, row.grade)} ": " strong { "{row.targets}" }
                        }
                    }
                }
            }
            match &portfolio.weakest_target {
                Some(weakest) => rsx! {
                    div { class: "portfolio-weakest",
                        span { class: "grade-badge {grade_class(weakest.grade)}", "aria-hidden": "true", {weakest.grade.label()} }
                        p { {fill(Words::WeakestTarget.get(l), &[
                            ("name", &weakest.target_name),
                            ("score", &weakest.score.to_string()),
                        ])} }
                    }
                },
                None => rsx! { p { class: "hint", {Words::NoWeakest.get(l)} } },
            }
        }
    }
}

/// The home: "My work" in the simplified view, the full dashboard in the normal one. Two components rather
/// than one branching on the view, because the dashboard's hooks would otherwise run, or not, depending on a
/// switch the person flips — and Dioxus requires the same hooks in the same order on every render.
#[component]
pub fn Dashboard() -> Element {
    let session = crate::session::use_session();
    let simplified = session
        .read()
        .as_ref()
        .is_some_and(|s| s.user.view == vectispire_contracts::view::ViewMode::Simplified);
    // Whoever sees the whole estate lands on its state; everyone else on what waits for them.
    let estate = session
        .read()
        .as_ref()
        .is_some_and(|s| s.role().has_global_security_scope());
    if simplified && estate {
        rsx! { super::StateOfSecurity {} }
    } else if simplified {
        rsx! { super::MyWork {} }
    } else {
        rsx! { FullDashboard {} }
    }
}

#[component]
pub fn FullDashboard() -> Element {
    let l = use_lang()();
    let mut days = use_signal(|| 90_u32);
    let overview = use_api(move |api, token| async move { api.dashboard(&token).await });
    let trends = use_api(move |api, token| {
        let days = days();
        async move { api.trends(&token, days).await }
    });
    let portfolio = use_api(move |api, token| async move { api.portfolio(&token).await });
    let window = trends
        .read()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .cloned();
    rsx! {
        section { class: "dashboard",
            div { class: "page-head",
                div {
                    h1 { {crate::i18n::Text::MenuDashboard.get(l)} }
                    p { class: "subtitle", {Words::DashboardSubtitle.get(l)} }
                }
                div { class: "segmented text", role: "group", aria_label: Words::TrendWindow.get(l),
                    for choice in [30_u32, 90, 365] {
                        button { key: "{choice}", r#type: "button",
                            aria_pressed: if days() == choice { "true" } else { "false" },
                            onclick: move |_| days.set(choice),
                            {fill(Words::TrendDays.get(l), &[("days", &choice.to_string())])}
                        }
                    }
                }
            }
            {Loaded::of(l, overview).lead(Words::LoadFailed.get(l)).show(|overview| rsx! {
                KeyFigures { lang: l, overview: overview.clone(), trends: window.clone(), days: days() }
                div { class: "dashboard-grid",
                    div { class: "card",
                        BacklogBySeverity { lang: l, counts: overview.backlog_by_severity.clone(), quality: overview.quality_total }
                    }
                    div { class: "card wide",
                        h2 { {Words::TrendTitle.get(l)} }
                        {Loaded::of(l, trends).show(|trends| rsx! { TrendChart { lang: l, trends: trends.clone() } })}
                    }
                    div { class: "card wide",
                        FailingTargets { lang: l, rows: overview.failing.clone() }
                    }
                    div { class: "card",
                        RecentScans { lang: l, rows: overview.recent_scans.clone() }
                    }
                    // The last row's only card: across the grid, so that no row ends on a hole.
                    div { class: "card full",
                        div { class: "card-head",
                            h2 { {Words::ScorecardsTitle.get(l)} }
                            Link { to: Route::Scorecards {}, class: "more-link", {Words::ScorecardsAll.get(l)} " \u{2192}" }
                        }
                        {Loaded::of(l, portfolio).show(|portfolio| rsx! { GradeDistribution { lang: l, portfolio: portfolio.clone() } })}
                    }
                }
            })}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::reason_words;
    use crate::i18n::Lang;
    use vectispire_contracts::api::ViolationView;
    use vectispire_contracts::gate::Observation;

    fn violation(rule: &str, severity: Option<&str>, reason: &str) -> ViolationView {
        ViolationView {
            rule: rule.into(),
            issue_id: None,
            identifier: None,
            severity: severity.map(Into::into),
            package_name: None,
            fix_versions: None,
            reason: reason.into(),
        }
    }

    /// Each rule's reason rebuilt in French from what the server sent; a shape it does not know, as sent.
    #[test]
    fn the_gate_s_reasons_read_in_the_reader_s_language() {
        let failed = Observation::LastScanFailed.refusal().expect("a refusal");
        assert_eq!(
            reason_words(Lang::Fr, &violation("observation", None, failed)),
            "la dernière analyse de cette cible a échoué — son backlog ne reflète pas le code tel qu'il est"
        );
        assert_eq!(
            reason_words(Lang::En, &violation("observation", None, failed)),
            failed
        );
        assert_eq!(
            reason_words(
                Lang::Fr,
                &violation(
                    "severity",
                    Some("critical"),
                    "severity critical >= threshold high"
                )
            ),
            "sévérité Critique ≥ seuil Élevée"
        );
        assert_eq!(
            reason_words(
                Lang::Fr,
                &violation(
                    "coverage",
                    None,
                    "no installed rule covers kotlin, swift \u{2014} this target's code was not examined"
                )
            ),
            "aucune règle installée ne couvre kotlin, swift — le code de cette cible n'a pas été examiné"
        );
        assert!(reason_words(Lang::Fr, &violation("kev", None, "x")).contains("KEV de la CISA"));
        assert_eq!(
            reason_words(Lang::Fr, &violation("observation", None, "something new")),
            "something new"
        );
    }
}
