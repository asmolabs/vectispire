//! The compliance progression: each framework's verdict month by month, every month said with what
//! plausibly moved it — in the reader's language, from the movement and the figures rather than from the
//! server's English sentence. **Comparable or not is said before the line**: a series whose estate kept
//! changing has a shape, not a trend. A governance reader's screen.

use super::compliance::status_tag;
use super::{Loaded, use_api};
use crate::app::use_lang;
use crate::i18n::posture::{self as words, Words};
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::compliance::engine::Status;
use vectispire_contracts::compliance::history::{Movement, Series, Step};

/// One month's reason, in the reader's language.
#[must_use]
pub fn because(lang: Lang, step: &Step, previous: Option<&Step>) -> String {
    let template = words::movement(step.movement).get(lang);
    let count = match (step.movement, previous) {
        (Movement::EstateGrew, Some(p)) => step.snapshot.targets - p.snapshot.targets,
        (Movement::EstateShrank, Some(p)) => p.snapshot.targets - step.snapshot.targets,
        (Movement::Improved, _) => step.delta,
        (Movement::Declined, _) => -step.delta,
        _ => 0,
    };
    fill(template, &[("count", &count.to_string())])
}

/// A series' scores as a line: 0 % at the foot, 100 % at the head, one point a month — the newest marked.
fn sparkline(lang: Lang, one: &Series) -> Element {
    let steps = &one.steps;
    let last = steps.last().map(|step| step.snapshot.status);
    let tint = match last {
        Some(Status::Compliant) => "line-ok",
        Some(Status::Partial) => "line-medium",
        Some(Status::NonCompliant) => "line-critical",
        _ => "line-none",
    };
    let span = steps.len().saturating_sub(1).max(1);
    let point = |i: usize, score: i32| {
        let x = 4.0
            + 232.0 * f64::from(u32::try_from(i).unwrap_or(0))
                / f64::from(u32::try_from(span).unwrap_or(1));
        let y = 52.0 - 0.48 * f64::from(score.clamp(0, 100));
        (x, y)
    };
    let points: Vec<String> = steps
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let (x, y) = point(i, step.snapshot.score);
            format!("{x:.1},{y:.1}")
        })
        .collect();
    let end = steps
        .last()
        .map(|step| point(steps.len() - 1, step.snapshot.score));
    let said = fill(
        Words::HistoryLineSaid.get(lang),
        &[
            (
                "from",
                &steps
                    .first()
                    .map(|s| s.snapshot.score)
                    .unwrap_or_default()
                    .to_string(),
            ),
            (
                "to",
                &steps
                    .last()
                    .map(|s| s.snapshot.score)
                    .unwrap_or_default()
                    .to_string(),
            ),
            ("months", &steps.len().to_string()),
        ],
    );
    rsx! {
        svg { class: if one.comparable { "history-line {tint}" } else { "history-line {tint} shape-only" },
            view_box: "0 0 240 56", preserve_aspect_ratio: "none", role: "img", "aria-label": "{said}",
            line { class: "axis", x1: "0", y1: "52", x2: "240", y2: "52" }
            if steps.len() > 1 { polyline { points: "{points.join(\" \")}" } }
            if let Some((x, y)) = end { circle { cx: "{x:.1}", cy: "{y:.1}", r: "3" } }
        }
    }
}

/// Every series — a pure component: a card each, its newest score and what moved it, its line, the months
/// folded underneath.
#[component]
pub fn HistorySeries(lang: Lang, series: Vec<Series>) -> Element {
    let l = lang;
    rsx! {
        if series.is_empty() { p { class: "empty", {Words::HistoryEmpty.get(l)} } }
        div { class: "history-grid",
            for one in series {
                {
                    let newest = one.steps.last().cloned();
                    let previous = one.steps.len().checked_sub(2).and_then(|i| one.steps.get(i));
                    let moved = match (one.steps.first(), one.steps.last()) {
                        (Some(first), Some(last)) if one.steps.len() > 1 => Some(last.snapshot.score - first.snapshot.score),
                        _ => None,
                    };
                    rsx! {
                        article { key: "{one.framework}", class: "card history-card",
                            div { class: "history-head",
                                h2 { {one.framework.title()} }
                                span { class: if one.comparable { "tag verdict-passing" } else { "tag scan-pending" },
                                    title: if one.comparable { Words::HistoryComparable.get(l) } else { Words::HistoryNotComparable.get(l) },
                                    {if one.comparable { Words::HistoryComparableShort.get(l) } else { Words::HistoryNotComparableShort.get(l) }} }
                            }
                            if let Some(step) = &newest {
                                p { class: "history-now",
                                    span { class: "kpi-value", "{step.snapshot.score} %" } " "
                                    {status_tag(l, step.snapshot.status)} " "
                                    if let Some(moved) = moved {
                                        span { class: if moved > 0 { "ok-ink" } else if moved < 0 { "danger-ink" } else { "muted" },
                                            {fill(Words::HistoryMoved.get(l), &[
                                                ("delta", &if moved > 0 { format!("+{moved}") } else { moved.to_string() }),
                                                ("months", &one.steps.len().to_string()),
                                            ])} }
                                    }
                                }
                            }
                            {sparkline(l, &one)}
                            p { class: "hint", {if one.comparable { Words::HistoryComparable.get(l) } else { Words::HistoryNotComparable.get(l) }} }
                            if let Some(step) = &newest {
                                p { class: "history-why", strong { "{step.snapshot.period}" } " \u{b7} " {because(l, step, previous)} }
                            }
                            details { class: "history-months",
                                summary { {Words::HistoryMonths.get(l)} }
                                div { class: "table-scroll",
                                table {
                                    thead { tr {
                                        th { {Words::ColPeriod.get(l)} }
                                        th { class: "num", {Words::ColScore.get(l)} }
                                        th { {Words::ColStatus.get(l)} }
                                        th { class: "num", {Words::ColDelta.get(l)} }
                                    } }
                                    tbody {
                                        for (i, step) in one.steps.iter().enumerate().rev() {
                                            tr { key: "{step.snapshot.period}",
                                                td { "{step.snapshot.period}" }
                                                td { class: "num", "{step.snapshot.score} %" }
                                                td { {status_tag(l, step.snapshot.status)} }
                                                td { class: "num", {if step.delta > 0 { format!("+{}", step.delta) } else { step.delta.to_string() }} }
                                            }
                                            // A card is a third of the page: the reason, a sentence, gets the row's
                                            // width under it rather than a fifth column that squeezed the month onto
                                            // two lines and pushed the change out of the card.
                                            tr { class: "row-note",
                                                td { colspan: "4", {because(l, step, i.checked_sub(1).and_then(|p| one.steps.get(p)))} }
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
}

#[component]
pub fn ComplianceHistory() -> Element {
    let l = use_lang()();
    let history = use_api(move |api, token| async move { api.compliance_history(&token).await });
    rsx! {
        section { class: "compliance-history",
            div { class: "page-head",
                div {
                    h1 { {Words::HistoryTitle.get(l)} }
                    p { class: "subtitle", {Words::HistorySubtitle.get(l)} }
                }
            }
            {Loaded::of(l, history).show(|series| rsx! { HistorySeries { lang: l, series: series.clone() } })}
        }
    }
}
