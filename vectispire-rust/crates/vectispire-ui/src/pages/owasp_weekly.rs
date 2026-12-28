//! The OWASP record week by week — Angular's `owasp-weekly`: a window (the last 12, 26 or 52 weeks, or a range of
//! days), the heatmap, a chosen week's figures beside the week before and its grid, the open findings as curves —
//! in total and per chosen category — and the flows as bars, and every figure again as a table.
//!
//! **"The last N weeks" is counted from the week the server calls current**, read from its first answer: the
//! browser's clock is not the server's, and a window that ended a week early or late would say so nowhere.
//!
//! The counts are not links to the backlog here: the issues list's filtered links are another lot's (they need the
//! list to read its filters from the address first).

use super::{Loaded, use_api};
use crate::api::{OwaspScope, WeeklyWindow};
use crate::charts;
use crate::i18n::owasp as owasp_words;
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use time::Duration;
use time::macros::format_description;
use vectispire_contracts::owasp::weekly::{Week, WeeklyCoverage};

/// The windows Angular offered, in weeks.
pub(super) const WINDOW_SIZES: [u32; 3] = [12, 26, 52];

fn date(day: &str) -> Option<time::Date> {
    time::Date::parse(day.trim(), format_description!("[year]-[month]-[day]")).ok()
}

fn shifted(day: &str, days: i64) -> Option<String> {
    let moved = date(day)?.checked_add(Duration::days(days))?;
    Some(format!(
        "{:04}-{:02}-{:02}",
        moved.year(),
        u8::from(moved.month()),
        moved.day()
    ))
}

/// The last `weeks` weeks to `current`, the Monday the server called current: `from` that many weeks back, `to`
/// left to the server. The default window when `current` is unknown.
#[must_use]
pub fn last_weeks(current: Option<&str>, weeks: u32) -> WeeklyWindow {
    let from = current.and_then(|c| shifted(c, -7 * (i64::from(weeks.max(1)) - 1)));
    WeeklyWindow { from, to: None }
}

/// A week's Sunday, the day its window closes.
#[must_use]
pub(super) fn sunday(week_start: &str) -> String {
    shifted(week_start, 6).unwrap_or_else(|| week_start.to_owned())
}

/// The change from the week before, signed; nothing when there is no week before or either figure is unknown.
#[must_use]
pub(super) fn delta(now: Option<i64>, before: Option<i64>) -> String {
    match (now, before) {
        (Some(now), Some(before)) => match now - before {
            0 => "±0".to_owned(),
            d if d > 0 => format!("+{d}"),
            d => format!("−{}", d.unsigned_abs()),
        },
        _ => String::new(),
    }
}

/// The open findings of every week, in total or for one category.
#[must_use]
pub(super) fn open_series(weeks: &[Week], category: Option<&str>) -> Vec<u64> {
    weeks
        .iter()
        .map(|week| {
            let open = match category {
                None => week.open,
                Some(id) => week
                    .categories
                    .iter()
                    .find(|c| c.category == id)
                    .map_or(0, |c| c.open),
            };
            u64::try_from(open).unwrap_or(0)
        })
        .collect()
}

/// Every week's `(opened, reopened, resolved)`, in total or for one category; an unknown reopening is no bar.
#[must_use]
pub(super) fn flow_series(weeks: &[Week], category: Option<&str>) -> Vec<(u64, u64, u64)> {
    let n = |v: i64| u64::try_from(v).unwrap_or(0);
    weeks
        .iter()
        .map(|week| match category {
            None => (
                n(week.opened),
                n(week.reopened.unwrap_or(0)),
                n(week.resolved),
            ),
            Some(id) => week
                .categories
                .iter()
                .find(|c| c.category == id)
                .map_or((0, 0, 0), |c| {
                    (n(c.opened), n(c.reopened.unwrap_or(0)), n(c.resolved))
                }),
        })
        .collect()
}

fn known(value: Option<i64>) -> String {
    value.map_or_else(|| "—".to_owned(), |v| v.to_string())
}

/// One figure of the chosen week, with its change.
#[component]
fn Figure(label: String, value: String, change: String) -> Element {
    rsx! {
        div { class: "card",
            div { class: "kpi-value", "{value}" }
            div { class: "kpi-label", "{label}" }
            if !change.is_empty() { div { class: "kpi-note", "{change}" } }
        }
    }
}

/// The chosen week: its figures against the week before, and its grid — a pure component.
#[component]
pub fn WeekFigures(lang: Lang, week: Week, previous: Option<Week>) -> Element {
    let l = lang;
    // Recorded and reconstructed count open differently: no change is shown between them for those figures.
    let comparable = previous
        .as_ref()
        .is_some_and(|p| p.reconstructed == week.reconstructed);
    let before = |f: fn(&Week) -> Option<i64>| {
        if comparable {
            previous.as_ref().and_then(f)
        } else {
            None
        }
    };
    let flow_before = |f: fn(&Week) -> Option<i64>| previous.as_ref().and_then(f);
    rsx! {
        section { class: "week-figures", aria_label: ProjectWords::WeeklyIndicators.get(l),
            h3 { {fill(ProjectWords::WeekOf.get(l), &[("from", &week.week_start), ("to", &sunday(&week.week_start))])} }
            p { class: "muted",
                if week.reconstructed {
                    {ProjectWords::WeekReconstructedLong.get(l)}
                } else {
                    {ProjectWords::WeekRecorded.get(l)} " " {week.captured_at.map(super::words::minute).unwrap_or_default()}
                }
            }
            div { class: "kpis",
                Figure { label: ProjectWords::FigureMeasured.get(l).to_owned(), value: known(week.categories_measured),
                    change: delta(week.categories_measured, before(|w| w.categories_measured)) }
                Figure { label: ProjectWords::FigureOpen.get(l).to_owned(), value: week.open.to_string(),
                    change: delta(Some(week.open), before(|w| Some(w.open))) }
                Figure { label: ProjectWords::FigureSettled.get(l).to_owned(), value: known(week.settled),
                    change: delta(week.settled, before(|w| w.settled)) }
                Figure { label: ProjectWords::FigureOpened.get(l).to_owned(), value: week.opened.to_string(),
                    change: delta(Some(week.opened), flow_before(|w| Some(w.opened))) }
                Figure { label: ProjectWords::FigureResolved.get(l).to_owned(), value: week.resolved.to_string(),
                    change: delta(Some(week.resolved), flow_before(|w| Some(w.resolved))) }
                Figure { label: ProjectWords::FigureReopened.get(l).to_owned(),
                    value: week.reopened.map_or_else(|| ProjectWords::ReopenedUnknownShort.get(l).to_owned(), |r| r.to_string()),
                    change: delta(week.reopened, flow_before(|w| w.reopened)) }
            }
            if previous.as_ref().is_some_and(|p| p.reconstructed != week.reconstructed) {
                p { class: "hint", {ProjectWords::DeltaNotComparable.get(l)} }
            }
            table { class: "week-grid",
                thead { tr {
                    th { {owasp_words::Words::ColCategory.get(l)} }
                    th { {owasp_words::Words::ColState.get(l)} }
                    th { {ProjectWords::FigureOpen.get(l)} }
                    th { {ProjectWords::FigureSettled.get(l)} }
                    th { {ProjectWords::FigureOpened.get(l)} }
                    th { {ProjectWords::FigureResolved.get(l)} }
                    th { {ProjectWords::FigureReopened.get(l)} }
                } }
                tbody {
                    for line in week.categories.iter() {
                        tr { key: "{line.category}",
                            td { strong { "{line.category}" } " " {crate::i18n::owasp::category(l, &line.category, &line.title)} }
                            td { class: owasp_words::state_class(line.state), {owasp_words::state(l, line.state, line.open)} }
                            td { "{line.open}" }
                            td { class: "muted", {known(line.settled)} }
                            td { "{line.opened}" }
                            td { "{line.resolved}" }
                            td { {known(line.reopened)} }
                        }
                    }
                    tr { class: "total",
                        th { scope: "row", {ProjectWords::Total.get(l)} }
                        td {}
                        td { "{week.open}" }
                        td { class: "muted", {known(week.settled)} }
                        td { "{week.opened}" }
                        td { "{week.resolved}" }
                        td { {known(week.reopened)} }
                    }
                }
            }
        }
    }
}

/// The open findings as curves — the total, and each chosen category — a pure component.
#[component]
pub fn OpenCurves(lang: Lang, weeks: Vec<Week>, categories: Vec<String>) -> Element {
    let l = lang;
    let (w, h) = (600.0_f64, 180.0_f64);
    let total = open_series(&weeks, None);
    let series: Vec<(String, Vec<u64>)> = categories
        .iter()
        .map(|c| (c.clone(), open_series(&weeks, Some(c))))
        .collect();
    let top = charts::nice_top(total.iter().copied().max().unwrap_or(0));
    let first = weeks
        .first()
        .map(|w| w.week_start.clone())
        .unwrap_or_default();
    let last = weeks
        .last()
        .map(|w| w.week_start.clone())
        .unwrap_or_default();
    rsx! {
        figure { class: "trend",
            p { class: "legend", "aria-hidden": "true",
                span { class: "key open", {ProjectWords::Total.get(l)} }
                for (index, (category, _)) in series.iter().enumerate() {
                    span { key: "{category}", class: "key series-{index % 4}", "{category}" }
                }
            }
            svg { view_box: "0 -8 640 212", role: "img", "aria-label": ProjectWords::CurvesAria.get(l),
                g { class: "grid",
                    for i in 0..=4_u32 { path { key: "{i}", d: format!("M40 {:.1}H640", f64::from(i) * h / 4.0) } }
                }
                g { class: "axis",
                    // Under four, the quarters would round to the same figure twice: the ends alone are labelled.
                    for i in (0..=4_u32).filter(|i| top >= 4 || *i == 0 || *i == 4) {
                        text { key: "{i}", x: "32", y: format!("{:.1}", f64::from(i).mul_add(h / 4.0, 4.0)), text_anchor: "end",
                            {(top - u64::from(i) * top / 4).to_string()}
                        }
                    }
                    text { x: "40", y: "200", "{first}" }
                    text { x: "640", y: "200", text_anchor: "end", "{last}" }
                }
                g { transform: "translate(40 0)",
                    path { class: "open draw", d: charts::line(&total, w, h, 0.0, top), "pathLength": "1" }
                    for (index, (category, values)) in series.iter().enumerate() {
                        path { key: "{category}", class: "series-{index % 4} draw", "pathLength": "1",
                            d: charts::line(values, w, h, 0.0, top) }
                    }
                }
            }
        }
    }
}

/// The flows as bars around zero — the opened and reopened up, the resolved down — a pure component.
#[component]
pub fn FlowBars(lang: Lang, weeks: Vec<Week>, category: Option<String>) -> Element {
    let l = lang;
    let (w, h) = (600.0_f64, 180.0_f64);
    let (bars, zero, top, bottom) = charts::flows(&flow_series(&weeks, category.as_deref()), w, h);
    rsx! {
        figure { class: "trend flows",
            p { class: "legend", "aria-hidden": "true",
                span { class: "key opened", {ProjectWords::Opened.get(l)} }
                span { class: "key reopened", {ProjectWords::Reopened.get(l)} }
                span { class: "key resolved-bar", {ProjectWords::Resolved.get(l)} }
            }
            svg { view_box: "0 -8 640 196", role: "img", "aria-label": ProjectWords::FlowsAria.get(l),
                g { class: "axis",
                    text { x: "32", y: "4", text_anchor: "end", "{top}" }
                    text { x: "32", y: format!("{:.1}", zero + 4.0), text_anchor: "end", "0" }
                    text { x: "32", y: format!("{:.1}", h + 4.0), text_anchor: "end", "{bottom}" }
                }
                g { class: "grid", path { d: format!("M40 {zero:.1}H640") } }
                g { transform: "translate(40 0)",
                    for (index, bar) in bars.iter().enumerate() {
                        g { key: "{index}",
                            rect { class: "bar opened grow-up", x: format!("{:.1}", bar.x), y: format!("{:.1}", bar.up.0), width: format!("{:.1}", bar.width), height: format!("{:.1}", bar.up.1), rx: "2" }
                            rect { class: "bar reopened grow-up", x: format!("{:.1}", bar.x), y: format!("{:.1}", bar.stacked.0), width: format!("{:.1}", bar.width), height: format!("{:.1}", bar.stacked.1), rx: "2" }
                            rect { class: "bar resolved-bar grow-down", x: format!("{:.1}", bar.x), y: format!("{:.1}", bar.down.0), width: format!("{:.1}", bar.width), height: format!("{:.1}", bar.down.1), rx: "2" }
                        }
                    }
                }
            }
        }
    }
}

/// Every week's figures, the charts' text — a pure component.
#[component]
pub fn WeeksTable(lang: Lang, weeks: Vec<Week>) -> Element {
    let l = lang;
    rsx! {
        details {
            summary { {ProjectWords::AsTable.get(l)} }
            table {
                thead { tr {
                    th { {ProjectWords::Week.get(l)} } th { {ProjectWords::FigureOpen.get(l)} } th { {ProjectWords::FigureSettled.get(l)} }
                    th { {ProjectWords::FigureOpened.get(l)} } th { {ProjectWords::FigureResolved.get(l)} } th { {ProjectWords::FigureReopened.get(l)} }
                    th { {ProjectWords::Source.get(l)} }
                } }
                tbody {
                    for week in weeks.iter() {
                        tr { key: "{week.week_start}",
                            td { "{week.week_start}" }
                            td { "{week.open}" }
                            td { class: "muted", {known(week.settled)} }
                            td { "{week.opened}" }
                            td { "{week.resolved}" }
                            td { {known(week.reopened)} }
                            td { class: "muted", {if week.reconstructed { ProjectWords::SourceReconstructed } else { ProjectWords::SourceRecorded }.get(l)} }
                        }
                    }
                }
            }
        }
    }
}

/// The whole weekly view of one answer: the window's text, the heatmap, the chosen week, the charts and the
/// notes — a pure component; the choices are the caller's.
#[component]
pub fn WeeklyView(
    lang: Lang,
    weekly: WeeklyCoverage,
    selected: Option<String>,
    curves: Vec<String>,
    flow: Option<String>,
    on_select: EventHandler<String>,
    on_curves: EventHandler<Vec<String>>,
    on_flow: EventHandler<Option<String>>,
    /// What the weeks were computed over: the heatmap's figures open the issue list of the same scope.
    #[props(default)]
    scope: OwaspScope,
) -> Element {
    let l = lang;
    let weeks = weekly.weeks.clone();
    let chosen = selected
        .as_deref()
        .and_then(|s| weeks.iter().position(|w| w.week_start == s))
        .or_else(|| weeks.len().checked_sub(1));
    let categories: Vec<(String, String)> = weeks
        .last()
        .map(|w| {
            w.categories
                .iter()
                .map(|c| {
                    (
                        c.category.clone(),
                        crate::i18n::owasp::category(l, &c.category, &c.title).to_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let any_reconstructed = weeks.iter().any(|w| w.reconstructed);
    let any_reopened_unknown = weeks.iter().any(|w| w.reopened.is_none());
    let last_sunday = weeks
        .last()
        .map(|w| sunday(&w.week_start))
        .unwrap_or_default();
    rsx! {
        p { class: "muted",
            {fill(ProjectWords::WindowText.get(l), &[("from", &weekly.from), ("to", &last_sunday)])}
            if let Some(scope) = &weekly.scope {
                " · {scope.name}"
                if scope.partial { " — " {fill(ProjectWords::WeeklyScopePartial.get(l), &[("count", &scope.target_count.to_string())])} }
            }
        }
        // Fifty-two columns do not fit a page: the grid scrolls sideways in its own region, reachable by the keyboard.
        div { class: "table-scroll", tabindex: "0", role: "region", aria_label: ProjectWords::HeatmapRegion.get(l),
            super::WeeklyHeatmap { lang: l, weekly: weekly.clone(), scope }
        }
        div { class: "views week-picker", role: "group", aria_label: ProjectWords::WeekPicker.get(l),
            for (index, week) in weeks.iter().enumerate() {
                {
                    let start = week.week_start.clone();
                    rsx! {
                        button { r#type: "button", key: "{week.week_start}", aria_pressed: chosen == Some(index),
                            aria_label: fill(ProjectWords::SelectWeek.get(l), &[("week", &week.week_start)]),
                            onclick: move |_| on_select.call(start.clone()),
                            {week.week_start.get(5..).unwrap_or(&week.week_start).to_owned()}
                        }
                    }
                }
            }
        }
        if let Some(index) = chosen {
            WeekFigures { lang: l, week: weeks[index].clone(), previous: index.checked_sub(1).map(|p| weeks[p].clone()) }
        }
        div { class: "cards",
            section { class: "card",
                h3 { {ProjectWords::CurvesTitle.get(l)} }
                fieldset { class: "chips",
                    legend { {ProjectWords::CurvesPick.get(l)} }
                    for (id, title) in categories.iter() {
                        {
                            let on = curves.contains(id);
                            let (id, picked) = (id.clone(), curves.clone());
                            rsx! {
                                label { key: "{id}", class: "chip", title: "{title}",
                                    input { r#type: "checkbox", checked: on,
                                        onchange: move |e| {
                                            let mut next: Vec<String> = picked.iter().filter(|c| **c != id).cloned().collect();
                                            if e.checked() { next.push(id.clone()); }
                                            on_curves.call(next);
                                        } }
                                    " {id}"
                                }
                            }
                        }
                    }
                }
                OpenCurves { lang: l, weeks: weeks.clone(), categories: curves.clone() }
            }
            section { class: "card",
                h3 { {ProjectWords::FlowsTitle.get(l)} }
                label { {ProjectWords::FlowsPick.get(l)} " "
                    select { value: flow.clone().unwrap_or_default(),
                        onchange: move |e| { let v = e.value(); on_flow.call((!v.is_empty()).then_some(v)); },
                        option { value: "", {ProjectWords::Total.get(l)} }
                        for (id, title) in categories.iter() {
                            option { key: "{id}", value: "{id}", selected: flow.as_deref() == Some(id.as_str()), "{id} {title}" }
                        }
                    }
                }
                FlowBars { lang: l, weeks: weeks.clone(), category: flow.clone() }
            }
        }
        WeeksTable { lang: l, weeks: weeks.clone() }
        if any_reconstructed { p { class: "hint", {ProjectWords::ReconstructedNote.get(l)} } }
        if any_reopened_unknown {
            p { class: "hint",
                {match &weekly.reopened_recorded_from {
                    Some(since) => fill(ProjectWords::ReopenedNote.get(l), &[("date", since)]),
                    None => ProjectWords::ReopenedNoteNone.get(l).to_owned(),
                }}
            }
        }
    }
}

/// The weekly view over `scope`, with its window.
#[component]
pub fn WeeklyPanel(lang: Lang, scope: OwaspScope) -> Element {
    let l = lang;
    let mut choice = use_signal(|| format!("last:{}", WINDOW_SIZES[0]));
    let mut window = use_signal(WeeklyWindow::default);
    let mut range_from = use_signal(String::new);
    let mut range_to = use_signal(String::new);
    // The Monday the server called current, read from its answer to the default window.
    let mut current = use_signal(|| None::<String>);
    let mut selected = use_signal(|| None::<String>);
    let mut curves = use_signal(Vec::<String>::new);
    let mut flow = use_signal(|| None::<String>);
    let weekly = use_api(move |api, token| {
        let asked = window();
        let scope = scope;
        async move {
            let answer = api.owasp_weekly_window(&token, scope, &asked).await;
            if let Ok(found) = &answer
                && asked == WeeklyWindow::default()
            {
                current.set(found.weeks.last().map(|w| w.week_start.clone()));
            }
            answer
        }
    });
    let mut change_window = move |value: String| {
        selected.set(None);
        if value == "range" {
            // The range starts as the weeks on screen, so "apply" without a change asks for the same.
            if let Some(found) = weekly.read().as_ref().and_then(|r| r.as_ref().ok()) {
                range_from.set(
                    found
                        .weeks
                        .first()
                        .map(|w| w.week_start.clone())
                        .unwrap_or_default(),
                );
                range_to.set(
                    found
                        .weeks
                        .last()
                        .map(|w| w.week_start.clone())
                        .unwrap_or_default(),
                );
            }
        } else if let Some(weeks) = value
            .strip_prefix("last:")
            .and_then(|n| n.parse::<u32>().ok())
        {
            window.set(if weeks == WINDOW_SIZES[0] {
                WeeklyWindow::default()
            } else {
                last_weeks(current().as_deref(), weeks)
            });
        }
        choice.set(value);
    };
    let apply = move |_| {
        selected.set(None);
        window.set(WeeklyWindow {
            from: Some(range_from()),
            to: Some(range_to()),
        });
    };
    rsx! {
        section { class: "owasp-weekly",
            div { class: "filters",
                label { {ProjectWords::Window.get(l)} " "
                    select { value: "{choice}", onchange: move |e| change_window(e.value()),
                        for weeks in WINDOW_SIZES {
                            option { key: "{weeks}", value: "last:{weeks}", selected: choice() == format!("last:{weeks}"),
                                {fill(ProjectWords::WindowLast.get(l), &[("weeks", &weeks.to_string())])} }
                        }
                        option { value: "range", selected: choice() == "range", {ProjectWords::WindowRange.get(l)} }
                    }
                }
                if choice() == "range" {
                    label { {ProjectWords::From.get(l)} " " input { r#type: "date", value: "{range_from}", oninput: move |e| range_from.set(e.value()) } }
                    label { {ProjectWords::To.get(l)} " " input { r#type: "date", value: "{range_to}", oninput: move |e| range_to.set(e.value()) } }
                    button { r#type: "button", onclick: apply, {ProjectWords::Apply.get(l)} }
                }
            }
            {Loaded::of(l, weekly).show(|found| rsx! {
                WeeklyView { lang: l, weekly: found.clone(), scope, selected: selected(), curves: curves(), flow: flow(),
                    on_select: move |week| selected.set(Some(week)),
                    on_curves: move |next| curves.set(next),
                    on_flow: move |next| flow.set(next),
                }
            })}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_weeks_count_back_from_the_servers_current_week() {
        assert_eq!(
            last_weeks(Some("2026-12-07"), 26),
            WeeklyWindow {
                from: Some("2026-06-15".to_owned()),
                to: None
            }
        );
        assert_eq!(
            last_weeks(Some("2026-12-07"), 1),
            WeeklyWindow {
                from: Some("2026-12-07".to_owned()),
                to: None
            }
        );
        // Not known yet: the server's default, never a guess from the browser's clock.
        assert_eq!(last_weeks(None, 52), WeeklyWindow::default());
        assert_eq!(sunday("2026-12-28"), "2027-01-03");
    }

    #[test]
    fn a_change_is_signed_and_unknown_is_nothing() {
        assert_eq!(delta(Some(5), Some(3)), "+2");
        assert_eq!(delta(Some(3), Some(5)), "−2");
        assert_eq!(delta(Some(3), Some(3)), "±0");
        assert_eq!(delta(None, Some(3)), "");
        assert_eq!(delta(Some(3), None), "");
    }
}
