//! The remediation screen: what the open backlog costs, the upgrades worth doing first, what upgrades
//! cannot close (so one line against hundreds of findings reads as the plan's admission, not a bug), and
//! how long fixes take per severity — the share within the deadline, the median and the tail.
//!
//! **The plan covers the estate or one target**, repositories and images in one list: the question is "what am I
//! responsible for on Monday", and it is not asked differently for an image. **Ten rows by default, and more on
//! request, never pages**: a short work order is what makes people start, and nobody wants page 4 of a plan —
//! one wants what comes after the first ten, up to the route's fifty. Each of the debt, the plan and what the plan
//! leaves out is read and refused on its own: one unavailable figure does not take the others with it.

use super::{BacklogLink, Loaded, LoadedValue, use_api};
use crate::api::{BacklogFilter, RemediationScope};
use crate::app::use_lang;
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::posture::{self as words, Words};
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::posture::remediation::{
    BySeverity, HighImpactFix, RemediationCoverage, RemediationDistribution, SecurityDebtReport,
    UNPACKAGED,
};

/// Hours as the screen writes them: one decimal, none when whole.
fn hours(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded.fract() == 0.0 {
        format!("{rounded:.0}")
    } else {
        format!("{rounded:.1}")
    }
}

/// A count's share of the largest, in per cent, for a bar: nothing out of nothing draws nothing.
fn share_of(value: f64, largest: f64) -> String {
    if largest <= 0.0 {
        "0".to_owned()
    } else {
        format!("{:.1}", (value / largest * 100.0).clamp(0.0, 100.0))
    }
}

/// A bar of `width` per cent on its track — what the count beside it says, drawn.
fn bar(width: &str, class: &'static str) -> Element {
    rsx! {
        svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
            rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
            rect { class: "grow {class}", x: "0", y: "0", width: "{width}", height: "6", rx: "3" }
        }
    }
}

/// The debt as a key figure: the hours, the person-days and the findings behind them — a pure component.
#[component]
pub fn DebtFigure(lang: Lang, report: SecurityDebtReport) -> Element {
    let l = lang;
    rsx! {
        div { class: "kpi-row",
            p { class: "kpi-value", {fill(Words::HoursShort.get(l), &[("hours", &hours(report.total_estimated_hours))])} }
        }
        p { class: "kpi-note", {fill(Words::KpiEffortNote.get(l), &[
            ("days", &hours(report.total_estimated_person_days)),
            ("open", &report.total_open_issues.to_string()),
        ])} }
    }
}

/// The debt by kind, the heaviest first, as a ranking — a pure component. Each kind opens its open issues.
#[component]
pub fn DebtSummary(lang: Lang, report: SecurityDebtReport) -> Element {
    let l = lang;
    let mut kinds = [
        ("vulnerability", report.vulnerabilities_debt_hours),
        ("sast", report.sast_debt_hours),
        ("eol", report.eol_debt_hours),
        ("license", report.license_debt_hours),
        ("secret", report.secrets_debt_hours),
        ("iac", report.iac_debt_hours),
    ];
    kinds.sort_by(|a, b| b.1.total_cmp(&a.1));
    let largest = kinds.first().map_or(0.0, |k| k.1);
    rsx! {
        div { class: "card ranking",
            h2 { {Words::EffortTitle.get(l)} }
            div { class: "ranking-row ranking-head", "aria-hidden": "true",
                span { {Words::ColKind.get(l)} }
                span { {Words::QualityColShare.get(l)} }
                span { class: "num", {Words::ColHours.get(l)} }
            }
            ol {
                for (kind, value) in kinds {
                    li { key: "{kind}", class: if value > 0.0 { "ranking-row" } else { "ranking-row quiet" },
                        span { class: "ranking-label",
                            BacklogLink { filter: BacklogFilter { kind: Some(kind.to_owned()), ..BacklogFilter::default() },
                                {super::words::finding_type(l, kind)} }
                        }
                        {bar(&share_of(value, largest), "")}
                        span { class: "num", {hours(value)} }
                    }
                }
            }
        }
    }
}

/// The work order — a pure component. A fix no finding announces says so, never an empty arrow; the effect is
/// drawn against the largest of the plan and written beside its bar.
#[component]
pub fn FixesTable(lang: Lang, fixes: Vec<HighImpactFix>) -> Element {
    let l = lang;
    let largest = fixes
        .iter()
        .map(|f| f.leverage_score)
        .fold(0.0_f64, f64::max);
    rsx! {
        if fixes.is_empty() { p { {Words::Nothing.get(l)} } } else {
        div { class: "table-flush",
        table { class: "compact fixes",
            thead { tr {
                th { scope: "col", {Words::ColPackage.get(l)} }
                th { scope: "col", {Words::ColUpgrade.get(l)} }
                th { scope: "col", {Words::ColCves.get(l)} }
                th { scope: "col", {Words::ColLeverage.get(l)} }
                th { scope: "col", {Words::ColTargets.get(l)} }
            } }
            tbody {
                for fix in fixes {
                    tr { key: "{fix.package_name}",
                        th { scope: "row", code { "{fix.package_name}" } }
                        td { class: "upgrade",
                            span { class: "muted", "{fix.current_version} \u{2192} " }
                            strong { {fix.recommended_version.clone().unwrap_or_else(|| Words::NoFixPublished.get(l).to_owned())} }
                        }
                        td {
                            if fix.affected_cves.is_empty() {
                                "{fix.cve_count_resolved}"
                            } else {
                                // Each identifier opens its issues, matched exactly: a `search` would bring those of
                                // `CVE-2021-44228` with `CVE-2021-4428`.
                                details {
                                    summary { {fill(FilterWords::AffectedIdentifiers.get(l), &[("count", &fix.cve_count_resolved.to_string())])} }
                                    ul { class: "identifiers",
                                        for cve in fix.affected_cves.iter() {
                                            li { key: "{cve}",
                                                BacklogLink { filter: BacklogFilter { identifier: Some(cve.clone()), ..BacklogFilter::default() },
                                                    label: FilterWords::IssuesOfIdentifier.get(l).to_owned(),
                                                    code { "{cve}" } } }
                                        }
                                    }
                                }
                            }
                        }
                        td { class: "effect",
                            {bar(&share_of(fix.leverage_score, largest), "")}
                            span { class: "num", {format!("{:.1}", fix.leverage_score)} }
                        }
                        td { class: "chips",
                            for name in fix.affected_target_names.iter() { span { key: "{name}", class: "tag quiet", "{name}" } }
                        }
                    }
                }
            }
        }
        }
        p { class: "hint", {Words::EffectHint.get(l)} }
        }
    }
}

/// What upgrades cannot close, by family, as a ranking — a pure component. A family opens its issues; the
/// vulnerabilities naming no package are no filter, and are named only.
#[component]
pub fn CoverageNote(lang: Lang, coverage: RemediationCoverage) -> Element {
    let l = lang;
    let largest = coverage.gaps.iter().map(|g| g.findings).max().unwrap_or(0);
    rsx! {
        div { class: "card ranking",
            div { class: "card-head",
                h2 { {Words::CoverageTitle.get(l)} }
                span { class: "hint", {fill(Words::CoverageShort.get(l), &[
                    ("beyond", &coverage.beyond_upgrades.to_string()),
                    ("open", &coverage.open_findings.to_string()),
                ])} }
            }
            if coverage.gaps.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } }
            ol {
                for gap in coverage.gaps {
                    li { key: "{gap.family}", class: "ranking-row",
                        span { class: "ranking-label",
                            if gap.family == UNPACKAGED {
                                {Words::FamilyUnpackaged.get(l)}
                            } else {
                                BacklogLink { filter: BacklogFilter { kind: Some(gap.family.clone()), ..BacklogFilter::default() },
                                    {super::words::finding_type(l, &gap.family)} }
                            }
                        }
                        {bar(&share_of(f64::from(u32::try_from(gap.findings).unwrap_or(0)), f64::from(u32::try_from(largest).unwrap_or(0))), "quiet")}
                        span { class: "num", "{gap.findings}" }
                    }
                }
            }
            p { class: "card-foot hint", {fill(Words::CoverageFigures.get(l), &[
                ("addressable", &coverage.addressable_by_upgrade.to_string()),
                ("open", &coverage.open_findings.to_string()),
                ("beyond", &coverage.beyond_upgrades.to_string()),
            ])} }
        }
    }
}

/// A severity with nothing in it — no deadline, nothing resolved, nothing open — says nothing: left out.
fn says_something(row: &BySeverity) -> bool {
    row.window_days > 0
        || row.within_sla + row.late > 0
        || row.open_overdue > 0
        || row.oldest_open_days.is_some()
}

/// Remediation time per severity — a pure component. A severity's resolutions as one bar, within the deadline
/// then late; the median with its tail in the title; the overdue open marked. No deadline, no percentage: a dash.
#[component]
pub fn DistributionTable(lang: Lang, distribution: RemediationDistribution) -> Element {
    let l = lang;
    let dash = Words::Dash.get(l);
    let day = move |d: i64| fill(Words::DaysShort.get(l), &[("days", &d.to_string())]);
    let days = move |d: Option<f64>| {
        d.map_or_else(
            || dash.to_owned(),
            |d| fill(Words::DaysShort.get(l), &[("days", &hours(d))]),
        )
    };
    rsx! {
        div { class: "table-flush",
        table { class: "compact sla",
            thead { tr {
                th { scope: "col", {Words::ColSeverity.get(l)} }
                th { scope: "col", {Words::ColDeadline.get(l)} }
                th { scope: "col", {Words::ColResolvedSplit.get(l)} }
                th { scope: "col", class: "num", {Words::ColOnTime.get(l)} }
                th { scope: "col", class: "num", {Words::ColMedian.get(l)} }
                th { scope: "col", class: "num", {Words::ColOpenOverdue.get(l)} }
                th { scope: "col", class: "num", {Words::ColOldest.get(l)} }
            } }
            tbody {
                for row in distribution.by_severity.iter().filter(|r| says_something(r)) {
                    tr { key: "{row.severity}",
                        th { scope: "row", span { class: "tag severity-{row.severity}", {super::words::severity(l, Some(&row.severity.to_string()))} } }
                        td { class: "muted", {if row.window_days == 0 { dash.to_owned() } else { day(row.window_days) }} }
                        td {
                            if row.within_sla + row.late == 0 {
                                span { class: "muted", {Words::NoResolution.get(l)} }
                            } else {
                                {
                                    let total = row.within_sla + row.late;
                                    #[expect(clippy::cast_precision_loss)]
                                    let within = row.within_sla as f64 * 100.0 / total as f64;
                                    rsx! {
                                        span { class: "resolved",
                                            svg { class: "bar split", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                                                rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                                                rect { class: "within", x: "0", y: "0", width: format!("{within:.1}"), height: "6" }
                                                rect { class: "late", x: format!("{within:.1}"), y: "0", width: format!("{:.1}", 100.0 - within), height: "6" }
                                            }
                                            small { {fill(Words::WithinLate.get(l), &[("within", &row.within_sla.to_string()), ("late", &row.late.to_string())])} }
                                        }
                                    }
                                }
                            }
                        }
                        td { class: "num", {row.percentage_within_sla.map_or_else(|| dash.to_owned(), |p| format!("{p:.0} %"))} }
                        td { class: "num",
                            title: row.ninetieth_days.map(|d| fill(Words::NinetiethTitle.get(l), &[("days", &hours(d))])).unwrap_or_default(),
                            {days(row.median_days)} }
                        td { class: "num",
                            if row.open_overdue > 0 { span { class: "tag verdict-failing", "{row.open_overdue}" } } else { span { class: "muted", "0" } }
                        }
                        td { class: if row.window_days > 0 && row.oldest_open_days.is_some_and(|d| d > row.window_days) { "num late" } else { "num" },
                            {row.oldest_open_days.map_or_else(|| dash.to_owned(), day)} }
                    }
                }
            }
        }
        }
    }
}

/// The size asked for after `wanted`: twice and five more, up to the route's ceiling.
#[must_use]
pub(super) fn more(wanted: u32) -> u32 {
    (wanted * 2 + 5).min(FIXES_CEILING)
}

/// The most rows the work order asks for: the route's ceiling, and beyond it no longer a work order.
pub(super) const FIXES_CEILING: u32 = 50;
/// The rows asked for first.
pub(super) const FIXES_FIRST: u32 = 10;

/// What the rows shown close, and the hours they cost: one CVE under two packages counts twice — findings, not
/// vulnerabilities, and the label says so.
#[must_use]
pub(super) fn plan_total(fixes: &[HighImpactFix]) -> (i64, f64) {
    let closed = fixes.iter().map(|f| f.cve_count_resolved).sum();
    let hours = fixes.iter().map(|f| f.estimated_hours).sum::<f64>();
    (closed, (hours * 10.0).round() / 10.0)
}

/// The remediation page: "One update, many fixes" in the simplified view, the full work order with its effort,
/// deadlines and scope in the normal one. Two components, so that neither's hooks depend on the switch.
#[component]
pub fn Remediation() -> Element {
    let session = crate::session::use_session();
    let simplified = session
        .read()
        .as_ref()
        .is_some_and(|s| s.user.view == vectispire_contracts::view::ViewMode::Simplified);
    if simplified {
        rsx! { super::FixPlan {} }
    } else {
        rsx! { FullRemediation {} }
    }
}

#[component]
pub fn FullRemediation() -> Element {
    let l = use_lang()();
    let mut scope = use_signal(RemediationScope::default);
    let mut wanted = use_signal(|| FIXES_FIRST);
    // The targets to choose from, read apart: being unable to list them does not prevent reading the estate's plan.
    let repositories = use_api(move |api, token| async move { api.repositories(&token).await });
    let containers = use_api(move |api, token| async move { api.containers(&token).await });
    let debt = use_api(move |api, token| {
        let scope = scope();
        async move { api.debt_of(&token, scope).await }
    });
    let fixes = use_api(move |api, token| {
        let (scope, wanted) = (scope(), wanted());
        async move { api.fixes_of(&token, scope, wanted).await }
    });
    let coverage = use_api(move |api, token| {
        let scope = scope();
        async move { api.coverage_of(&token, scope).await }
    });
    let distribution =
        use_api(move |api, token| async move { api.remediation_distribution(&token, 90).await });
    let mut targets: Vec<(String, String)> = repositories
        .loaded()
        .unwrap_or_default()
        .into_iter()
        .map(|r| (RemediationScope::Repository(r.id).value(), r.display_name))
        .collect();
    targets.extend(
        containers
            .loaded()
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                (
                    RemediationScope::Container(c.id).value(),
                    format!("{}:{}", c.image_name, c.tag),
                )
            }),
    );
    let targets_failed = repositories.read().as_ref().is_some_and(Result::is_err)
        || containers.read().as_ref().is_some_and(Result::is_err);
    let shown = fixes.loaded().unwrap_or_default();
    // As many as asked: there may be more, until the ceiling.
    let may_have_more = wanted() < FIXES_CEILING && shown.len() >= wanted() as usize;
    let (closed, hours) = plan_total(&shown);
    let overdue_open = distribution
        .loaded()
        .map(|d| d.by_severity.iter().map(|r| r.open_overdue).sum::<i64>());
    rsx! {
        section {
            div { class: "page-head",
                div {
                    h1 { {Words::RemediationTitle.get(l)} }
                    p { class: "subtitle", {Words::RemediationSubtitle.get(l)} }
                }
                label { class: "scope", {ProjectWords::RemediationScope.get(l)}
                    select { value: scope().value(),
                        // A new target is a new plan: the size asked for goes back to ten.
                        onchange: move |e| { scope.set(RemediationScope::parse(&e.value())); wanted.set(FIXES_FIRST); },
                        option { value: "estate", {ProjectWords::WholeEstate.get(l)} }
                        for (value, name) in targets.iter() { option { key: "{value}", value: "{value}", "{name}" } }
                    }
                }
            }
            if targets_failed { p { class: "warning", {ProjectWords::TargetsFailed.get(l)} } }
            div { class: "kpis",
                div { class: "card kpi",
                    p { class: "kpi-label", {Words::KpiEffort.get(l)} }
                    {Loaded::of(l, debt).lead(ProjectWords::DebtFailed.get(l)).show(|report| rsx! { DebtFigure { lang: l, report: report.clone() } })}
                }
                div { class: "card kpi",
                    p { class: "kpi-label", {Words::KpiByUpgrade.get(l)} }
                    {Loaded::of(l, coverage).lead(ProjectWords::CoverageFailed.get(l)).show(|c| rsx! {
                        div { class: "kpi-row",
                            p { class: "kpi-value", "{c.addressable_by_upgrade}" span { class: "kpi-of", {format!(" / {}", c.open_findings)} } }
                            {bar(&share_of(f64::from(u32::try_from(c.addressable_by_upgrade).unwrap_or(0)), f64::from(u32::try_from(c.open_findings).unwrap_or(0))), "kpi-mark-grow")}
                        }
                        p { class: "kpi-note", {fill(Words::KpiByUpgradeNote.get(l), &[("beyond", &c.beyond_upgrades.to_string())])} }
                    })}
                }
                div { class: "card kpi",
                    p { class: "kpi-label", {Words::KpiOverdueOpen.get(l)} }
                    div { class: "kpi-row",
                        p { class: if overdue_open.unwrap_or(0) > 0 { "kpi-value late" } else { "kpi-value" },
                            {overdue_open.map_or_else(|| Words::Dash.get(l).to_owned(), |n| n.to_string())} }
                    }
                    p { class: "kpi-note", {Words::KpiOverdueOpenNote.get(l)} }
                }
                div { class: "card kpi",
                    p { class: "kpi-label", {Words::KpiOldest.get(l)} }
                    div { class: "kpi-row",
                        p { class: "kpi-value",
                            {distribution.loaded().and_then(|d| d.oldest_open_days).map_or_else(
                                || Words::Dash.get(l).to_owned(),
                                |d| fill(Words::DaysShort.get(l), &[("days", &d.to_string())]))} }
                    }
                    p { class: "kpi-note",
                        {distribution.loaded().and_then(|d| d.oldest_open_severity).map(|s| words::severity(l, s).to_owned()).unwrap_or_default()} }
                }
            }
            div { class: "rankings two",
                {Loaded::of(l, debt).show(|report| rsx! { DebtSummary { lang: l, report: report.clone() } })}
                {Loaded::of(l, coverage).show(|coverage| rsx! { CoverageNote { lang: l, coverage: coverage.clone() } })}
            }
            div { class: "card wide-card",
                div { class: "card-head",
                    h2 { {Words::FixesTitle.get(l)} }
                    if !shown.is_empty() {
                        span { class: "hint",
                            {ProjectWords::PlanTotal.get(l)} " " strong { "{closed}" } " " {ProjectWords::ClosedByPlan.get(l)} " \u{b7} "
                            {fill(ProjectWords::PlanHours.get(l), &[("hours", &format!("{hours:.1}"))])}
                        }
                    }
                }
                {Loaded::of(l, fixes).lead(ProjectWords::PlanFailed.get(l)).show(|fixes| rsx! {
                    FixesTable { lang: l, fixes: fixes.clone() }
                    if may_have_more {
                        button { r#type: "button", class: "secondary", onclick: move |_| wanted.set(more(wanted())), {ProjectWords::ShowMore.get(l)} }
                    } else if wanted() >= FIXES_CEILING {
                        p { class: "hint", {ProjectWords::CeilingReached.get(l)} }
                    }
                })}
            }
            div { class: "card wide-card",
                div { class: "card-head",
                    h2 { {Words::DistributionTitle.get(l)} }
                }
                {Loaded::of(l, distribution).show(|distribution| rsx! { DistributionTable { lang: l, distribution: distribution.clone() } })}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_grows_in_steps_up_to_the_ceiling() {
        assert_eq!(more(FIXES_FIRST), 25);
        assert_eq!(more(25), 50);
        assert_eq!(more(50), 50);
    }
}
