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
    HighImpactFix, RemediationCoverage, RemediationDistribution, SecurityDebtReport, UNPACKAGED,
};

/// The debt's figures — a pure component.
#[component]
pub fn DebtSummary(lang: Lang, report: SecurityDebtReport) -> Element {
    let l = lang;
    rsx! {
        p { {fill(Words::DebtFigures.get(l), &[
            ("open", &report.total_open_issues.to_string()),
            ("hours", &report.total_estimated_hours.to_string()),
            ("days", &report.total_estimated_person_days.to_string()),
        ])} }
        p { class: "hint", {fill(Words::DebtBuckets.get(l), &[
            ("vuln", &report.vulnerabilities_debt_hours.to_string()),
            ("secrets", &report.secrets_debt_hours.to_string()),
            ("sast", &report.sast_debt_hours.to_string()),
            ("iac", &report.iac_debt_hours.to_string()),
            ("licence", &report.license_debt_hours.to_string()),
            ("eol", &report.eol_debt_hours.to_string()),
        ])} }
    }
}

/// The work order — a pure component. A fix no finding announces says so, never an empty arrow.
#[component]
pub fn FixesTable(lang: Lang, fixes: Vec<HighImpactFix>) -> Element {
    let l = lang;
    rsx! {
        h2 { {Words::FixesTitle.get(l)} }
        if fixes.is_empty() { p { {Words::Nothing.get(l)} } }
        table {
            thead { tr {
                th { {Words::ColPackage.get(l)} }
                th { {Words::ColUpgrade.get(l)} }
                th { {Words::ColCves.get(l)} }
                th { {Words::ColLeverage.get(l)} }
                th { {Words::ColTargets.get(l)} }
            } }
            tbody {
                for fix in fixes {
                    tr { key: "{fix.package_name}",
                        td { code { "{fix.package_name}" } }
                        td { "{fix.current_version} → "
                            {fix.recommended_version.clone().unwrap_or_else(|| Words::NoFixPublished.get(l).to_owned())} }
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
                        td { "{fix.leverage_score}" }
                        td { {fix.affected_target_names.join(", ")} }
                    }
                }
            }
        }
    }
}

/// What upgrades cannot close, by family — a pure component.
#[component]
pub fn CoverageNote(lang: Lang, coverage: RemediationCoverage) -> Element {
    let l = lang;
    rsx! {
        h2 { {Words::CoverageTitle.get(l)} }
        p { {fill(Words::CoverageFigures.get(l), &[
            ("addressable", &coverage.addressable_by_upgrade.to_string()),
            ("open", &coverage.open_findings.to_string()),
            ("beyond", &coverage.beyond_upgrades.to_string()),
        ])} }
        ul {
            for gap in coverage.gaps {
                li { key: "{gap.family}",
                    {if gap.family == UNPACKAGED { Words::FamilyUnpackaged.get(l).to_owned() } else { gap.family.clone() }}
                    ": " strong { "{gap.findings}" }
                }
            }
        }
    }
}

/// Remediation time per severity — a pure component. No deadline, no percentage: a dash.
#[component]
pub fn DistributionTable(lang: Lang, distribution: RemediationDistribution) -> Element {
    let l = lang;
    let dash = Words::Dash.get(l);
    let days = move |d: Option<f64>| d.map_or_else(|| dash.to_owned(), |d| format!("{d:.1}"));
    rsx! {
        h2 { {Words::DistributionTitle.get(l)} }
        table {
            thead { tr {
                th { {Words::ColSeverity.get(l)} }
                th { {Words::ColDeadline.get(l)} }
                th { {Words::ColWithin.get(l)} }
                th { {Words::ColLate.get(l)} }
                th { "%" }
                th { {Words::ColMedian.get(l)} }
                th { {Words::ColNinetieth.get(l)} }
                th { {Words::ColOpenOverdue.get(l)} }
                th { {Words::ColOldest.get(l)} }
            } }
            tbody {
                for row in distribution.by_severity {
                    tr { key: "{row.severity}",
                        td { {words::severity(l, row.severity)} }
                        td { {if row.window_days == 0 { dash.to_owned() } else { row.window_days.to_string() }} }
                        td { "{row.within_sla}" }
                        td { "{row.late}" }
                        td { {days(row.percentage_within_sla)} }
                        td { {days(row.median_days)} }
                        td { {days(row.ninetieth_days)} }
                        td { "{row.open_overdue}" }
                        td { {row.oldest_open_days.map_or_else(|| dash.to_owned(), |d| d.to_string())} }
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

#[component]
pub fn Remediation() -> Element {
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
    rsx! {
        section {
            h1 { {Words::RemediationTitle.get(l)} }
            p { class: "subtitle", {Words::RemediationSubtitle.get(l)} }
            div { class: "filters",
                label { {ProjectWords::RemediationScope.get(l)} " "
                    select { value: scope().value(),
                        // A new target is a new plan: the size asked for goes back to ten.
                        onchange: move |e| { scope.set(RemediationScope::parse(&e.value())); wanted.set(FIXES_FIRST); },
                        option { value: "estate", {ProjectWords::WholeEstate.get(l)} }
                        for (value, name) in targets.iter() { option { key: "{value}", value: "{value}", "{name}" } }
                    }
                }
            }
            if targets_failed { p { class: "warning", {ProjectWords::TargetsFailed.get(l)} } }
            {Loaded::of(l, debt).lead(ProjectWords::DebtFailed.get(l)).show(|report| rsx! {
                    DebtSummary { lang: l, report: report.clone() }
                })}
            {Loaded::of(l, fixes).lead(ProjectWords::PlanFailed.get(l)).show(|fixes| rsx! {
                    FixesTable { lang: l, fixes: fixes.clone() }
                    if !fixes.is_empty() {
                        p { class: "facts",
                            {ProjectWords::PlanTotal.get(l)} " " strong { "{closed}" } " " {ProjectWords::ClosedByPlan.get(l)} " · "
                            {fill(ProjectWords::PlanHours.get(l), &[("hours", &format!("{hours:.1}"))])}
                        }
                    }
                    if may_have_more {
                        button { r#type: "button", onclick: move |_| wanted.set(more(wanted())), {ProjectWords::ShowMore.get(l)} }
                    } else if wanted() >= FIXES_CEILING {
                        p { class: "hint", {ProjectWords::CeilingReached.get(l)} }
                    }
                })}
            {Loaded::of(l, coverage).lead(ProjectWords::CoverageFailed.get(l)).show(|coverage| rsx! { CoverageNote { lang: l, coverage: coverage.clone() } })}
            {Loaded::of(l, distribution).show(|distribution| rsx! { DistributionTable { lang: l, distribution: distribution.clone() } })}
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
