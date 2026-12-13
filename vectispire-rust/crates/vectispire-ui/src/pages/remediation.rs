//! The remediation screen: what the open backlog costs, the upgrades worth doing first, what upgrades
//! cannot close (so one line against hundreds of findings reads as the plan's admission, not a bug), and
//! how long fixes take per severity — the share within the deadline, the median and the tail.

use super::{BacklogLink, Loaded, use_api};
use crate::api::BacklogFilter;
use crate::app::use_lang;
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::posture::{self as words, Words};
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_domain::posture::remediation::{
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

#[component]
pub fn Remediation() -> Element {
    let l = use_lang()();
    let debt = use_api(move |api, token| async move { api.debt(&token).await });
    let coverage = use_api(move |api, token| async move { api.remediation_coverage(&token).await });
    let distribution =
        use_api(move |api, token| async move { api.remediation_distribution(&token, 90).await });
    rsx! {
        section {
            h1 { {Words::RemediationTitle.get(l)} }
            p { class: "subtitle", {Words::RemediationSubtitle.get(l)} }
            {Loaded::of(l, debt).show(|report| rsx! {
                    DebtSummary { lang: l, report: report.clone() }
                    FixesTable { lang: l, fixes: report.top_high_impact_fixes.clone() }
                })}
            {Loaded::of(l, coverage).pending(rsx! {}).show(|coverage| rsx! { CoverageNote { lang: l, coverage: coverage.clone() } })}
            {Loaded::of(l, distribution).show(|distribution| rsx! { DistributionTable { lang: l, distribution: distribution.clone() } })}
        }
    }
}
