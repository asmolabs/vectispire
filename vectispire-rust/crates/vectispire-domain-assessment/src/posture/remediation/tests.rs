//! `RemediationDistributionTest`, `RemediationCoverageTest`, `SecurityDebtDatabaseTest`'s arithmetic and
//! `Versions`' order, carried.

use super::*;

const DAY: i64 = 86_400;

fn sla() -> RemediationSla {
    RemediationSla::of_days([
        (Severity::Critical, 7),
        (Severity::High, 30),
        (Severity::Medium, 90),
    ])
}

fn window() -> WindowDays {
    WindowDays::parse(None, 90, 7).expect("window")
}

fn row(d: &RemediationDistribution, severity: Severity) -> &BySeverity {
    d.by_severity
        .iter()
        .find(|r| r.severity == severity)
        .expect("a row per severity")
}

fn resolved(severity: Severity, days: i64) -> Resolved {
    Resolved {
        severity,
        seconds: days * DAY,
    }
}

#[test]
fn the_share_within_its_deadline_and_the_count_behind_it() {
    let d = distribution(
        window(),
        &sla(),
        &[2, 5, 9, 40].map(|days| resolved(Severity::Critical, days)),
        &[],
    );
    let critical = row(&d, Severity::Critical);
    assert_eq!((critical.within_sla, critical.late), (2, 2));
    assert_eq!(critical.percentage_within_sla, Some(50.0));
}

#[test]
fn the_tail_is_what_moves_when_a_process_fails() {
    let mut fixes: Vec<Resolved> = (0..8).map(|_| resolved(Severity::High, 2)).collect();
    fixes.extend([resolved(Severity::High, 365), resolved(Severity::High, 365)]);
    let d = distribution(window(), &sla(), &fixes, &[]);
    let high = row(&d, Severity::High);
    assert_eq!(high.median_days, Some(2.0));
    assert_eq!(high.ninetieth_days, Some(365.0));
    assert_eq!(high.late, 2);
}

#[test]
fn the_oldest_open_item_and_its_severity() {
    let d = distribution(
        window(),
        &sla(),
        &[resolved(Severity::Low, 1)],
        &[
            Open {
                severity: Severity::Low,
                total: 200,
                overdue: 0,
                oldest_days: Some(3),
            },
            Open {
                severity: Severity::Critical,
                total: 1,
                overdue: 1,
                oldest_days: Some(240),
            },
        ],
    );
    assert_eq!(d.oldest_open_days, Some(240));
    assert_eq!(d.oldest_open_severity, Some(Severity::Critical));
    assert_eq!(row(&d, Severity::Critical).open_overdue, 1);
}

#[test]
fn no_percentage_against_a_deadline_nobody_set_and_nothing_rather_than_zero() {
    let d = distribution(window(), &sla(), &[resolved(Severity::Low, 500)], &[]);
    let low = row(&d, Severity::Low);
    assert_eq!(low.window_days, 0);
    assert_eq!(low.percentage_within_sla, None);
    assert_eq!(low.median_days, Some(500.0));
    let medium = row(&d, Severity::Medium);
    assert_eq!(medium.median_days, None);
    assert_eq!(medium.within_sla, 0);
}

fn family(kind: &str, named: i64, unnamed: i64) -> OpenFamily {
    OpenFamily {
        kind: Some(kind.to_owned()),
        package_named: named,
        unnamed,
    }
}

#[test]
fn findings_counted_on_request_are_left_out_and_an_unknown_type_stays() {
    let coverage = RemediationCoverage::of(&[
        family("vulnerability", 4, 0),
        family("sast", 0, 3),
        family("ai_review", 0, 7),
        family("plugin", 0, 11),
        family("imported", 0, 13),
    ]);
    assert_eq!(coverage.open_findings, 7);
    assert_eq!(coverage.beyond_upgrades, 3);
    assert_eq!(
        coverage
            .gaps
            .iter()
            .map(|g| g.family.as_str())
            .collect::<Vec<_>>(),
        vec!["sast"]
    );
    let unknown = RemediationCoverage::of(&[family("future", 1, 1), family("vulnerability", 2, 5)]);
    assert_eq!(
        unknown
            .gaps
            .iter()
            .map(|g| (g.family.as_str(), g.findings))
            .collect::<Vec<_>>(),
        vec![("unpackaged", 5), ("future", 2)]
    );
}

#[test]
fn every_counted_type_is_costed_and_on_request_ones_are_not_counted() {
    let count = |severity: &str, kind: &str, count: i64| SeverityTypeCount {
        severity: Some(severity.to_owned()),
        kind: Some(kind.to_owned()),
        count,
    };
    let report = debt(
        &[
            count("critical", "vulnerability", 2),
            count("low", "vulnerability", 1),
            count("high", "sast", 1),
            count("medium", "secret", 1),
            count("low", "eol", 1),
            count("critical", "ai_review", 9),
            count("high", "future", 1),
        ],
        Vec::new(),
    );
    assert_eq!(report.total_open_issues, 7);
    assert_eq!(report.critical_issues, 2);
    assert_eq!(report.vulnerabilities_debt_hours, 5.3, "3 + 0.8 + 1.5");
    assert_eq!(report.sast_debt_hours, 2.5);
    assert_eq!(report.total_estimated_hours, 13.8);
    assert_eq!(report.total_estimated_person_days, 1.7);
}

#[test]
fn versions_are_compared_by_segment_and_the_highest_fix_is_recommended() {
    use std::cmp::Ordering::{Equal, Greater, Less};
    assert_eq!(compare_versions("2.17", "2.17.0"), Equal);
    assert_eq!(compare_versions("10.0", "9.9"), Greater);
    assert_eq!(compare_versions("2.0", "2.rc"), Greater);
    assert_eq!(compare_versions("1.0-RC", "1.0-rc"), Equal);
    assert_eq!(compare_versions("1.0.", "1.0"), Equal);
    assert_eq!(compare_versions("1", "1.1"), Less);
    assert_eq!(
        highest(&split(Some("2.14.1, 2.9.0 ,, 2.15.0"))),
        Some("2.15.0".to_owned())
    );
    assert_eq!(highest(&[]), None);
}

#[test]
fn the_ranking_puts_leverage_first_and_names_ties_apart() {
    let weight = |name: &str, ids, critical| PackageWeight {
        package_name: name.to_owned(),
        version: None,
        distinct_identifiers: ids,
        critical,
        high: 0,
    };
    let ranked = ranked(
        vec![
            weight("b", 1, 0),
            weight("a", 1, 0),
            weight("log4j", 3, 2),
            weight("empty", 0, 0),
        ],
        2,
    );
    assert_eq!(
        ranked
            .iter()
            .map(|w| w.package_name.as_str())
            .collect::<Vec<_>>(),
        vec!["log4j", "a"]
    );
    let lines = fixes(&ranked, &[], &Names::default());
    assert_eq!(lines[0].current_version, "various");
    assert_eq!(lines[0].recommended_version, None);
    assert_eq!(lines[0].estimated_hours, 1.3);
    assert_eq!(lines[0].leverage_score, 9.2, "(6 + 6) / 1.3");
    assert_eq!(fixes_wanted(None), Ok(10));
    assert_eq!(fixes_wanted(Some(51)), Err(LimitRefused));
}
