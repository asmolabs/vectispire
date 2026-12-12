//! The posture screens' pure components render in both languages with no browser (`dioxus-ssr`): the
//! dashboard's banner, backlog and failing targets, a card with no data said as no data — never a
//! hundred —, its recommendations in the reader's language and the card's order, the security table, the
//! remediation views and the compliance progression with what moved each month.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_domain::api::ViolationView;
use vectispire_domain::compliance::Framework;
use vectispire_domain::compliance::engine::Status;
use vectispire_domain::compliance::history::{self, ComplianceSnapshot};
use vectispire_domain::issue::Severity;
use vectispire_domain::posture::dashboard::{FailingTarget, Posture};
use vectispire_domain::posture::remediation::{self, Open, OpenFamily, RemediationCoverage};
use vectispire_domain::posture::security::OverviewCounts;
use vectispire_domain::posture::trends::WindowDays;
use vectispire_domain::scorecard::{SecurityGrade, SecurityScorecard};
use vectispire_domain::sla::RemediationSla;
use vectispire_domain::target::TargetKind;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    BacklogBySeverity, CoverageNote, DistributionTable, FailingTargets, HistorySeries,
    PostureBanner, ScorecardPanel, recommendations,
};

fn card(score: Option<i64>, observed: usize, total: usize) -> SecurityScorecard {
    SecurityScorecard {
        target_id: Some(1),
        target_kind: Some("project".into()),
        target_name: Some("Payments".into()),
        score,
        grade: score.map_or(SecurityGrade::NoData, SecurityGrade::from_score),
        risk_points: score.map(|_| 10.0),
        total_targets: total,
        observed_targets: observed,
        open_critical_count: 1,
        open_high_count: 0,
        open_kev_count: 0,
        overdue_count: 2,
        license_violation_count: 0,
        has_attestation: observed > 0,
        weakest_target: None,
        recommendations: Vec::new(),
    }
}

fn snapshot(period: &str, score: i32, targets: i32) -> ComplianceSnapshot {
    ComplianceSnapshot {
        period: period.into(),
        framework: Framework::Iso27001,
        score,
        status: Status::Partial,
        targets,
        observed: targets,
        fresh: targets,
        freshness_days: 30,
        end_of_life_enabled: true,
        code_analysis_reaches: false,
        controls_total: 4,
        controls_declared: 0,
        soa_findings: 0,
        captured_at: Instant::EPOCH,
    }
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    screen: &'static str,
}

#[allow(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let l = props.lang;
    match props.screen {
        "dashboard" => {
            let posture = Posture {
                counts: OverviewCounts {
                    failing_count: 2,
                    total_count: 5,
                    kev_count: 1,
                    never_scanned_count: 1,
                    last_scan_failed_count: 0,
                },
                overdue_count: 3,
            };
            let failing = vec![FailingTarget {
                kind: TargetKind::Repository,
                target_id: 7,
                name: "api".into(),
                observed: false,
                violations: vec![ViolationView {
                    rule: "kev".into(),
                    issue_id: Some(1),
                    identifier: Some("CVE-2021-44228".into()),
                    severity: Some("critical".into()),
                    package_name: None,
                    fix_versions: None,
                    reason: "actively exploited vulnerability (CISA KEV catalog)".into(),
                }],
                violation_count: 13,
            }];
            rsx! {
                PostureBanner { lang: l, posture }
                BacklogBySeverity { lang: l, counts: BTreeMap::from([("high".to_owned(), 4), ("critical".to_owned(), 2)]), quality: 9 }
                FailingTargets { lang: l, rows: failing }
            }
        }
        "card" => rsx! {
            ScorecardPanel { lang: l, card: card(None, 0, 2) }
            ScorecardPanel { lang: l, card: card(Some(50), 1, 2) }
        },
        "remediation" => {
            let window = WindowDays::parse(None, 90, 7).expect("window");
            let sla = RemediationSla::of_days([(Severity::Critical, 7)]);
            let distribution = remediation::distribution(
                window,
                &sla,
                &[],
                &[Open {
                    severity: Severity::Critical,
                    total: 1,
                    overdue: 1,
                    oldest_days: Some(240),
                }],
            );
            let coverage = RemediationCoverage::of(&[OpenFamily {
                kind: Some("vulnerability".into()),
                package_named: 3,
                unnamed: 2,
            }]);
            rsx! {
                DistributionTable { lang: l, distribution }
                CoverageNote { lang: l, coverage }
            }
        }
        _ => {
            let series =
                history::history(&[snapshot("2026-06", 70, 10), snapshot("2026-07", 60, 14)]);
            rsx! { HistorySeries { lang: l, series } }
        }
    }
}

fn render(lang: Lang, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_dashboard_says_its_figures_in_both_languages() {
    let en = render(Lang::En, "dashboard");
    assert!(en.contains("2 of 5 targets fail their policy"), "{en}");
    assert!(
        en.contains("critical") && en.find("critical") < en.find("high"),
        "worst first: {en}"
    );
    assert!(en.contains("not observed"));
    assert!(en.contains("CVE-2021-44228"));
    let fr = render(Lang::Fr, "dashboard");
    assert!(
        fr.contains("2 cibles sur 5 échouent à leur politique"),
        "{fr}"
    );
    assert!(fr.contains("critique"));
    assert!(fr.contains("à part (ils ne bloquent rien) : 9"));
    // One violation carried of thirteen: the rest said, not dropped silently.
    assert!(en.contains("… and 12 more, on the security screen"), "{en}");
    assert!(
        fr.contains("… et 12 autres, sur l&#39;écran sécurité"),
        "{fr}"
    );
}

#[test]
fn no_data_is_said_as_no_data_and_the_recommendations_are_the_cards() {
    let en = render(Lang::En, "card");
    assert!(en.contains("no data"), "{en}");
    assert!(!en.contains("100/100"), "{en}");
    assert!(en.contains("50/100"));
    let fr = render(Lang::Fr, "card");
    assert!(fr.contains("pas de données"), "{fr}");
    let said = recommendations(Lang::En, &card(Some(50), 1, 2));
    assert!(
        said[0].starts_with("Scan the 1 target(s) never scanned"),
        "{said:?}"
    );
    assert_eq!(said.len(), 3, "coverage, critical, overdue: {said:?}");
    assert_eq!(
        recommendations(Lang::Fr, &card(None, 0, 1))[0],
        "Terminer une analyse : aucune attestation in-toto ne peut être émise pour une cible jamais analysée."
    );
}

#[test]
fn the_remediation_views_say_no_deadline_as_a_dash_and_name_the_unpackaged() {
    let en = render(Lang::En, "remediation");
    assert!(en.contains("240"), "{en}");
    assert!(en.contains("vulnerabilities naming no package"));
    let fr = render(Lang::Fr, "remediation");
    assert!(fr.contains("vulnérabilités sans paquet"), "{fr}");
}

#[test]
fn the_progression_says_what_moved_each_month_in_the_reader_s_language() {
    let en = render(Lang::En, "history");
    assert!(en.contains("4 target(s) more than last month"), "{en}");
    assert!(en.contains("Not comparable"));
    let fr = render(Lang::Fr, "history");
    assert!(
        fr.contains("4 cible(s) de plus que le mois dernier"),
        "{fr}"
    );
}
