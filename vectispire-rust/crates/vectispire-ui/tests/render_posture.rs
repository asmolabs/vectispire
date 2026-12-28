//! The posture screens' pure components render in both languages with no browser (`dioxus-ssr`): the
//! dashboard's banner, backlog and failing targets, a card with no data said as no data — never a
//! hundred —, its recommendations in the reader's language and the card's order, the security table, the
//! remediation views and the compliance progression with what moved each month.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_domain::api::ViolationView;
use vectispire_domain::compliance::Framework;
use vectispire_domain::compliance::engine::Status;
use vectispire_domain::compliance::history::{self, ComplianceSnapshot};
use vectispire_domain::day::Day;
use vectispire_domain::issue::Severity;
use vectispire_domain::posture::dashboard::{DashboardOverview, FailingTarget, Posture};
use vectispire_domain::posture::remediation::RemediationCoverageExt;
use vectispire_domain::posture::remediation::{self, Open, OpenFamily, RemediationCoverage};
use vectispire_domain::posture::security::OverviewCounts;
use vectispire_domain::posture::trends::{TrendPoint, Trends, WindowDays};
use vectispire_domain::scorecard::{SecurityGrade, SecurityScorecard};
use vectispire_domain::sla::RemediationSla;
use vectispire_domain::target::TargetKind;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    BacklogBySeverity, CoverageNote, DistributionTable, FailingTargets, HistorySeries, KeyFigures,
    MttrBySeverity, PostureBanner, Scoreboard, ScorecardPanel, TrendChart, recommendations,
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

#[expect(non_snake_case)]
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
        "figures" => {
            let day = Day::of(Instant::EPOCH);
            let points = vec![
                TrendPoint {
                    day,
                    open: 10,
                    opened: 0,
                    resolved: 1,
                },
                TrendPoint {
                    day: day.next(),
                    open: 7,
                    opened: 0,
                    resolved: 2,
                },
                TrendPoint {
                    day: day.next().next(),
                    open: 6,
                    opened: 0,
                    resolved: 3,
                },
            ];
            let trends = Trends {
                points,
                mean_days_to_resolve: None,
                resolved_in_window: 6,
                score_formula_changed_on: None,
            };
            let overview = DashboardOverview {
                posture: Posture {
                    counts: OverviewCounts {
                        failing_count: 2,
                        total_count: 5,
                        kev_count: 1,
                        never_scanned_count: 1,
                        last_scan_failed_count: 0,
                    },
                    overdue_count: 3,
                },
                backlog_by_severity: BTreeMap::from([
                    ("critical".to_owned(), 2),
                    ("high".to_owned(), 4),
                ]),
                quality_total: 0,
                failing: Vec::new(),
                recent_scans: Vec::new(),
            };
            rsx! {
                KeyFigures { lang: l, overview: overview.clone(), trends: Some(trends.clone()), days: 30 }
                BacklogBySeverity { lang: l, counts: overview.backlog_by_severity, quality: 0 }
                TrendChart { lang: l, trends }
            }
        }
        "maturity" => {
            let rows: Vec<vectispire_domain::posture::analytics::TargetMaturityScore> =
                serde_json::from_value(serde_json::json!([
                    {"targetId": 3, "targetKind": "container", "targetName": "strong", "openCritical": 0, "openHigh": 1,
                     "openMedium": 0, "openLow": 0, "totalResolved": 0, "targetMttrDays": null, "securityScore": 93,
                     "maturityGrade": "A", "riskPoints": 4.0},
                    {"targetId": 4, "targetKind": "repository", "targetName": "unseen", "openCritical": 0, "openHigh": 0,
                     "openMedium": 0, "openLow": 0, "totalResolved": 0, "targetMttrDays": null, "securityScore": null,
                     "maturityGrade": "NO_DATA", "riskPoints": null},
                    {"targetId": 1, "targetKind": "repository", "targetName": "weak", "openCritical": 2, "openHigh": 2,
                     "openMedium": 0, "openLow": 0, "totalResolved": 1, "targetMttrDays": 2.0, "securityScore": 42,
                     "maturityGrade": "D", "riskPoints": 47.8}
                ]))
                .expect("rows");
            let mttr = BTreeMap::from([
                ("CRITICAL".to_owned(), None),
                ("MEDIUM".to_owned(), Some(2.0)),
            ]);
            rsx! {
                Scoreboard { lang: l, rows }
                MttrBySeverity { lang: l, mttr }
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
    // Every figure opens the list it counts.
    for link in [
        r#"<a href="/issues?severity=high&#38;unsettled=true">4<span class="visually-hidden"> — open high issues</span></a>"#,
        r#"href="/issues?severity=critical&#38;unsettled=true""#,
        r#"href="/issues?is_kev=true">"#,
        r#"href="/issues?overdue=true">"#,
    ] {
        assert!(en.contains(link), "{link} missing from {en}");
    }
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
fn the_key_figures_are_the_server_s_and_every_chart_is_said_in_words() {
    let en = render(Lang::En, "figures");
    // The open total is the sum of the counts by severity, the movement the window's last day against its first.
    assert!(en.contains(">6</p>"), "{en}");
    assert!(en.contains("-4") && en.contains("over 30 days"), "{en}");
    assert!(en.contains("1 KEV"), "{en}");
    assert!(en.contains("1 never scanned · 0 last scan failed"), "{en}");
    assert!(en.contains("Of 6 open issues"), "{en}");
    // A chart is an image with a name a screen reader reads: the ring's counts, the trend's ends.
    assert!(
        en.contains(r#"aria-label="6 open issues: 2 critical, 4 high""#),
        "{en}"
    );
    assert!(en.contains("Open issues went from 10 to 6 between 1970-01-01 and 1970-01-03; 6 resolved over the window."), "{en}");
    // Drawn by attributes, never by an inline style: the CSP forbids one.
    assert!(!en.contains("style="), "{en}");
    let fr = render(Lang::Fr, "figures");
    assert!(
        fr.contains("sur 30 jours") && fr.contains("Sur 6 problèmes ouverts"),
        "{fr}"
    );
    assert!(
        fr.contains("Les problèmes ouverts sont passés de 10 à 6"),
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

#[test]
fn each_recommendation_opens_the_issues_it_counts_on_the_card_s_scope() {
    use vectispire_ui::pages::recommendation_links;
    // A project's card with one critical and two overdue: the coverage line comes first and opens nothing —
    // no filter lists targets never scanned —, the others open that project's critical and overdue issues.
    let said = recommendation_links(Lang::En, &card(Some(50), 1, 2));
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(said[0].1.is_none(), "{said:?}");
    let critical = said[1].1.clone().expect("critical opens the backlog");
    assert_eq!(critical.project_id, Some(1));
    assert_eq!(critical.severity.as_deref(), Some("critical"));
    let overdue = said[2].1.clone().expect("overdue opens the backlog");
    assert_eq!(overdue.project_id, Some(1));
    assert!(overdue.overdue && overdue.severity.is_none());
    // A card of no scope opens nothing: its figures are no single filter's, and the estate's backlog is not them.
    let mut estate = card(Some(50), 2, 2);
    estate.target_id = None;
    assert!(
        recommendation_links(Lang::En, &estate)
            .iter()
            .all(|(_, filter)| filter.is_none())
    );
}

#[test]
fn the_ranking_reads_weakest_first_and_an_unresolved_severity_as_a_dash() {
    let en = render(Lang::En, "maturity");
    // The weakest grade leads, the strongest follows, a target with no score yet comes last.
    let (weak, strong, unseen) = (en.find(">weak<"), en.find(">strong<"), en.find(">unseen<"));
    assert!(weak.is_some() && weak < strong && strong < unseen, "{en}");
    assert!(en.contains("2 critical") && en.contains("2 high"), "{en}");
    assert!(en.contains("2.0 d"), "{en}");
    // Nothing critical resolved is no speed: a dash, never a zero.
    assert!(!en.contains(">0.0 d<"), "{en}");
    let fr = render(Lang::Fr, "maturity");
    assert!(fr.contains("2 critique(s)") && fr.contains("2.0 j"), "{fr}");
}
