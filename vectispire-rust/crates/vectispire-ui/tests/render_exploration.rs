//! The exploration and threat screens' pure components render in both languages with no browser
//! (`dioxus-ssr`): a capped search said as capped, a comparison's figures, an attack path's scenario and its
//! nodes in the reader's words, a dossier's decisions and an issue never decided upon, the register's figures
//! with a lapsed exemption marked, the feeds' states, the ranking's tiers, an explanation rebuilt from its
//! values with unknown said as such, the queue's reasons for waiting, and the review offered only when asked.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use dioxus::prelude::*;
use vectispire_domain::advisor::AdviceExt;
use vectispire_domain::advisor::{Advice, Subject};
use vectispire_domain::agent_activity::{
    Activity, PendingScan, QueueStats, UnroutableLabel, UnservedCredentialedScans,
};
use vectispire_domain::attack_paths::AttackPathGraphExt;
use vectispire_domain::attack_paths::{AttackPathGraph, OpenIssue};
use vectispire_domain::component_search::SearchResultsExt;
use vectispire_domain::component_search::{ComponentRow, SearchResults};
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::exceptions::{ExceptedIssue, ExceptionEntry, Register, RegisterCounts};
use vectispire_domain::sbom_diff::{ScanSide, compare};
use vectispire_domain::target::TargetKind;
use vectispire_domain::threat_intel::FleetSummaryExt;
use vectispire_domain::threat_intel::{
    EpssFeedStatus, Exploitation, FeedState, FleetSummary, KevListing, RankedRow, ThreatIntelStatus,
};
use vectispire_domain::triage_history::{
    Decision, Dossier, ObservedIssue, RepositoryHistory, ScanHistory,
};
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    ActivityView, AdviceView, AttackPathCard, DossierView, ExceptionTable, FeedStatusPanel,
    OccurrenceTable, PrioritiesTable, SbomDiffView,
};

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn row(scan: i64) -> ComponentRow {
    ComponentRow {
        name: "log4j-core".into(),
        version: Some("2.14.1".into()),
        purl: None,
        kind: None,
        direct: Some(true),
        repository_id: Some(1),
        container_id: None,
        scan_id: scan,
        scanned_at: None,
        origin: Some("both".into()),
        scanned_version: Some("UNKNOWN".into()),
        branch: Some("main".into()),
        project_version: Some("1.17.6".into()),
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
        "inventory" => {
            let results = SearchResults::of((0..=500).map(row).collect(), |_, _| "payments".into());
            rsx! { OccurrenceTable { lang: l, results } }
        }
        "diff" => {
            let side = |id, sbom: &str| ScanSide {
                id,
                version: None,
                sbom: Some(sbom.to_owned()),
                components: Vec::new(),
                findings: Vec::new(),
            };
            let diff = compare(
                &side(1, r#"{"artifacts":[{"name":"a","version":"1"}]}"#),
                &side(2, r#"{"artifacts":[{"name":"a","version":"2"}]}"#),
            )
            .expect("diff");
            rsx! { SbomDiffView { lang: l, diff } }
        }
        "paths" => {
            let issue = OpenIssue {
                id: 9,
                kind: "secret".into(),
                severity: Some("high".into()),
                identifier: Some("aws-key".into()),
                description: None,
                package_name: None,
                package_version: None,
                file_path: Some("config/.env".into()),
                cvss: None,
                epss: None,
                kev: false,
            };
            let graph = AttackPathGraph::of(1, "payments".into(), &[], vec![issue]);
            rsx! { AttackPathCard { lang: l, graph } }
        }
        "dossier" => {
            let issue = |id, decisions: Vec<Decision>| ObservedIssue {
                id,
                kind: "vulnerability".into(),
                identifier: Some(format!("CVE-2026-{id}")),
                severity: None,
                package_name: None,
                package_version: None,
                file_path: None,
                state: "open".into(),
                triage_status: None,
                first_seen_at: None,
                resolved_at: None,
                decisions,
            };
            let expiry = Decision {
                from_status: Some("not_affected".into()),
                to_status: "under_review".into(),
                justification: None,
                comment: None,
                actor: None,
                origin: Some("expiry".into()),
                occurred_at: at("2026-05-01T00:00:00Z"),
                expires_at: None,
                scan_id: None,
                version: None,
                previous_resolved_at: None,
                requested_status: None,
                rule_id: None,
            };
            let failure = |id: i64, error: &str| ScanHistory {
                id,
                status: "failed".into(),
                branch: Some("main".into()),
                version: None,
                project_type: None,
                created_at: at(&format!("2026-04-{id:02}T08:00:00Z")),
                duration_ms: None,
                findings_count: 0,
                new_issues_count: 0,
                resolved_issues_count: 0,
                error: Some(error.into()),
                issues: Vec::new(),
            };
            let dossier = Dossier {
                repository: RepositoryHistory {
                    id: 1,
                    name: "payments".into(),
                    url: "https://git.example/payments.git".into(),
                    branch: None,
                    version: None,
                    project_type: None,
                    scan_count: 1,
                    last_scan_at: None,
                    open_issues: 2,
                    decisions: 1,
                },
                // Three failures alike, newest first, then one of its own, then the scan that found something.
                scans: [11, 10, 9]
                    .into_iter()
                    .map(|id| failure(id, "clone refused"))
                    .chain([failure(8, "image pull refused")])
                    .chain([ScanHistory {
                        id: 7,
                        status: "completed".into(),
                        branch: None,
                        version: None,
                        project_type: None,
                        created_at: at("2026-04-01T08:00:00Z"),
                        duration_ms: None,
                        findings_count: 2,
                        new_issues_count: 2,
                        resolved_issues_count: 0,
                        error: None,
                        issues: vec![issue(1, vec![expiry]), issue(2, Vec::new())],
                    }])
                    .collect(),
                generated_at: at("2026-06-01T12:00:00Z"),
            };
            rsx! { DossierView { lang: l, dossier } }
        }
        "register" | "register-reviews" => {
            let entry = ExceptionEntry::of(
                ExceptedIssue {
                    id: 4,
                    identifier: Some("CVE-2021-44228".into()),
                    severity: Some("critical".into()),
                    repository_id: Some(1),
                    container_id: None,
                    target_name: Some("payments".into()),
                    triage_status: "will_not_fix".into(),
                    requested_status: None,
                    justification: None,
                    comment: None,
                    triaged_by: Some("alice".into()),
                    triaged_at: Some(at("2026-01-01T00:00:00Z")),
                    expires_at: Some(at("2026-03-01T00:00:00Z")),
                    rule_id: None,
                    requested_by: None,
                    requested_at: None,
                    approved_by: None,
                    approved_at: None,
                    approval: Some("legacy".into()),
                },
                &[],
                at("2026-06-01T00:00:00Z"),
            );
            let register = Register {
                entries: vec![entry],
                counts: RegisterCounts {
                    granted: 1,
                    awaiting_approval: 0,
                    lapsed: 1,
                    never_reviewed: 1,
                },
                rules: Vec::new(),
            };
            rsx! { ExceptionTable { lang: l, register, reviews: props.screen == "register-reviews", on_review: |_| {} } }
        }
        "feeds" => {
            let mut status = ThreatIntelStatus::never();
            status.status = FeedState::Failed;
            status.last_error =
                Some("KEV catalogue: the host resolves to a private address".into());
            status.epss = EpssFeedStatus {
                status: FeedState::Synced,
                model_version: Some("v2025.03.14".into()),
                total_scored: 300_000,
                ..EpssFeedStatus::never()
            };
            rsx! { FeedStatusPanel { lang: l, status } }
        }
        "ranking" => {
            let ranked = RankedRow {
                id: 1,
                kind: "vulnerability".into(),
                identifier: Some("CVE-2021-44228".into()),
                description: None,
                package_name: Some("log4j-core".into()),
                severity: Some("critical".into()),
                cvss: Some(10.0),
                epss: None,
                kev: true,
                repository_id: Some(1),
                container_id: None,
                target_name: Some("payments".into()),
            };
            let summary = FleetSummary::of(vec![ranked], &std::collections::HashMap::new());
            rsx! { PrioritiesTable { lang: l, summary } }
        }
        "advice" => {
            let advice = Advice::deterministic(
                &Subject {
                    identifier: Some("CVE-2099-0001".into()),
                    package_name: None,
                    package_version: None,
                    fix_version: None,
                    purl: None,
                    carried_by_an_issue: false,
                },
                Exploitation {
                    kev: KevListing::Unknown,
                    epss: Some(0.00043),
                },
            );
            rsx! { AdviceView { lang: l, advice } }
        }
        _ => {
            let activity = Activity {
                running: Vec::new(),
                pending: vec![PendingScan {
                    scan_id: 3,
                    target_kind: TargetKind::Repository,
                    target_id: 1,
                    target_name: "payments".into(),
                    branch: None,
                    required_label: Some("customer".into()),
                    queued_at: at("2026-06-01T11:00:00Z"),
                    wait_seconds: 3600,
                    routable: false,
                    position_in_queue: 1,
                    executor_available: false,
                }],
                stats: QueueStats {
                    total_agents: 0,
                    online_agents: 0,
                    busy_agents: 0,
                    idle_agents: 0,
                    running_scans: 0,
                    pending_scans: 1,
                    completed_last_24h: 0,
                    average_duration_seconds: 0,
                },
            };
            rsx! {
                ActivityView {
                    lang: l,
                    activity,
                    unroutable: vec![UnroutableLabel { label: "customer".into(), queued: 1 }],
                    unserved: UnservedCredentialedScans { scans: 2, labels: vec![String::new()], kept_agents: vec!["edge".into()] },
                }
            }
        }
    }
}

fn render(lang: Lang, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn a_capped_search_says_so_in_both_languages() {
    let en = render(Lang::En, "inventory");
    assert!(
        en.contains("Only the first 500 occurrences are shown"),
        "{en}"
    );
    assert!(en.contains("scanner said UNKNOWN"));
    assert!(en.contains("1.17.6"));
    let fr = render(Lang::Fr, "inventory");
    assert!(
        fr.contains("Seules les 500 premières occurrences sont affichées"),
        "{fr}"
    );
    assert!(fr.contains("le scanner indiquait UNKNOWN"));
}

#[test]
fn a_comparison_and_a_path_are_said_in_the_readers_words() {
    let en = render(Lang::En, "diff");
    assert!(
        en.contains("scan-1 → scan-2: 0 added, 0 removed, 1 version change(s)"),
        "{en}"
    );
    let paths = render(Lang::Fr, "paths");
    assert!(
        paths.contains("Un secret en clair (config/.env) mène au stockage de données."),
        "{paths}"
    );
    assert!(paths.contains("Identifiant codé en dur"));
    assert!(
        render(Lang::En, "paths")
            .contains("A secret in plain text (config/.env) leads to the data store.")
    );
}

#[test]
fn a_dossier_names_nobody_for_an_expiry_and_says_what_was_never_decided() {
    let en = render(Lang::En, "dossier");
    // The decision, folded under its issue: the move in words, nobody, and why.
    for expected in [
        "Not affected",
        "Under review",
        "nobody · expiry",
        "1 decision",
        "none",
        "By scan",
        "By issue",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // The newest scan that observed something opens; never a sentence under every issue.
    assert!(en.contains("<details class=\"scan-trail\" open"), "{en}");
    // Three failures alike are one line, each scan still listed under it; a different reason stands apart (E-5).
    assert!(
        en.contains("3 failures from 2026-04-09 08:00 to 2026-04-11 08:00"),
        "{en}"
    );
    assert_eq!(
        en.matches("class=\"scan-trail failures\"").count(),
        1,
        "{en}"
    );
    assert_eq!(
        en.matches("<details class=\"scan-trail\"").count(),
        2,
        "{en}"
    );
    for id in ["#9", "#10", "#11"] {
        assert!(en.contains(id), "{id} missing from {en}");
    }
    assert!(!en.contains("Detected and never decided upon."), "{en}");
    let fr = render(Lang::Fr, "dossier");
    assert!(fr.contains("personne · expiration"), "{fr}");
    assert!(fr.contains("aucune"), "{fr}");
}

#[test]
fn the_register_marks_a_lapse_and_offers_the_review_only_when_asked() {
    let en = render(Lang::En, "register");
    assert!(
        en.contains("1 granted, 0 awaiting approval, 1 lapsed, 1 never reviewed."),
        "{en}"
    );
    assert!(en.contains("lapsed"));
    assert!(!en.contains("Confirm"));
    let fr = render(Lang::Fr, "register-reviews");
    assert!(
        fr.contains("Confirmer") && fr.contains("Prolonger") && fr.contains("Révoquer"),
        "{fr}"
    );
    assert!(fr.contains("jamais"));
}

#[test]
fn the_feeds_the_ranking_and_the_advice_say_unknown_as_unknown() {
    let feeds = render(Lang::Fr, "feeds");
    assert!(
        feeds.contains("Catalogue CISA KEV <span class=\"tag scan-failed\">En échec"),
        "{feeds}"
    );
    assert!(
        feeds.contains("Fichier EPSS <span class=\"tag scan-completed\">Synchronisé"),
        "{feeds}"
    );
    assert!(feeds.contains("jamais lu"), "{feeds}");
    let ranking = render(Lang::En, "ranking");
    assert!(
        ranking.contains("Armed") && ranking.contains("Within 24 h (KEV)"),
        "{ranking}"
    );
    assert!(
        ranking.contains("unknown"),
        "the EPSS score nobody measured: {ranking}"
    );
    let advice = render(Lang::Fr, "advice");
    assert!(
        advice.contains("Le composant concerné est inconnu."),
        "{advice}"
    );
    assert!(advice.contains("Probabilité EPSS : 0.043 %."));
    assert!(advice.contains("exploitation active est inconnue"));
    assert!(advice.contains("under_investigation"));
}

#[test]
fn the_queue_says_why_a_scan_waits() {
    let en = render(Lang::En, "queue");
    assert!(en.contains("No enabled agent carries its label."), "{en}");
    assert!(en.contains("customer — 1"));
    assert!(en.contains("2 scan(s) waiting, labels (none)"));
    let fr = render(Lang::Fr, "queue");
    assert!(
        fr.contains("Aucun agent activé ne porte son étiquette."),
        "{fr}"
    );
}
