//! The developer pages render in both languages with no browser (`dioxus-ssr`): "Can I release?" says its verdict
//! first, each thing to fix with how, a scan that failed as a held release and never as a flaw; the rules read as
//! sentences, the note and the author of the policy nowhere; a check that did not run reads "not checked" —
//! never "nothing found" —; "My findings" in three groups, each pointing to the full list it is cut from.

#![allow(clippy::expect_used, clippy::unwrap_used)]
#![recursion_limit = "256"]

use dioxus::prelude::*;
use serde_json::{Value, json};
use vectispire_domain::issue_view::IssuePage;
use vectispire_domain::posture::release::ReleaseRules;
use vectispire_domain::posture::security::TargetView;
use vectispire_domain::scan_view::ScanDetail;
use vectispire_ui::api::BacklogFilter;
use vectispire_ui::i18n::Lang;
use vectispire_ui::i18n::release::Words;
use vectispire_ui::pages::{
    BlocksGroup, CheckState, IssuesGroup, ReleaseRulesList, ReleaseVerdict, ScanChecks,
    ScanReading, read_scan, to_fix,
};

fn merged(base: Value, overrides: &Value) -> Value {
    let mut base = base;
    if let (Some(base), Some(more)) = (base.as_object_mut(), overrides.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    base
}

fn violation(rule: &str) -> Value {
    json!({"rule": rule, "issueId": 41, "identifier": "CVE-2021-44228", "severity": "critical",
        "package": "log4j-core", "fixVersions": "2.17.1",
        "reason": "severity CRITICAL >= threshold HIGH"})
}

fn target(overrides: &Value) -> TargetView {
    serde_json::from_value(merged(
        json!({"kind": "repository", "targetId": 7, "name": "billing-api",
            "verdict": {"passed": false, "evaluated": 12, "violations": [violation("severity")], "countsBySeverity": {}},
            "policy": {"source": "global", "version": 3}, "observation": "ok",
            "lastScanAt": "2026-12-19T09:12:00Z", "lastScanId": 5, "passed": false, "observed": true}),
        overrides,
    ))
    .expect("a target")
}

fn rules(overrides: &Value) -> ReleaseRules {
    serde_json::from_value(merged(
        json!({"failOnSeverity": "high", "failOnKev": true, "fixableOnly": false, "includeTriaged": false,
            "includeAiReview": false, "includePlugins": false, "failOnUncoveredLanguages": false}),
        overrides,
    ))
    .expect("rules")
}

fn scan(overrides: &Value) -> ScanDetail {
    serde_json::from_value(merged(
        json!({"scan": {"id": 5, "status": "completed", "branch": "main", "createdAt": "2026-12-19T09:12:00Z",
                "durationMs": 1000, "findingsCount": 2, "newIssuesCount": 0, "resolvedIssuesCount": 0,
                "error": null, "claimedBy": null, "attempts": 1, "notBefore": null, "targetKind": "repository",
                "targetId": 7, "targetName": "billing-api"},
            "subPath": null, "projectType": null, "projectVersion": null, "hasSbom": true,
            "findings": [
                {"id": 1, "type": "sast", "severity": "high", "identifier": "r1", "packageName": null, "packageVersion": null,
                 "fixVersions": null, "filePath": "a.py", "line": 3, "description": null, "link": null, "tool": null,
                 "toolName": null, "toolVersion": null},
                {"id": 2, "type": "sast", "severity": "low", "identifier": "r2", "packageName": null, "packageVersion": null,
                 "fixVersions": null, "filePath": "b.py", "line": 4, "description": null, "link": null, "tool": null,
                 "toolName": null, "toolVersion": null}],
            "findingsTotal": 2, "findingsTruncated": false, "plugins": [],
            "examinedTypes": ["quality", "sast", "secret", "iac"]}),
        overrides,
    ))
    .expect("a scan")
}

fn page(total: i64, identifiers: &[&str]) -> IssuePage {
    let items: Vec<Value> = identifiers
        .iter()
        .enumerate()
        .map(|(i, identifier)| {
            json!({
                "id": i + 1, "repoId": 7, "containerId": null, "fingerprint": format!("f{i}"), "type": "vulnerability",
                "identifier": identifier, "packageName": "openssl", "packageVersion": "3.0.1", "purl": null,
                "filePath": null, "owaspCategory": null, "source": "grype", "tool": null, "toolName": null,
                "toolVersion": null, "importSource": null, "severity": "high", "epssScore": null, "isKev": false,
                "cvssScore": null, "cvssVector": null, "fixState": null, "fixVersions": null, "link": null,
                "description": null, "state": "open", "firstSeenAt": "2026-05-01T08:00:00Z",
                "lastSeenAt": "2026-06-01T08:00:00Z", "resolvedAt": null, "resolutionSeconds": null,
                "firstSeenScanId": 1, "lastSeenScanId": 2, "timesSeen": 1, "triageStatus": "under_review",
                "triageJustification": null, "triageComment": null, "triagedBy": null, "triagedAt": null,
                "triageExpiresAt": null, "triageRequestedStatus": null, "isDirectDependency": null, "line": null,
                "ticketRef": null, "ticketAttachedBy": null, "ticketUrl": null,
                "targetKind": "repository", "targetName": "billing-api", "slaDueAt": null, "slaState": null, "slaDays": null
            })
        })
        .collect();
    serde_json::from_value(json!({"items": items, "total": total, "limit": 10, "offset": 0}))
        .expect("a page")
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
        "not-yet" => rsx! { ReleaseVerdict { lang: l, target: target(&json!({})) } },
        "yes" => rsx! { ReleaseVerdict { lang: l, target: target(&json!({"passed": true,
        "verdict": {"passed": true, "evaluated": 3, "violations": [], "countsBySeverity": {}}})) } },
        "failed-scan" => {
            rsx! { ReleaseVerdict { lang: l, target: target(&json!({"observation": "last_scan_failed",
            "verdict": {"passed": false, "evaluated": 0, "violations": [violation("observation")], "countsBySeverity": {}}})) } }
        }
        "never" => {
            rsx! { ReleaseVerdict { lang: l, target: target(&json!({"observation": "never_scanned", "lastScanAt": null,
            "verdict": {"passed": false, "evaluated": 0, "violations": [violation("observation")], "countsBySeverity": {}}})) } }
        }
        "rules" => {
            rsx! { ReleaseRulesList { lang: l, rules: rules(&json!({})), source: "global".to_owned() } }
        }
        "relaxed" => {
            rsx! { ReleaseRulesList { lang: l, rules: rules(&json!({"failOnSeverity": null, "failOnKev": false,
            "includeTriaged": true, "fixableOnly": true})), source: "built-in".to_owned() } }
        }
        "scan-partly" => rsx! { ScanChecks { lang: l, scan: Some(scan(&json!({}))) } },
        "scan-failed" => rsx! { ScanChecks { lang: l, scan: Some(scan(&json!({"examinedTypes": [],
        "scan": {"id": 5, "status": "failed", "branch": "main", "createdAt": "2026-12-19T09:12:00Z",
            "durationMs": null, "findingsCount": 0, "newIssuesCount": 0, "resolvedIssuesCount": 0,
            "error": "clone failed", "claimedBy": null, "attempts": 3, "notBefore": null, "targetKind": "repository",
            "targetId": 7, "targetName": "billing-api"}}))) } },
        "no-scan" => rsx! { ScanChecks { lang: l, scan: None } },
        "blocks" => {
            rsx! { BlocksGroup { lang: l, targets: vec![target(&json!({})), target(&json!({"targetId": 8, "name": "green",
            "passed": true, "verdict": {"passed": true, "evaluated": 1, "violations": [], "countsBySeverity": {}}}))] } }
        }
        "blocks-scan-failed" => {
            rsx! { BlocksGroup { lang: l, targets: vec![target(&json!({"name": "billing-worker",
            "observation": "last_scan_failed", "verdict": {"passed": false, "evaluated": 0, "countsBySeverity": {},
            "violations": [{"rule": "observation", "reason":
                "the last scan of this target failed — its backlog is not an observation of the code as it is"}]}}))] } }
        }
        "fix" => rsx! { IssuesGroup { lang: l, title: Words::GroupFix, none: Words::GroupFixNone,
        page: page(23, &["CVE-1", "CVE-2"]), filter: to_fix() } },
        _ => {
            rsx! { IssuesGroup { lang: l, title: Words::GroupWaiting, none: Words::GroupWaitingNone,
            page: page(0, &[]), filter: BacklogFilter::default() } }
        }
    }
}

fn render(lang: Lang, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

#[test]
fn the_verdict_comes_first_with_each_thing_to_fix_and_how() {
    let en = render(Lang::En, "not-yet");
    for expected in [
        "Not yet",
        "1 thing to fix",
        "CVE-2021-44228",
        "Update log4j-core to 2.17.1",
        "href=\"/issues/41\"",
        "12 open findings were weighed.",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    let fr = render(Lang::Fr, "not-yet");
    assert!(
        fr.contains("Pas encore") && fr.contains("1 chose à corriger"),
        "{fr}"
    );
    assert!(fr.contains("Mettre log4j-core à jour en 2.17.1"), "{fr}");
    let yes = render(Lang::En, "yes");
    assert!(
        yes.contains("Yes") && yes.contains("nothing blocks a release"),
        "{yes}"
    );
    assert!(!yes.contains("How to fix"), "{yes}");
}

/// A scan that failed or never ran holds the release, and is said as such — never listed as a flaw to fix.
#[test]
fn a_missing_or_failed_scan_is_said_not_listed_as_a_flaw() {
    let failed = render(Lang::En, "failed-scan");
    assert!(failed.contains("The last scan failed"), "{failed}");
    assert!(
        !failed.contains("thing to fix") && !failed.contains("CVE-2021-44228"),
        "{failed}"
    );
    let never = render(Lang::Fr, "never");
    assert!(
        never.contains("Inconnu") && never.contains("jamais été analysé"),
        "{never}"
    );
    assert!(!never.contains("CVE-2021-44228"), "{never}");
}

#[test]
fn the_rules_read_as_sentences_and_say_whose_they_are() {
    let en = render(Lang::En, "rules");
    for expected in [
        "Any open finding rated high or worse.",
        "actively exploited",
        "does not block.",
        "cannot pass.",
        "Set by your security team for every repository and image.",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    let relaxed = render(Lang::Fr, "relaxed");
    for expected in [
        "Ici, la gravité seule ne bloque rien.",
        "Même un constat sur lequel quelqu'un a tranché bloque encore.",
        "Seul compte un constat pour lequel une version corrigée existe.",
        "personne ne les a changées",
    ] {
        assert!(relaxed.contains(expected), "{expected}: {relaxed}");
    }
    assert!(!relaxed.contains("Activement exploitée"), "{relaxed}");
}

/// The trap the page exists for: a check that did not run found nothing because it looked at nothing.
#[test]
fn a_check_that_did_not_run_is_not_checked_never_nothing_found() {
    let reading = read_scan(&scan(&json!({})));
    assert_eq!(reading.missing(), 1);
    let ScanReading::Checked(checks) = reading else {
        panic!("a completed scan is read check by check");
    };
    assert!(checks.contains(&(
        vectispire_domain::issue::FindingType::Sast,
        CheckState::Ran(Some(2))
    )));
    assert!(checks.contains(&(
        vectispire_domain::issue::FindingType::Vulnerability,
        CheckState::NotRun
    )));
    let en = render(Lang::En, "scan-partly");
    for expected in [
        "Partly",
        "1 check could not run, so its result is unknown.",
        "checked, 2 findings",
        "checked, nothing found",
        "not checked: its result is unknown",
        "href=\"/scans/5\"",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    // A cut list does not count what it cannot see.
    let cut = read_scan(&scan(&json!({"findingsTruncated": true})));
    let ScanReading::Checked(checks) = cut else {
        panic!()
    };
    assert!(checks.contains(&(
        vectispire_domain::issue::FindingType::Sast,
        CheckState::Ran(None)
    )));
    // A scan from before the checks were recorded is not read as "everything ran".
    assert_eq!(
        read_scan(&scan(&json!({"examinedTypes": null}))),
        ScanReading::Unrecorded
    );
    let failed = render(Lang::Fr, "scan-failed");
    assert!(
        failed.contains("Non") && failed.contains("elle n'a rien regardé"),
        "{failed}"
    );
    assert!(!failed.contains("rien trouvé</"), "{failed}");
    assert!(render(Lang::En, "no-scan").contains("No scan yet."));
}

#[test]
fn my_findings_groups_point_to_the_full_list_they_are_cut_from() {
    let blocks = render(Lang::En, "blocks");
    assert!(
        blocks.contains("billing-api") && blocks.contains("href=\"/release/repository/7\""),
        "{blocks}"
    );
    assert!(
        !blocks.contains("green"),
        "a target that passes blocks nothing: {blocks}"
    );
    let fix = render(Lang::En, "fix");
    assert!(
        fix.contains("CVE-1") && fix.contains("on billing-api"),
        "{fix}"
    );
    assert!(fix.contains("All 23 in the full list"), "{fix}");
    assert!(fix.contains("href=\"/issues?unsettled=true\""), "{fix}");
    let waiting = render(Lang::Fr, "waiting");
    assert!(
        waiting.contains("Aucun constat n'attend de décision."),
        "{waiting}"
    );
    assert!(!waiting.contains("liste complète"), "{waiting}");
}

/// A target held back by its failed scan alone used to show its name and nothing under it. The reason is said,
/// in the reader's language, and still points to no finding.
#[test]
fn a_target_blocked_by_its_last_scan_alone_says_so() {
    let fr = render(Lang::Fr, "blocks-scan-failed");
    assert!(
        fr.contains("billing-worker") && fr.contains("la dernière analyse de cette cible a échoué"),
        "{fr}"
    );
    assert!(!fr.contains("href=\"/issues/"), "{fr}");
}
