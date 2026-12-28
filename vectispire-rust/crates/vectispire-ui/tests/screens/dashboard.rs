//! The dashboard: the four key figures, the backlog by severity, the trend, the failing targets with what the gate
//! names, the latest scans and the grades — each from its own read.

use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn overview() -> serde_json::Value {
    json!({
        "posture": {"failingCount": 2, "totalCount": 5, "kevCount": 1, "neverScannedCount": 1,
                    "lastScanFailedCount": 1, "overdueCount": 3},
        "backlogBySeverity": {"critical": 2, "high": 4, "medium": 7},
        "qualityTotal": 9,
        "failing": [{
            "kind": "repository", "targetId": 7, "name": "payments-api", "observed": true,
            "violations": [{"rule": "kev", "issueId": 41, "identifier": "CVE-2021-44228", "severity": "critical",
                            "packageName": "log4j-core", "fixVersions": "2.17.1",
                            "reason": "actively exploited vulnerability (CISA KEV catalog)"}],
            "violationCount": 5
        }],
        "recentScans": [
            {"id": 812, "repoId": 7, "containerId": null, "targetKind": "repository",
             "targetName": "payments-api@main", "status": "completed", "findingsCount": 23, "error": null,
             "createdAt": "2026-12-01T09:30:00Z"},
            {"id": 813, "repoId": null, "containerId": 3, "targetKind": "container",
             "targetName": "registry.example/web:1.4", "status": "failed", "findingsCount": 0,
             "error": "image pull refused", "createdAt": "2026-12-01T10:00:00Z"}
        ]
    })
}

fn trends() -> serde_json::Value {
    json!({
        "points": [
            {"day": "2026-11-29", "open": 18, "opened": 2, "resolved": 1},
            {"day": "2026-11-30", "open": 15, "opened": 0, "resolved": 3},
            {"day": "2026-12-01", "open": 13, "opened": 1, "resolved": 3}
        ],
        "meanDaysToResolve": 4.5, "resolvedInWindow": 7, "scoreFormulaChangedOn": null
    })
}

fn portfolio() -> serde_json::Value {
    json!({
        "totalTargets": 5, "observedTargets": 4,
        "grades": [{"grade": "A", "targets": 2}, {"grade": "C", "targets": 1}, {"grade": "F", "targets": 1},
                   {"grade": "NO_DATA", "targets": 1}],
        "weakestTarget": {"targetKind": "repository", "targetId": 7, "targetName": "payments-api", "score": 38,
                          "grade": "F", "riskPoints": 41.5},
        "riskPoints": 57.25, "openCriticalCount": 2, "openHighCount": 4, "openKevCount": 1, "overdueCount": 3,
        "licenseViolationCount": 0
    })
}

fn server() -> Server {
    Server::new()
        .ok("/api/v1/dashboard", overview())
        .ok("/api/v1/dashboard/trends", trends())
        .ok("/api/v1/scorecards/global", portfolio())
}

#[test]
fn the_dashboard_shows_each_read_where_it_belongs() {
    let screen = render("/", Role::SecurityChampion, Lang::En, server());
    let main = text(screen.main());
    assert!(
        screen.asked("GET /api/v1/dashboard/trends?days=90"),
        "{:?}",
        screen.requests
    );
    // The open backlog is the sum of the server's counts by severity: 2 + 4 + 7.
    assert!(main.contains("13"), "{main}");
    for expected in [
        "Targets failing their policy",
        "payments-api",
        "CVE-2021-44228",
        "actively exploited vulnerability (CISA KEV catalog)",
        // Five named by the gate, one carried: the rest is said, not dropped.
        "… and 4 more, on the security screen",
        "Latest scans",
        "Scan Completed — payments-api@main",
        "Scan Failed — registry.example/web:1.4",
        // The key figures: the open total, its movement over the window, the critical and the exploited.
        "Open issues 13 -5 over 90 days",
        "Critical issues 2",
        "1 KEV — actively exploited",
        "Past their remediation deadline 3",
        "Quality findings, apart (they block nothing): 9",
        "Mean time to resolve in the window: 4.5 days, over 7 resolution(s).",
        "A: 2 C: 1 F: 1 no data: 1",
        "23 findings",
        "registry.example/web:1.4",
        "image pull refused",
        "4 of 5 targets observed — 57.2 risk points open.",
        "Weakest: payments-api — 38/100",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    // Each scan and the failing target lead somewhere.
    let html = screen.main();
    assert!(
        html.contains(r#"href="/scans/812""#) && html.contains(r#"href="/scans/813""#),
        "{html}"
    );
    assert!(html.contains(r#"href="/security""#), "{html}");
    for days in ["30 days", "90 days", "365 days"] {
        assert!(main.contains(days), "{days}: {main}");
    }
}

#[test]
fn the_dashboard_reads_in_french() {
    let main = text(render("/", Role::SecurityChampion, Lang::Fr, server()).main());
    for expected in [
        "Cibles en échec de politique",
        "Dernières analyses",
        "23 constats",
        "Analyse Terminé — payments-api@main",
        "Hors délai de remédiation 3",
        "… et 4 autres, sur l'écran sécurité",
        "4 cibles observées sur 5 — 57.2 points de risque ouverts.",
        "La plus faible : payments-api — 38/100",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn an_empty_estate_says_so_rather_than_showing_zeros_as_data() {
    let empty = Server::new()
        .ok(
            "/api/v1/dashboard",
            json!({"posture": {"failingCount": 0, "totalCount": 0, "kevCount": 0, "neverScannedCount": 0,
                               "lastScanFailedCount": 0, "overdueCount": 0},
                   "backlogBySeverity": {}, "qualityTotal": 0, "failing": [], "recentScans": []}),
        )
        .ok(
            "/api/v1/dashboard/trends",
            json!({"points": [], "meanDaysToResolve": null, "resolvedInWindow": 0, "scoreFormulaChangedOn": null}),
        )
        .ok(
            "/api/v1/scorecards/global",
            json!({"totalTargets": 0, "observedTargets": 0, "grades": [], "weakestTarget": null, "riskPoints": 0.0,
                   "openCriticalCount": 0, "openHighCount": 0, "openKevCount": 0, "overdueCount": 0,
                   "licenseViolationCount": 0}),
        );
    let main = text(render("/", Role::SecurityChampion, Lang::En, empty).main());
    assert!(!main.contains("Could not load"), "{main}");
    // The backlog, the trend, the failing targets and the scans each say there is nothing — the trend included,
    // which drew an axis of "1 1 1 1 0" over no day.
    assert_eq!(main.matches("Nothing to show.").count(), 4, "{main}");
    assert!(!main.contains("1 1 1 1 0"), "{main}");
    assert!(main.contains("No target is observed yet."), "{main}");
}

#[test]
fn a_refused_dashboard_is_a_failure_with_a_retry_never_an_empty_estate() {
    let refused = Server::new()
        .refuses("/api/v1/dashboard", 403)
        .ok("/api/v1/dashboard/trends", trends())
        .ok("/api/v1/scorecards/global", portfolio());
    let screen = render("/", Role::SecurityChampion, Lang::En, refused);
    let main = text(screen.main());
    assert!(main.contains("Could not load this view."), "{main}");
    // The server's reason, and the way to ask again.
    assert!(
        main.contains("Access denied.") && main.contains("Try again"),
        "{main}"
    );
    assert!(!main.contains("Targets failing their policy"), "{main}");
}
