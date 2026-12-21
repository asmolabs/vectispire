//! The scans' history and a scan: each run's target, state, duration and counts; a scan's findings, its plugins
//! and what it examined; a waiting scan's next attempt; refusals.

use crate::stand::{Server, render, text};
use serde_json::{Value, json};
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn summary(id: i64, status: &str, overrides: &Value) -> Value {
    let mut scan = json!({
        "id": id, "status": status, "branch": "main", "createdAt": "2026-12-01T09:30:00Z", "durationMs": 754_000,
        "findingsCount": 23, "newIssuesCount": 2, "resolvedIssuesCount": 5, "error": null, "claimedBy": "agent-eu-1",
        "attempts": 1, "notBefore": null, "targetKind": "repository", "targetId": 7, "targetName": "payments-api"
    });
    if let (Some(base), Some(more)) = (scan.as_object_mut(), overrides.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    scan
}

fn history() -> Server {
    Server::new().ok(
        "/api/v1/scans",
        json!([
            summary(812, "completed", &json!({})),
            summary(813, "failed", &json!({"targetKind": "container", "targetId": 3, "targetName": "registry.example/web:1.4",
                "branch": "", "durationMs": 4000, "findingsCount": 0, "newIssuesCount": 0, "resolvedIssuesCount": 0,
                "error": "image pull refused", "attempts": 3})),
            summary(814, "pending", &json!({"durationMs": null, "findingsCount": 0, "newIssuesCount": 0,
                "resolvedIssuesCount": 0, "claimedBy": null, "attempts": 2, "notBefore": "2026-12-01T11:05:00Z"}))
        ]),
    )
}

fn scan() -> Server {
    Server::new().ok(
        "/api/v1/scans/812",
        json!({
            "scan": summary(812, "completed", &json!({})), "subPath": null, "projectType": "maven",
            "projectVersion": "2.4.1", "hasSbom": true,
            "findings": [
                {"id": 1, "type": "vulnerability", "severity": "critical", "identifier": "CVE-2021-44228",
                 "packageName": "log4j-core", "packageVersion": "2.14.1", "fixVersions": "2.17.1", "filePath": "pom.xml",
                 "line": null, "description": "Remote code execution through JNDI lookups.", "link": null, "tool": null,
                 "toolName": "grype", "toolVersion": "0.86.1"},
                {"id": 2, "type": "secret", "severity": "high", "identifier": "aws-access-token",
                 "packageName": null, "packageVersion": null, "fixVersions": null, "filePath": "deploy/env.yml",
                 "line": 12, "description": null, "link": null, "tool": null, "toolName": "gitleaks", "toolVersion": null}
            ],
            "findingsTotal": 23, "findingsTruncated": true,
            "plugins": [{"pluginId": "lint", "state": "not_applicable", "languages": ["go"]}],
            "examinedTypes": ["vulnerability", "secret", "iac"]
        }),
    )
}

#[test]
fn the_history_lists_each_run_with_its_outcome() {
    let screen = render("/scans", Role::SecurityChampion, Lang::En, history());
    assert!(
        screen.asked("GET /api/v1/scans?limit=50&offset=0"),
        "{:?}",
        screen.requests
    );
    let main = text(screen.main());
    for expected in [
        "Scan Target When State Duration Issues New Resolved",
        // The branch under the target, how long it ran, and what was new signed.
        "#812 payments-api main 2026-12-01 09:30 Completed 12 min 34 s 23 +2 5",
        // A failed run says why, and counted nothing: dashes, not zeros that read as clean. An image has no branch.
        "#813 web:1.4 2026-12-01 09:30 Failed image pull refused 4 s — — —",
        // A queued run held back after a failed attempt says when it may start.
        "#814 payments-api main 2026-12-01 09:30 Queued Its last attempt could not run: the next may start at 2026-12-01 11:05.",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    assert_eq!(screen.links(), ["/scans/812", "/scans/813", "/scans/814"]);
    // Three runs are less than a page: nothing to turn, so no pager, above the list or under it.
    let html = screen.main();
    assert!(
        !html.contains(">Previous<") && !html.contains(">Next<"),
        "{html}"
    );
}

#[test]
fn the_history_reads_in_french_and_says_when_nothing_ran() {
    let main = text(render("/scans", Role::SecurityChampion, Lang::Fr, history()).main());
    for expected in [
        "Terminé",
        "Échoué",
        "En attente",
        "la suivante peut démarrer à 2026-12-01 11:05",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    let empty = Server::new().ok("/api/v1/scans", json!([]));
    let main = text(render("/scans", Role::SecurityChampion, Lang::En, empty).main());
    assert!(main.contains("No scan has been run yet."), "{main}");
}

#[test]
fn a_scan_says_what_it_observed_and_what_it_offers() {
    let screen = render("/scans/812", Role::SecurityChampion, Lang::En, scan());
    let main = text(screen.main());
    for expected in [
        // Its state beside its number; its target, branch, version, moment and the project it found.
        "Scan #812 State Completed payments-api · main · 2.4.1 · 2026-12-01 09:30 · maven",
        // Its counts as figures, how long it ran with them.
        "New issues 2 Resolved issues 5 Duration 12 min 34 s",
        "Examined : Vulnerability Exposed secret Infrastructure configuration",
        "lint: Not applicable — looked for go, none present",
        // Twenty-three reported, two carried: said, not hidden.
        "23 occurrences in total; the first 2 are shown.",
        // The identifier, then its type, component, fix and tool on one line under it, then where (E-4).
        "Critical CVE-2021-44228 Vulnerability · log4j-core 2.14.1 · fixed in 2.17.1 · reported by grype pom.xml",
        // No component, so no fix to speak of.
        "High aws-access-token Exposed secret · reported by gitleaks deploy/env.yml:12",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    let buttons = screen.buttons();
    for button in [
        "Download SBOM",
        "in-toto attestation",
        "CSAF advisory",
        "CycloneDX VEX",
        "Download evidence",
    ] {
        assert!(
            buttons.contains(&button.to_owned()),
            "{button}: {buttons:?}"
        );
    }
    assert!(
        screen.links().contains(&"/scans".to_owned()),
        "{:?}",
        screen.links()
    );
    // The target names the way to its backlog.
    assert!(
        screen
            .links()
            .iter()
            .any(|link| link.contains("repository_id=")),
        "{:?}",
        screen.links()
    );
}

#[test]
fn a_scan_out_of_sight_is_not_found() {
    let screen = render("/scans/9", Role::SecurityChampion, Lang::En, scan());
    let main = text(screen.main());
    // An absence is said as one, with no retry — asking again would find nothing more.
    assert!(main.contains("This scan does not exist."), "{main}");
    assert!(
        !main.contains("Try again") && !main.contains("Download SBOM"),
        "{main}"
    );
    // A refusal is not an absence: the server's reason, and the way to ask again.
    let refused = scan().refuses("/api/v1/scans/812", 403);
    let main = text(render("/scans/812", Role::SecurityChampion, Lang::En, refused).main());
    assert!(
        main.contains("Access denied.") && !main.contains("does not exist"),
        "{main}"
    );
}
