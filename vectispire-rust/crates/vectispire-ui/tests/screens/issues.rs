//! The backlog and an issue's page: what the list carries for each issue, the filters' choices, the actions a
//! role is offered, the page's sightings and triage, and the refusals.

use crate::fixtures;
use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn backlog() -> Server {
    let items = json!([
        fixtures::issue(&json!({})),
        fixtures::issue(&json!({
            "id": 42, "repoId": null, "containerId": 3, "targetKind": "container",
            "targetName": "registry.example/web:1.4", "identifier": "CVE-2024-6387", "packageName": "openssh-server",
            "packageVersion": "1:9.6p1-3", "severity": "high", "isKev": false, "epssScore": 0.31,
            "slaState": "on_time", "slaDays": 30, "slaDueAt": "2026-12-31T08:00:00Z",
            "triageStatus": "pending_approval", "triageRequestedStatus": "will_not_fix", "triagedBy": "dev",
            "triagedAt": "2026-12-01T12:00:00Z", "ticketRef": "SEC-13",
            "ticketUrl": "https://tracker.example/SEC-13"
        }))
    ]);
    Server::new()
        .ok(
            "/api/v1/issues",
            json!({"items": items, "total": 57, "limit": 50, "offset": 0}),
        )
        .ok(
            "/api/v1/issues/tools",
            json!(["grype", "semgrep", "gitleaks"]),
        )
        .ok("/api/v1/repositories", fixtures::repositories())
        .ok("/api/v1/containers", fixtures::containers())
        .ok("/api/v1/solutions", fixtures::solution_tree())
}

/// The actions the backlog's rows offer, apart from the filters'.
fn row_actions(buttons: &[String]) -> Vec<&str> {
    buttons
        .iter()
        .map(String::as_str)
        .filter_map(|b| {
            ["Preview", "Triage", "Send for approval"]
                .into_iter()
                .find(|action| b == *action || b.starts_with(&format!("{action} ")))
        })
        .collect()
}

#[test]
fn the_backlog_lists_what_a_reader_needs_of_each_issue() {
    let screen = render("/issues", Role::SecurityChampion, Lang::En, backlog());
    // Open issues by default, a page of fifty from the first.
    assert!(
        screen.asked("GET /api/v1/issues?state=open&limit=50&offset=0"),
        "{:?}",
        screen.requests
    );
    let main = text(screen.main());
    for expected in [
        // One line a row: the severity, the identifier and its exploitation, its kind and the component with the
        // version that fixes it, the tool as its letters and its name, the target, the deadline and the triage.
        "Critical CVE-2021-44228 KEV Vulnerability · log4j-core 2.14.1 → 2.17.1 Gr grype payments-api repository 7 days late Under review",
        // A decision waiting for its second person names what was asked and by whom, and the ticket.
        "CVE-2024-6387",
        "High CVE-2024-6387 Vulnerability · openssh-server 1:9.6p1-3",
        "registry.example/web:1.4 image due in 30 days Pending approval Triage",
        // Each counted tab says how many it holds.
        "Open 57 Actively exploited 57 Past their deadline 57 To decide 57 Resolved All",
        // The page against the total.
        "1–2 of 57",
        // The filters' choices come from the server's reads: the tools, the targets, the projects.
        "Every tool grype semgrep gitleaks",
        "Repository payments-api Repository team/ledger Image registry.example/web:1.4",
        "Solution Shop Project Shop / Checkout",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    // The ticket is an icon in the list: its reference is its name, to a pointer and to a screen reader.
    assert!(
        screen.main().contains(r#"aria-label="Ticket: SEC-13""#),
        "{}",
        screen.main()
    );
    let links = screen.links();
    assert!(
        links.contains(&"/issues/41".to_owned()) && links.contains(&"/issues/42".to_owned()),
        "{links:?}"
    );
    assert!(
        links.contains(&"https://tracker.example/SEC-13".to_owned()),
        "{links:?}"
    );
    // The first page cannot go back; fifty-seven issues have a next.
    let html = screen.main();
    assert!(
        html.contains(r#"disabled=true>Previous"#) || html.contains(r#"disabled="true">Previous"#),
        "{html}"
    );
    assert!(
        !html.contains(r#"disabled=true>Next"#) && !html.contains(r#"disabled="true">Next"#),
        "{html}"
    );
}

#[test]
fn the_backlog_offers_triage_by_role() {
    let actions =
        |role| row_actions(&render("/issues", role, Lang::En, backlog()).buttons()).join(",");
    // Who may triage triages; a developer's decision waits for someone else; a plain account and an auditor
    // only look. The identifier is the way to the preview, a link rather than a button.
    assert_eq!(actions(Role::Ciso), "Triage,Triage");
    assert_eq!(actions(Role::SecurityChampion), "Triage,Triage");
    assert_eq!(
        actions(Role::Developer),
        "Send for approval,Send for approval"
    );
    assert_eq!(actions(Role::User), "");
    assert_eq!(actions(Role::Auditor), "");
}

#[test]
fn the_backlog_reads_in_french() {
    let screen = render("/issues", Role::SecurityChampion, Lang::Fr, backlog());
    assert!(
        screen.main().contains(r#"aria-label="Ticket : SEC-13""#),
        "{}",
        screen.main()
    );
    let main = text(screen.main());
    for expected in [
        "Critique CVE-2021-44228 KEV Vulnérabilité · log4j-core 2.14.1 → 2.17.1 Gr grype payments-api dépôt 7 jours de retard En cours d'examen",
        "En attente d'approbation Trier",
        "1–2 sur 57",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn a_filter_in_the_address_is_the_query_sent() {
    let screen = render(
        "/issues?severity=critical&is_kev=true&repository_id=7",
        Role::SecurityChampion,
        Lang::En,
        backlog(),
    );
    let asked = screen
        .requests
        .iter()
        .find(|r| r.starts_with("GET /api/v1/issues?") && r.contains("limit=50"))
        .expect("the backlog's read");
    // The tabs' counts keep the scope and nothing else: a one-row page each.
    assert!(
        screen.asked("GET /api/v1/issues?state=open&limit=1&offset=0&repository_id=7"),
        "{:?}",
        screen.requests
    );
    for pair in [
        "severity=critical",
        "is_kev=true",
        "repository_id=7",
        "limit=50",
        "offset=0",
    ] {
        assert!(asked.contains(pair), "{pair}: {asked}");
    }
}

#[test]
fn an_empty_backlog_says_so_and_a_refused_one_says_why() {
    let empty = backlog().ok(
        "/api/v1/issues",
        json!({"items": [], "total": 0, "limit": 50, "offset": 0}),
    );
    let main = text(render("/issues", Role::SecurityChampion, Lang::En, empty).main());
    assert!(main.contains("No issue matches these filters."), "{main}");
    assert!(!main.contains("CVE-"), "{main}");
    let refused = backlog().refuses("/api/v1/issues", 403);
    let main = text(render("/issues", Role::SecurityChampion, Lang::En, refused).main());
    assert!(
        main.contains("Access denied.") && main.contains("Try again"),
        "{main}"
    );
    assert!(!main.contains("No issue matches these filters."), "{main}");
}

#[test]
fn failed_filter_facets_are_surfaced_with_retries_while_the_backlog_stays_readable() {
    let broken_facets = backlog()
        .refuses("/api/v1/issues/tools", 500)
        .refuses("/api/v1/repositories", 500)
        .refuses("/api/v1/solutions", 500);
    let screen = render(
        "/issues",
        Role::SecurityChampion,
        Lang::En,
        broken_facets.clone(),
    );
    let main = text(screen.main());
    // Primary backlog still loads and renders its findings.
    assert!(main.contains("CVE-2021-44228"), "{main}");
    for expected in [
        "The tools filter could not be loaded.",
        "The targets filter could not be loaded.",
        "The projects filter could not be loaded.",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    // Partial target options are withheld when one target list failed, so containers alone never pass for the whole estate.
    assert!(
        !main.contains("Image registry.example/web:1.4"),
        "partial target list must not masquerade as complete: {main}"
    );
    assert!(
        screen
            .buttons()
            .iter()
            .filter(|b| b.as_str() == "Try again")
            .count()
            >= 3,
        "{:?}",
        screen.buttons()
    );

    let fr = text(render("/issues", Role::SecurityChampion, Lang::Fr, broken_facets).main());
    for expected in [
        "Impossible de charger le filtre des outils.",
        "Impossible de charger le filtre des cibles.",
        "Impossible de charger le filtre des projets.",
    ] {
        assert!(fr.contains(expected), "{expected}: {fr}");
    }
}

fn detail() -> Server {
    let mut detail = fixtures::issue(&json!({
        "triageStatus": "affected", "triageComment": "Upgrade planned.", "triagedBy": "carol",
        "triagedAt": "2026-11-20T10:00:00Z"
    }));
    detail["sightings"] = json!([
        {"scanId": 790, "status": "completed", "branch": "main", "version": "2.14.0",
         "scannedAt": "2026-11-02T08:00:00Z", "severity": "critical"},
        {"scanId": 812, "status": "completed", "branch": "main", "version": "2.14.1",
         "scannedAt": "2026-12-01T09:30:00Z", "severity": "critical"}
    ]);
    detail["decisions"] = json!([
        {"fromStatus": "under_review", "toStatus": "affected", "justification": null, "comment": "Upgrade planned.",
         "actor": "carol", "origin": "manual", "occurredAt": "2026-11-20T10:00:00Z", "expiresAt": null,
         "scanId": 812, "version": null, "previousResolvedAt": null, "requestedStatus": null}
    ]);
    Server::new()
        .ok("/api/v1/issues/41", detail)
        .ok(
            "/api/v1/issues/41/tickets",
            json!([{"id": 5, "issueId": 41, "provider": "jira", "ticketKey": "SEC-77",
                    "ticketUrl": "https://tracker.example/browse/SEC-77", "status": "In Progress",
                    "createdAt": "2026-11-21T09:00:00Z", "updatedAt": "2026-11-22T09:00:00Z"}]),
        )
        .ok(
            "/api/v1/scans/812/provenance",
            json!({
                "scanId": 812,
                "targetKind": "repository",
                "targetId": 7,
                "targetName": "payments-api",
                "branch": "main",
                "scannedCommit": "4f2a9c1e00000000000000000000000000000000",
                "imageDigest": null,
                "reported": true,
                "tools": [{
                    "tool": "grype",
                    "imageRef": "anchore/grype:v0.87.0",
                    "imageDigest": "sha256:9f1e0c",
                    "toolVersion": "0.87.0",
                    "startedAt": "2026-12-01T09:29:00Z",
                    "endedAt": "2026-12-01T09:30:00Z",
                    "exitCode": 0,
                    "details": {},
                    "rawKept": true,
                    "rawSha256": "ab12",
                    "rawBytes": 4096,
                    "rawAbsentReason": null
                }]
            }),
        )
}

#[test]
fn an_issue_s_page_says_everything_about_it() {
    let screen = render("/issues/41", Role::Ciso, Lang::En, detail());
    let main = text(screen.main());
    for expected in [
        // The head: what it is, its tags, where — then its one action.
        "CVE-2021-44228 Critical Open Affected Vulnerability KEV on payments-api · seen 6 times Triage",
        "Remote code execution through JNDI lookups.",
        "Location pom.xml Component log4j-core 2.14.1 Dependency declared by this project Fix 2.17.1",
        "CVSS 10.0 EPSS 97.0 %",
        "Actively exploited (CISA KEV)",
        // The side: the triage, then who detected it and the scans that saw it first and last.
        "Triage Affected by carol",
        "Detected by grype First Seen 2026-11-02 08:00 · #790 Last Seen 2026-12-01 09:30 · #812",
        // Every scan that saw it, on which version.
        "#790 2026-11-02 08:00 main 2.14.0 Critical",
        "#812 2026-12-01 09:30 main 2.14.1 Critical",
        // The decision with who took it and why.
        "Under review → Affected by carol",
        "Upgrade planned.",
        // The tracker's ticket, its state.
        "SEC-77",
        "In Progress",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    let links = screen.links();
    for link in [
        "/issues",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "https://tracker.example/browse/SEC-77",
    ] {
        assert!(links.contains(&link.to_owned()), "{link}: {links:?}");
    }
    let buttons = screen.buttons();
    for button in [
        "Triage",
        "Link a ticket",
        "Attach a reference",
        "Show the proposed remediation",
        "Copy the JSON",
        "View raw output",
        "Download raw output",
    ] {
        assert!(
            buttons.contains(&button.to_owned()),
            "{button}: {buttons:?}"
        );
    }
}

#[test]
fn an_auditor_reads_an_issue_and_changes_nothing() {
    let screen = render("/issues/41", Role::Auditor, Lang::En, detail());
    let buttons = screen.buttons();
    for button in [
        "Triage",
        "Link a ticket",
        "Attach a reference",
        "Show the proposed remediation",
    ] {
        assert!(
            !buttons.contains(&button.to_owned()),
            "{button}: {buttons:?}"
        );
    }
    assert!(buttons.contains(&"Copy the JSON".to_owned()), "{buttons:?}");
    assert!(
        buttons.contains(&"View raw output".to_owned())
            && buttons.contains(&"Download raw output".to_owned()),
        "{buttons:?}"
    );
    assert!(text(screen.main()).contains("SEC-77"));
}

#[test]
fn an_issue_reads_in_french() {
    let main = text(render("/issues/41", Role::Ciso, Lang::Fr, detail()).main());
    for expected in ["Critique Ouvert Affecté", "Affecté par carol", "vu 6 fois"] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn an_issue_out_of_sight_is_not_found_never_forbidden() {
    // The server answers 404 for an issue the reader may not see as for one that does not exist; the page says
    // it is not there, with no hint that it might be.
    let screen = render("/issues/99", Role::SecurityChampion, Lang::En, detail());
    let main = text(screen.main());
    assert!(main.contains("Not found."), "{main}");
    assert!(
        !main.contains("Access denied") && !main.contains("CVE-"),
        "{main}"
    );
    let buttons = screen.buttons();
    assert!(!buttons.contains(&"Triage".to_owned()), "{buttons:?}");
}

#[test]
fn an_issue_page_distinguishes_absent_step_reserved_governor_and_no_scan() {
    // Platform governor sees provenance, never the raw output buttons.
    let gov = render("/issues/41", Role::Superuser, Lang::En, detail());
    assert!(text(gov.main()).contains("reserved for write accounts and auditors"));
    assert!(!gov.buttons().contains(&"View raw output".to_owned()));

    // Semgrep issue when scan 812 only ran grype -> absent step, never empty output.
    let mut semgrep_issue = fixtures::issue(&json!({"source": "semgrep", "type": "sast"}));
    semgrep_issue["sightings"] = json!([]);
    semgrep_issue["decisions"] = json!([]);
    let absent = detail().ok("/api/v1/issues/41", semgrep_issue);
    let screen = render("/issues/41", Role::Ciso, Lang::En, absent);
    assert!(
        text(screen.main()).contains("Scan #812 recorded no run of semgrep"),
        "{}",
        text(screen.main())
    );
    assert!(!screen.buttons().contains(&"View raw output".to_owned()));

    // Imported / unlinked issue -> no scan recorded.
    let mut no_scan = fixtures::issue(&json!({
        "firstSeenScanId": null,
        "lastSeenScanId": null
    }));
    no_scan["sightings"] = json!([]);
    no_scan["decisions"] = json!([]);
    let screen = render(
        "/issues/41",
        Role::Ciso,
        Lang::Fr,
        detail().ok("/api/v1/issues/41", no_scan),
    );
    assert!(
        text(screen.main()).contains("n’est rattachée à aucun scan"),
        "{}",
        text(screen.main())
    );
}
