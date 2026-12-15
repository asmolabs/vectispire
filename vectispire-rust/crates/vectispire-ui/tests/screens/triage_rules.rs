//! A standing triage rule's detail screen: its terms and decision, its matching open issues under review, and a
//! failed matches preview surfaced with a retry rather than hidden.

use crate::fixtures;
use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn rule_detail() -> Server {
    Server::new()
        .ok(
            "/api/v1/triage-rules/42",
            json!({
                "id": 42,
                "state": "active",
                "findingType": "vulnerability",
                "identifier": "CVE-2021-44228",
                "pathGlob": "pom.xml",
                "tool": null,
                "repositoryId": 7,
                "projectId": null,
                "status": "not_affected",
                "justification": "component_not_present",
                "comment": "Test fixture only.",
                "expiresAt": "2027-03-01T23:59:59Z",
                "proposedBy": "dev",
                "proposedAt": "2026-12-01T09:00:00Z",
                "approvedBy": "carol",
                "approvedAt": "2026-12-01T10:00:00Z",
                "endedBy": null,
                "endedAt": null,
                "endedReason": null,
                "approval": "four_eyes"
            }),
        )
        .ok(
            "/api/v1/triage-rules/42/matches",
            json!({
                "ruleId": 42,
                "issues": [fixtures::issue(&json!({}))],
                "truncated": false
            }),
        )
}

#[test]
fn a_standing_rule_shows_its_matches_and_surfaces_a_failed_matches_preview() {
    let screen = render(
        "/triage-rules/42",
        Role::SecurityChampion,
        Lang::En,
        rule_detail(),
    );
    let main = text(screen.main());
    for expected in [
        "Rule #42 · Active",
        "Existing issues it would have matched",
        "1 issue(s) match.",
        "CVE-2021-44228",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }

    let failed = rule_detail().refuses("/api/v1/triage-rules/42/matches", 500);
    let broken = render("/triage-rules/42", Role::SecurityChampion, Lang::En, failed);
    let html = broken.main();
    assert!(html.contains(r#"role="alert""#), "{html}");
    let main = text(html);
    assert!(
        main.contains("Rule #42 · Active")
            && main.contains("Existing issues it would have matched")
            && main.contains("Could not load the existing issues this rule would match.")
            && main.contains("Try again"),
        "{main}"
    );
    assert!(
        !main.contains("No open issue under review matches this rule."),
        "{main}"
    );
}
