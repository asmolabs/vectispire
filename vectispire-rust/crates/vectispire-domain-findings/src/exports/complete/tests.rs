use super::fixture::issue;
use super::*;
use crate::advisor::AdviceLanguage::{English, French};

#[test]
fn a_vulnerability_says_which_version_to_reach_and_how_in_both_languages() {
    let view = issue(serde_json::json!({}));
    let english = Remediation::of(&view, English);
    assert_eq!(
        english.action,
        "Upgrade lodash from version 4.17.20 to 4.17.21."
    );
    assert_eq!(english.version.as_deref(), Some("4.17.21"));
    assert!(
        english
            .command
            .as_deref()
            .is_some_and(|c| c.contains("lodash@4.17.21")),
        "{english:?}"
    );
    assert_eq!(
        Remediation::of(&view, French).action,
        "Mettre à jour lodash de la version 4.17.20 vers 4.17.21."
    );
}

#[test]
fn without_a_fixed_version_nothing_is_invented() {
    let view = issue(serde_json::json!({ "fixVersions": null }));
    let remediation = Remediation::of(&view, English);
    assert!(
        remediation
            .action
            .starts_with("No fixed version is published"),
        "{remediation:?}"
    );
    assert_eq!(remediation.version, None);
    assert_eq!(remediation.command, None);
}

#[test]
fn a_secret_is_revoked_and_a_rule_or_check_is_named_with_its_place() {
    let secret = issue(serde_json::json!({
        "type": "secret", "identifier": "aws-key", "filePath": "app/.env", "line": 3, "fixVersions": null
    }));
    let action = Remediation::of(&secret, English).action;
    assert!(
        action.starts_with("Revoke this secret and issue a new one at app/.env:3."),
        "{action}"
    );
    assert_eq!(Remediation::of(&secret, English).command, None);

    let sast = issue(serde_json::json!({
        "type": "sast", "identifier": "python.sqli", "filePath": "db.py", "line": 12
    }));
    assert_eq!(
        Remediation::of(&sast, French).action,
        "Revoir le code dans db.py:12 (règle python.sqli): le corriger, ou consigner pourquoi il n'est pas exploitable."
    );
    // A fix version on a rule finding is not a version to reach.
    assert_eq!(Remediation::of(&sast, English).version, None);

    let iac = issue(
        serde_json::json!({ "type": "iac", "identifier": "CKV_K8S_8", "filePath": "deploy.yaml" }),
    );
    assert_eq!(
        Remediation::of(&iac, English).action,
        "Correct the configuration flagged by check CKV_K8S_8 at deploy.yaml."
    );
}

#[test]
fn the_tool_is_the_plugins_own_name_else_the_scanner() {
    assert_eq!(issue(serde_json::json!({})).detected_by(), Some("grype"));
    let plugin = issue(
        serde_json::json!({ "tool": "acme", "toolName": "Acme Scanner", "source": "plugin-1" }),
    );
    assert_eq!(plugin.detected_by(), Some("Acme Scanner"));
    let blank_name = issue(serde_json::json!({ "tool": "acme", "toolName": "  " }));
    assert_eq!(blank_name.detected_by(), Some("acme"));
}

#[test]
fn the_csv_carries_the_tool_the_remediation_and_the_whole_triage_history() {
    let view = issue(serde_json::json!({
        "triageStatus": "not_affected", "triageJustification": "component_not_present",
        "triageComment": "=HYPERLINK(\"http://x\")", "triagedBy": "alice"
    }));
    let decisions = vec![TriageDecision {
        from_status: Some(Lenient::read("under_review".to_owned())),
        to_status: Some(Lenient::read("not_affected".to_owned())),
        justification: Some("component_not_present".to_owned()),
        comment: Some("not shipped".to_owned()),
        actor: Some("alice".to_owned()),
        origin: None,
        occurred_at: Some(Instant::parse("2026-01-03T10:00:00Z").unwrap()),
        expires_at: None,
        scan_id: None,
        version: None,
        previous_resolved_at: None,
        requested_status: None,
        rule_id: None,
    }];
    let text = csv(&[CompleteIssue::of(view, decisions, French)], French);
    let lines: Vec<&str> = text.split("\r\n").collect();
    let headers: Vec<&str> = lines[0].split(',').collect();
    assert_eq!(headers.len(), COLUMNS.len());
    for wanted in [
        "tool",
        "description",
        "remediation",
        "remediation_command",
        "triage_comment",
        "triage_history",
    ] {
        assert!(
            headers.contains(&wanted),
            "{wanted} missing from {headers:?}"
        );
    }
    let row = lines[1];
    assert!(row.contains(",grype,"), "{row}");
    assert!(row.contains("Mettre à jour lodash"), "{row}");
    assert!(
        row.contains("2026-01-03 10:00 UTC: under_review → not_affected (component_not_present) par alice — not shipped"),
        "{row}"
    );
    // The comment is forced to text before it is quoted: a spreadsheet strips the quotes, then evaluates.
    assert!(row.contains("\"'=HYPERLINK(\"\"http://x\"\")\""), "{row}");
    assert!(text.ends_with("\r\n"));
}
