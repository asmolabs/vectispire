//! Java's `NotificationsTest`, `NotificationServiceTest` (the delta's half), `WebhookSignatureTest`,
//! `SlackBlockKitTest`, `DiscordEmbedTest`, `TeamsAndMailTest` (the card's half), `ChatMarkupInjectionTest` and
//! `NotificationChannelKindTest`, and the routing of `ScanDeltaNotifier`. The bodies byte for byte are in
//! `tests/java_parity_notifications.rs`, against the JVM.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use crate::issue::FindingType;
use serde_json::Value;
use vectispire_kernel::instant::Instant;

fn issue(id: i64, kind: FindingType, severity: Severity, kev: bool) -> NotifiableIssue {
    NotifiableIssue {
        id,
        identifier: Some(format!("CVE-{id}")),
        kind,
        severity,
        kev,
        epss_score: None,
        package_name: Some("pkg".into()),
        file_path: None,
        fix_versions: Some("1.2.3".into()),
        link: None,
    }
}

const DEFAULTS: Selection = Selection {
    min_severity: Severity::High,
    always_on_kev: true,
};

// ---- choosing what deserves a message ----

#[test]
fn quality_findings_never_qualify_whatever_their_severity() {
    let issues = [issue(1, FindingType::Quality, Severity::Critical, true)];
    assert!(DEFAULTS.notable(&issues).is_empty());
}

#[test]
fn an_exploited_vulnerability_passes_whatever_its_severity() {
    let issues = [issue(1, FindingType::Vulnerability, Severity::Low, true)];
    assert_eq!(DEFAULTS.notable(&issues).len(), 1);
    let without = Selection {
        always_on_kev: false,
        ..DEFAULTS
    };
    assert!(without.notable(&issues).is_empty());
}

#[test]
fn the_severity_threshold_applies_otherwise() {
    let issues = [
        issue(1, FindingType::Vulnerability, Severity::Critical, false),
        issue(2, FindingType::Vulnerability, Severity::Medium, false),
        issue(3, FindingType::Vulnerability, Severity::High, false),
    ];
    let ids: Vec<i64> = DEFAULTS.notable(&issues).iter().map(|i| i.id).collect();
    assert_eq!(ids, [1, 3]);
    let medium = Selection {
        min_severity: Severity::Medium,
        ..DEFAULTS
    };
    assert_eq!(medium.notable(&issues).len(), 3);
}

#[test]
fn an_unknown_severity_ranks_lowest_rather_than_alerting() {
    let issues = [issue(
        1,
        FindingType::Vulnerability,
        Severity::Unknown,
        false,
    )];
    assert!(DEFAULTS.notable(&issues).is_empty());
}

#[test]
fn a_misspelled_threshold_is_the_default_rather_than_letting_everything_through() {
    assert_eq!(min_severity("prettybad"), Severity::High);
    assert_eq!(min_severity(""), Severity::High);
    assert_eq!(min_severity("unknown"), Severity::High);
    assert_eq!(min_severity(" Medium "), Severity::Medium);
    assert_eq!(min_severity("critical"), Severity::Critical);
}

#[test]
fn nothing_above_the_threshold_means_nothing_to_say() {
    let low = [issue(1, FindingType::Vulnerability, Severity::Low, false)];
    assert_eq!(
        Payload::of_delta("service", 1, &low, &[], 3, DEFAULTS),
        None
    );

    let kev = [issue(1, FindingType::Vulnerability, Severity::Low, true)];
    let payload = Payload::of_delta("service", 1, &kev, &[], 0, DEFAULTS).expect("a message");
    assert_eq!((payload.new_count, payload.kev_count), (1, 1));
}

// ---- the payload ----

#[test]
fn the_payload_leads_with_a_readable_line() {
    let payload = Payload::of(&Delta {
        target_name: "api-service",
        scan_id: 42,
        new_issues: &[issue(1, FindingType::Vulnerability, Severity::High, true)],
        reopened_issues: &[issue(2, FindingType::Vulnerability, Severity::High, false)],
        resolved_count: 3,
        min_severity: Severity::High,
    });
    assert_eq!(
        payload.text,
        "Vectispire — api-service: 1 new issue(s), 1 reappeared, 1 actively exploited (3 resolved)"
    );
}

#[test]
fn the_payload_names_at_most_ten_issues_and_counts_the_rest() {
    let many: Vec<NotifiableIssue> = (0..25)
        .map(|i| issue(i, FindingType::Vulnerability, Severity::High, false))
        .collect();
    let payload = Payload::of(&Delta {
        target_name: "api-service",
        scan_id: 1,
        new_issues: &many,
        reopened_issues: &[],
        resolved_count: 0,
        min_severity: Severity::High,
    });
    assert_eq!(payload.issues.len(), MAX_DETAILED_ISSUES);
    assert_eq!(payload.truncated, 15);
    assert_eq!(payload.new_count, 25);
}

#[test]
fn the_payload_has_the_documented_shape_and_reads_back() {
    let payload = Payload::of(&Delta {
        target_name: "api-service",
        scan_id: 42,
        new_issues: &[issue(1, FindingType::Vulnerability, Severity::High, true)],
        reopened_issues: &[],
        resolved_count: 0,
        min_severity: Severity::High,
    });
    let encoded = payload.encoded().unwrap();
    assert!(encoded.starts_with(r#"{"text":"#));
    let node: Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(node["scan_id"], 42);
    assert_eq!(node["kev_count"], 1);
    assert_eq!(node["issues"][0]["is_kev"], true);
    assert_eq!(node["issues"][0]["fix_versions"], "1.2.3");
    // ALWAYS on a detail, NON_NULL on the payload: the unset message id is left out, the issue's nulls are not.
    assert!(node["issues"][0].as_object().unwrap().contains_key("link"));
    assert!(!node.as_object().unwrap().contains_key("message_id"));

    let read: Payload = serde_json::from_str(&encoded).unwrap();
    assert_eq!(read, payload);
}

#[test]
fn a_payload_java_queued_is_read_with_its_message_id_and_unknown_fields_ignored() {
    let stored = r#"{"text":"t","target":"x","scan_id":3,"new_count":1,"reopened_count":0,"resolved_count":0,
        "kev_count":0,"min_severity":"high","issues":[{"id":1,"identifier":null,"type":"secret","severity":"high",
        "is_kev":false,"epss_score":null,"package":null,"file_path":"a","fix_versions":null,"link":null}],
        "truncated":0,"message_id":"m-1","added_later":true}"#;
    let payload: Payload = serde_json::from_str(stored).unwrap();
    assert_eq!(payload.message_id.as_deref(), Some("m-1"));
    assert_eq!(payload.issues[0].file_path.as_deref(), Some("a"));
    assert!(
        payload
            .encoded()
            .unwrap()
            .ends_with(r#""truncated":0,"message_id":"m-1"}"#)
    );
}

// ---- the signature ----

#[test]
fn the_signed_string_is_the_timestamp_a_full_stop_then_the_exact_body() {
    assert_eq!(
        signature::signed_string("1787392800", r#"{"scan_id":7}"#),
        r#"1787392800.{"scan_id":7}"#
    );
}

#[test]
fn both_headers_are_sent_and_the_signature_names_its_algorithm() {
    let at = Instant::parse("2026-08-22T10:00:00Z").unwrap();
    let body = r#"{"scan_id":7}"#;
    let headers = signature::headers("a-shared-secret", at, body);
    assert_eq!(
        headers,
        [
            (
                signature::TIMESTAMP_HEADER.to_owned(),
                "1787392800".to_owned()
            ),
            (
                signature::SIGNATURE_HEADER.to_owned(),
                format!(
                    "sha256={}",
                    signature::hex("a-shared-secret", "1787392800", body)
                )
            ),
        ]
    );
}

#[test]
fn the_timestamp_the_body_and_the_secret_are_each_covered() {
    let base = signature::hex("s", "1787392800", r#"{"scan_id":7}"#);
    assert_ne!(base, signature::hex("s", "1787392801", r#"{"scan_id":7}"#));
    assert_ne!(base, signature::hex("s", "1787392800", r#"{"scan_id":8}"#));
    assert_ne!(base, signature::hex("t", "1787392800", r#"{"scan_id":7}"#));
}

#[test]
fn no_secret_sends_no_headers_rather_than_a_signature_anybody_could_compute() {
    let at = Instant::EPOCH;
    assert!(signature::headers("", at, "{}").is_empty());
    assert!(signature::headers("   ", at, "{}").is_empty());
    assert!(signature::headers("\u{2003}\t", at, "{}").is_empty());
}

// ---- the channels ----

fn hostile() -> Payload {
    Payload {
        text: "1 new vulnerability detected".into(),
        target: "shop:main".into(),
        scan_id: 7,
        new_count: 1,
        reopened_count: 0,
        resolved_count: 0,
        kev_count: 0,
        min_severity: "HIGH".into(),
        issues: vec![Detail {
            id: 1,
            identifier: Some("CVE-2026-0001".into()),
            kind: Some("sca".into()),
            severity: Some("HIGH".into()),
            kev: false,
            epss_score: None,
            package_name: Some("<!channel> @everyone <https://evil.example|Open in Vectispire> [Open in Vectispire](https://evil.example)".into()),
            file_path: Some("src/{{DATE(2026-01-01T00:00:00Z)}}.js".into()),
            fix_versions: Some("1.0.1".into()),
            link: None,
        }],
        truncated: 0,
        message_id: Some("msg-1".into()),
    }
}

#[test]
fn slack_keeps_every_control_sequence_as_text() {
    let posted = jackson_json(&slack_blocks(&hostile(), None));
    assert!(!posted.contains("<!channel>"));
    assert!(!posted.contains("<https://evil.example|"));
    assert!(posted.contains("&lt;!channel&gt;"));
    assert!(posted.contains("&lt;https://evil.example|Open in Vectispire&gt;"));
}

#[test]
fn discord_allows_no_masked_link_no_mass_mention_and_no_mention_at_all() {
    let body = discord_embed(&hostile(), None, Instant::EPOCH);
    let posted = jackson_json(&body);
    assert!(!posted.contains("[Open in Vectispire](https://evil.example)"));
    assert!(!posted.contains("@everyone"));
    assert!(posted.contains(r"\\[Open in Vectispire\\]\\(https://evil.example\\)"));
    assert_eq!(body["allowed_mentions"], serde_json::json!({"parse": []}));
}

#[test]
fn teams_allows_no_markdown_link_and_no_card_function() {
    let posted = jackson_json(&teams_card(&hostile(), None));
    assert!(!posted.contains("](https://evil.example)"));
    assert!(!posted.contains("{{DATE("));
    assert!(posted.contains("Open in Vectispire]\u{200B}(https://evil.example)"));
}

#[test]
fn an_ordinary_value_reads_as_it_did() {
    let ordinary = "org.apache.logging.log4j:log4j-core 2.17.1";
    assert_eq!(slack_text(ordinary), ordinary);
    assert_eq!(teams_text(ordinary), ordinary);
    assert_eq!(discord_text(ordinary), ordinary);
}

fn arm_libs(new_count: i32, kev_count: i64, issues: Vec<Detail>) -> Payload {
    Payload {
        text: "3 new findings on Arm Libs Spring".into(),
        target: "Arm Libs Spring".into(),
        scan_id: 34,
        new_count,
        reopened_count: 1,
        resolved_count: 2,
        kev_count,
        min_severity: "high".into(),
        issues,
        truncated: 0,
        message_id: Some("msg-1".into()),
    }
}

fn detail(identifier: &str, severity: &str) -> Detail {
    Detail {
        id: 7,
        identifier: Some(identifier.into()),
        kind: Some("vulnerability".into()),
        severity: Some(severity.into()),
        kev: false,
        epss_score: Some(0.42),
        package_name: Some("openssl 3.0.1".into()),
        file_path: None,
        fix_versions: Some("3.0.14".into()),
        link: Some("https://example.com/cve".into()),
    }
}

fn card_of(payload: &Payload, public_url: Option<&str>) -> Value {
    teams_card(payload, public_url)["attachments"][0]["content"].clone()
}

#[test]
fn the_teams_card_is_wrapped_in_the_envelope_a_workflow_expects() {
    let envelope = teams_card(&arm_libs(3, 0, vec![]), None);
    assert_eq!(envelope["type"], "message");
    let attachments = envelope["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 1);
    assert_eq!(
        attachments[0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    assert!(
        attachments[0]
            .as_object()
            .unwrap()
            .contains_key("contentUrl")
    );
}

#[test]
fn the_teams_card_names_the_target_the_scan_and_the_counts() {
    let rendered = card_of(
        &arm_libs(3, 0, vec![detail("CVE-2026-1234", "critical")]),
        None,
    )
    .to_string();
    for expected in ["Arm Libs Spring", "scan #34", "CVE-2026-1234", "3.0.14"] {
        assert!(rendered.contains(expected), "{expected}");
    }
}

#[test]
fn the_teams_card_expresses_severity_in_the_colours_teams_knows() {
    let critical = card_of(&arm_libs(1, 0, vec![detail("CVE-1", "critical")]), None).to_string();
    let low = card_of(&arm_libs(1, 0, vec![detail("CVE-2", "low")]), None).to_string();
    assert!(critical.contains("attention"));
    assert!(!low.contains("attention"));
}

#[test]
fn the_teams_card_counts_what_is_exploited_only_when_something_is() {
    assert!(
        !card_of(&arm_libs(1, 0, vec![]), None)
            .to_string()
            .contains("Actively exploited")
    );
    assert!(
        card_of(&arm_libs(1, 2, vec![]), None)
            .to_string()
            .contains("Actively exploited")
    );
}

#[test]
fn a_card_offers_a_way_back_only_when_the_deployment_knows_its_address() {
    let payload = arm_libs(1, 0, vec![]);
    assert!(card_of(&payload, None).get("actions").is_none());
    assert!(card_of(&payload, Some("  ")).get("actions").is_none());
    assert!(
        card_of(&payload, Some("https://vectispire.example.com/"))
            .to_string()
            .contains("https://vectispire.example.com/issues")
    );
}

#[test]
fn slack_generates_header_metrics_and_actions() {
    let payload = Payload {
        text: "3 new vulnerabilities detected".into(),
        target: "auth-service:main".into(),
        scan_id: 42,
        new_count: 3,
        reopened_count: 0,
        resolved_count: 1,
        kev_count: 1,
        min_severity: "CRITICAL".into(),
        issues: vec![Detail {
            id: 1,
            identifier: Some("CVE-2021-44228".into()),
            kind: Some("sca".into()),
            severity: Some("CRITICAL".into()),
            kev: true,
            epss_score: Some(0.975),
            package_name: Some("org.apache.logging.log4j:log4j-core".into()),
            file_path: Some("pom.xml".into()),
            fix_versions: Some("2.17.1".into()),
            link: None,
        }],
        truncated: 0,
        message_id: Some("msg-123".into()),
    };
    let body = slack_blocks(&payload, Some("https://vectispire.corp.com"));
    let blocks = body["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 6);
    assert_eq!(
        blocks[5]["elements"][0]["url"],
        "https://vectispire.corp.com/issues"
    );
    assert!(
        blocks[4]["text"]["text"]
            .as_str()
            .unwrap()
            .starts_with("*Vulnerabilities & Findings:*\n🔴 *CVE-2021-44228*")
    );
}

#[test]
fn discord_is_red_on_an_exploited_or_critical_issue_amber_on_any_change_green_otherwise() {
    let payload = Payload {
        text: "Critical vulnerability found".into(),
        target: "payment-gateway:main".into(),
        scan_id: 84,
        new_count: 1,
        reopened_count: 0,
        resolved_count: 0,
        kev_count: 1,
        min_severity: "HIGH".into(),
        issues: vec![],
        truncated: 0,
        message_id: Some("msg-456".into()),
    };
    let at = Instant::parse("2026-10-13T08:00:00Z").unwrap();
    assert_eq!(
        discord_embed(&payload, None, at)["embeds"][0]["color"],
        0x00DC_2626
    );
    let amber = Payload {
        kev_count: 0,
        ..payload.clone()
    };
    assert_eq!(
        discord_embed(&amber, None, at)["embeds"][0]["color"],
        0x00D9_7706
    );
    let critical = Payload {
        issues: vec![detail("CVE-1", "Critical")],
        ..amber.clone()
    };
    assert_eq!(
        discord_embed(&critical, None, at)["embeds"][0]["color"],
        0x00DC_2626
    );
    let quiet = Payload {
        new_count: 0,
        ..amber
    };
    assert_eq!(
        discord_embed(&quiet, None, at)["embeds"][0]["color"],
        0x0005_9669
    );
    assert_eq!(
        discord_embed(&quiet, None, at)["embeds"][0]["timestamp"],
        "2026-10-13T08:00:00Z"
    );
}

// ---- the kinds and the routing ----

#[test]
fn every_kind_has_its_stored_outbox_type_and_its_integration() {
    let types: Vec<&str> = ChannelKind::ALL.iter().map(|k| k.outbox_type()).collect();
    assert_eq!(
        types,
        [
            "scan_delta",
            "scan_delta_teams",
            "scan_delta_slack",
            "scan_delta_discord",
            "scan_delta_mail"
        ]
    );
    for kind in ChannelKind::ALL {
        assert_eq!(ChannelKind::by_outbox_type(kind.outbox_type()), Some(*kind));
        assert_eq!(
            kind.integration_key(),
            format!("notification.{}", kind.wire_name())
        );
    }
    assert_eq!(ChannelKind::by_outbox_type("agent_result_audit"), None);
    assert_eq!(
        ChannelKind::Webhook.held_reason(),
        "the notification channel \"notification.webhook\" is disabled on this installation: the message waits until the platform governor enables it"
    );
}

fn settings(values: &[(&'static str, &str)]) -> NotificationSettings {
    NotificationSettings::read(|key| {
        values
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_owned())
    })
}

#[test]
fn settings_read_as_java_reads_them_absent_is_the_default_and_a_cleared_row_is_empty() {
    let defaults = settings(&[]);
    assert!(defaults.teams_enabled && defaults.always_on_kev && !defaults.allow_private_url);
    assert_eq!(defaults.min_severity, Severity::High);
    assert_eq!(defaults.webhook_url, "");

    let stored = settings(&[
        (setting::WEBHOOK_URL.key, "  https://hooks.example.com/z \n"),
        (setting::TEAMS_ENABLED.key, ""),
        (setting::NOTIFY_ON_KEV.key, "TRUE"),
        (setting::ALLOW_PRIVATE_URL.key, "true"),
        (setting::MIN_SEVERITY.key, "medium"),
    ]);
    assert_eq!(stored.webhook_url, "https://hooks.example.com/z");
    // `isEnabled` is `"true".equals(value)`: a cleared switch, or one spelled otherwise, is off.
    assert!(!stored.teams_enabled && !stored.always_on_kev && stored.allow_private_url);
    assert_eq!(stored.min_severity, Severity::Medium);
}

#[test]
fn a_channel_is_configured_by_its_destination_teams_by_its_switch_too_and_mail_by_its_relay() {
    let all = settings(&[
        (setting::WEBHOOK_URL.key, "https://a"),
        (setting::TEAMS_WEBHOOK_URL.key, "https://b"),
        (setting::SLACK_WEBHOOK_URL.key, "https://c"),
        (setting::DISCORD_WEBHOOK_URL.key, "https://d"),
        (setting::MAIL_RECIPIENTS.key, "soc@example.com"),
    ]);
    let configured: Vec<ChannelKind> = ChannelKind::ALL
        .iter()
        .copied()
        .filter(|k| all.is_configured(*k))
        .collect();
    // Mail needs the relay as well as recipients: Java's "both halves, because either alone sends nothing".
    assert_eq!(configured, DELIVERED[..4]);
    let relayed = all.clone().with_mail_relay(MailRelay::Configured);
    assert!(relayed.is_configured(ChannelKind::Mail));
    // Recipients `String.trim`med, the empty ones dropped: commas alone are no recipient.
    let no_one =
        settings(&[(setting::MAIL_RECIPIENTS.key, " , ,")]).with_mail_relay(MailRelay::Configured);
    assert!(!no_one.is_configured(ChannelKind::Mail));
    assert_eq!(
        settings(&[(setting::MAIL_RECIPIENTS.key, " a@x.org ,,b@y.org")]).mail_recipients(),
        vec!["a@x.org".to_owned(), "b@y.org".to_owned()]
    );

    let teams_off = settings(&[
        (setting::TEAMS_WEBHOOK_URL.key, "https://b"),
        (setting::TEAMS_ENABLED.key, "false"),
    ]);
    assert!(!teams_off.is_configured(ChannelKind::Teams));
    // `isBlank`, not `isEmpty`: an em space left by `String.trim` is no destination.
    assert!(
        !settings(&[(setting::SLACK_WEBHOOK_URL.key, "\u{2003}")])
            .is_configured(ChannelKind::Slack)
    );
}

fn listeners(switched_on: &[ChannelKind], teams: Vec<i64>) -> Listeners {
    Listeners {
        settings: settings(&[
            (setting::WEBHOOK_URL.key, "https://a"),
            (setting::SLACK_WEBHOOK_URL.key, "https://c"),
        ]),
        switched_on: switched_on.iter().copied().collect(),
        any_team_channel: !teams.is_empty(),
        teams,
        target_name: "org/project".into(),
    }
}

fn delta(issues: Vec<NotifiableIssue>) -> ScanDelta {
    ScanDelta {
        scan_id: 9,
        new_issues: issues,
        reopened_issues: vec![],
        resolved: 0,
    }
}

fn routed(listeners: &Listeners, delta: &ScanDelta) -> Vec<(&'static str, Option<i64>)> {
    listeners
        .route(delta)
        .unwrap()
        .iter()
        .map(|a| (a.message.message_type(), a.team_id))
        .collect()
}

#[test]
fn one_row_per_listening_channel_and_one_webhook_copy_per_owning_team() {
    let critical = delta(vec![issue(
        1,
        FindingType::Vulnerability,
        Severity::Critical,
        false,
    )]);
    assert_eq!(
        routed(&listeners(ChannelKind::ALL, vec![4, 7]), &critical),
        [
            ("scan_delta", None),
            ("scan_delta_slack", None),
            ("scan_delta", Some(4)),
            ("scan_delta", Some(7))
        ]
    );
}

#[test]
fn a_channel_switched_off_is_queued_nothing_and_the_webhook_switch_holds_the_teams_copies() {
    let critical = delta(vec![issue(
        1,
        FindingType::Vulnerability,
        Severity::Critical,
        false,
    )]);
    assert_eq!(
        routed(&listeners(&[ChannelKind::Webhook], vec![4]), &critical),
        [("scan_delta", None), ("scan_delta", Some(4))]
    );
    assert_eq!(
        routed(&listeners(&[ChannelKind::Slack], vec![4]), &critical),
        [("scan_delta_slack", None)]
    );
    assert!(routed(&listeners(&[], vec![4]), &critical).is_empty());
}

#[test]
fn a_teams_copy_goes_out_without_a_global_webhook() {
    let mut only_teams = listeners(ChannelKind::ALL, vec![4]);
    only_teams.settings.webhook_url.clear();
    only_teams.settings.slack_url.clear();
    let critical = delta(vec![issue(
        1,
        FindingType::Vulnerability,
        Severity::Critical,
        false,
    )]);
    assert_eq!(routed(&only_teams, &critical), [("scan_delta", Some(4))]);
}

#[test]
fn nothing_notable_queues_nothing() {
    let low = delta(vec![issue(
        1,
        FindingType::Vulnerability,
        Severity::Low,
        false,
    )]);
    assert!(routed(&listeners(ChannelKind::ALL, vec![4]), &low).is_empty());
}

#[test]
fn every_row_carries_the_same_payload_message_id_left_to_the_outbox() {
    let critical = delta(vec![issue(
        1,
        FindingType::Vulnerability,
        Severity::Critical,
        false,
    )]);
    let routed = listeners(ChannelKind::ALL, vec![4])
        .route(&critical)
        .unwrap();
    let stamped = routed[0].message.stamped("m-1");
    assert!(stamped.starts_with(
        r#"{"text":"Vectispire — org/project: 1 new issue(s)","target":"org/project","scan_id":9,"#
    ));
    assert!(stamped.ends_with(r#""truncated":0,"message_id":"m-1"}"#));
    assert!(routed.iter().all(|a| a.message.stamped("m-1") == stamped));
}
