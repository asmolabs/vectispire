//! Notification channels (Discord, Slack, Microsoft Teams, signed generic webhook) tested **without any
//! account or Internet access**: every formatter's JSON is validated against the receiving platform's official
//! schema and size limits, and delivered over real `127.0.0.1` TCP sockets through [`OutboundPost`] — checking
//! headers, HMAC signatures, error propagation (`429`/`500`) and redirect refusal (`302`).

#![expect(clippy::expect_used)]

mod common;

use common::{Answer, FakeServer};
use serde_json::{Value, json};
use std::sync::Arc;
use vectispire_domain::notifications::{
    Detail, Payload, discord_embed, jackson_json, signature, slack_blocks, teams_card,
};
use vectispire_domain::outbound::{Guard, Policy, ResolveWith};
use vectispire_kernel::instant::Instant;
use vectispire_server::outbound::SharedResolver;
use vectispire_server::pinned::OutboundPost;
use vectispire_server::send::{JsonPost, JsonRequest};

fn now() -> Instant {
    Instant::utc(2026, 12, 29, 12, 0, 0).expect("instant")
}

fn sample_payload(count: usize, truncated: i32) -> Payload {
    let issues = (0..count)
        .map(|i| Detail {
            id: i64::try_from(i + 1).expect("id"),
            identifier: Some(format!("CVE-2026-{i:04}")),
            kind: Some("vulnerability".to_owned()),
            severity: Some(
                match i % 3 {
                    0 => "critical",
                    1 => "high",
                    _ => "medium",
                }
                .to_owned(),
            ),
            kev: i == 0,
            epss_score: Some(0.42),
            package_name: Some("openssl".to_owned()),
            file_path: Some("Cargo.lock".to_owned()),
            fix_versions: Some("3.5.0".to_owned()),
            link: None,
        })
        .collect();
    Payload {
        text: "Vectispire — demo/api: 2 critical/high issue(s), @everyone <script>".to_owned(),
        target: "demo/api".to_owned(),
        scan_id: 99,
        new_count: i32::try_from(count).expect("count"),
        reopened_count: 1,
        resolved_count: 3,
        kev_count: 1,
        min_severity: "high".to_owned(),
        issues,
        truncated,
        message_id: Some("msg-99".to_owned()),
    }
}

fn local_sender() -> OutboundPost {
    let resolver: SharedResolver = Arc::new(ResolveWith(|_: &str| {
        vec![std::net::Ipv4Addr::LOCALHOST.into()]
    }));
    OutboundPost::new(Arc::new(Guard::new(resolver, Vec::new())))
}

/// Validates a Discord webhook payload against Discord's documented embed limits and mention safety.
fn assert_valid_discord(doc: &Value) {
    assert_eq!(
        doc.pointer("/allowed_mentions/parse"),
        Some(&json!([])),
        "Discord payloads must forbid @everyone/@here/role mentions: {doc}"
    );
    let embeds = doc["embeds"].as_array().expect("embeds array");
    assert!(
        (1..=10).contains(&embeds.len()),
        "Discord allows 1..=10 embeds"
    );
    let mut total_chars = 0_usize;
    for embed in embeds {
        if let Some(title) = embed.get("title").and_then(Value::as_str) {
            assert!(
                title.chars().count() <= 256,
                "Discord title > 256 chars: {title}"
            );
            total_chars += title.chars().count();
        }
        if let Some(desc) = embed.get("description").and_then(Value::as_str) {
            assert!(
                desc.chars().count() <= 4096,
                "Discord description > 4096 chars"
            );
            total_chars += desc.chars().count();
        }
        if let Some(footer) = embed.pointer("/footer/text").and_then(Value::as_str) {
            assert!(
                footer.chars().count() <= 2048,
                "Discord footer > 2048 chars"
            );
            total_chars += footer.chars().count();
        }
        let color = embed["color"].as_u64().expect("color integer");
        assert!(
            color <= 0xFF_FFFF,
            "Discord color out of 24-bit RGB range: {color}"
        );
        let ts = embed["timestamp"].as_str().expect("ISO-8601 timestamp");
        assert!(ts.ends_with('Z'), "timestamp must be UTC ISO-8601: {ts}");
        let fields = embed["fields"].as_array().expect("fields array");
        assert!(fields.len() <= 25, "Discord allows at most 25 fields");
        for f in fields {
            let name = f["name"].as_str().expect("field name");
            let value = f["value"].as_str().expect("field value");
            assert!(
                !name.is_empty() && name.chars().count() <= 256,
                "field name len: {name}"
            );
            assert!(
                !value.is_empty() && value.chars().count() <= 1024,
                "field value > 1024 chars"
            );
            total_chars += name.chars().count() + value.chars().count();
        }
    }
    assert!(
        total_chars <= 6000,
        "Discord total embed text > 6000 chars: {total_chars}"
    );
}

/// Validates a Slack incoming webhook payload against Block Kit limits.
fn assert_valid_slack(doc: &Value) {
    let fallback = doc["text"].as_str().expect("fallback text");
    assert!(
        !fallback.is_empty(),
        "Slack fallback text must be non-empty"
    );
    let blocks = doc["blocks"].as_array().expect("blocks array");
    assert!(
        (1..=50).contains(&blocks.len()),
        "Slack allows 1..=50 blocks"
    );
    let allowed = ["header", "section", "divider", "context", "actions"];
    for block in blocks {
        let kind = block["type"].as_str().expect("block type");
        assert!(
            allowed.contains(&kind),
            "unexpected Slack block type: {kind}"
        );
        match kind {
            "header" => {
                assert_eq!(block["text"]["type"].as_str(), Some("plain_text"));
                let text = block["text"]["text"].as_str().expect("header text");
                assert!(
                    !text.is_empty() && text.chars().count() <= 150,
                    "header > 150 chars"
                );
            }
            "section" => {
                if let Some(text) = block.pointer("/text/text").and_then(Value::as_str) {
                    assert!(
                        !text.is_empty() && text.chars().count() <= 3000,
                        "section > 3000 chars"
                    );
                }
                if let Some(fields) = block.get("fields").and_then(Value::as_array) {
                    assert!(fields.len() <= 10, "Slack section allows <= 10 fields");
                    for f in fields {
                        let text = f["text"].as_str().expect("field text");
                        assert!(text.chars().count() <= 2000, "Slack field > 2000 chars");
                    }
                }
            }
            "actions" => {
                let elements = block["elements"].as_array().expect("actions elements");
                assert!(!elements.is_empty() && elements.len() <= 25);
                for el in elements {
                    if el["type"].as_str() == Some("button")
                        && let Some(url) = el.get("url").and_then(Value::as_str)
                    {
                        assert!(
                            url.starts_with("https://") || url.starts_with("http://"),
                            "button url must be http(s): {url}"
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// Validates a Microsoft Teams Power Automate Adaptive Card envelope and size ceiling.
fn assert_valid_teams(doc: &Value) {
    assert_eq!(doc["type"].as_str(), Some("message"));
    let encoded_len = serde_json::to_string(doc).expect("json").len();
    assert!(
        encoded_len <= 28 * 1024,
        "Teams webhook payload exceeds 28 KB ceiling: {encoded_len} bytes"
    );
    let attachments = doc["attachments"].as_array().expect("attachments array");
    assert_eq!(attachments.len(), 1);
    let att = &attachments[0];
    assert_eq!(
        att["contentType"].as_str(),
        Some("application/vnd.microsoft.card.adaptive")
    );
    assert!(
        att.get("contentUrl").is_some(),
        "Teams requires contentUrl key"
    );
    let card = &att["content"];
    assert_eq!(card["type"].as_str(), Some("AdaptiveCard"));
    assert_eq!(card["version"].as_str(), Some("1.4"));
    let body = card["body"].as_array().expect("card body");
    assert!(!body.is_empty());
    let valid_colors = [
        "default",
        "dark",
        "light",
        "accent",
        "good",
        "warning",
        "attention",
    ];
    for el in body {
        match el["type"].as_str() {
            Some("TextBlock") => {
                assert!(el["text"].as_str().is_some_and(|t| !t.is_empty()));
                if let Some(color) = el.get("color").and_then(Value::as_str) {
                    assert!(
                        valid_colors.contains(&color),
                        "invalid Adaptive Card color: {color}"
                    );
                }
            }
            Some("FactSet") => {
                let facts = el["facts"].as_array().expect("facts");
                assert!(!facts.is_empty());
                for f in facts {
                    assert!(f["title"].as_str().is_some());
                    assert!(f["value"].as_str().is_some());
                }
            }
            other => {
                assert!(
                    matches!(other, Some("TextBlock" | "FactSet")),
                    "unexpected Adaptive Card element: {other:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn discord_slack_teams_and_signed_webhook_pass_schema_and_wire_checks() {
    let receiver = FakeServer::start(|seen| match seen.target.as_str() {
        "/discord" | "/slack" | "/teams" | "/webhook" => Answer::json(200, json!({"ok": true})),
        "/rate-limited" => Answer::json(429, json!({"error": "too many requests"})),
        "/server-error" => Answer::json(500, json!({"error": "boom"})),
        "/redirect" => {
            Answer::json(302, json!({})).with_header("Location", "http://127.0.0.1:1/steal")
        }
        _ => Answer::json(404, json!({})),
    })
    .await;

    let sender = local_sender();
    let public = Some("https://vectispire.example.org");
    // Typical delta: 10 issues (Vectispire's capped notification summary) + truncated remainder.
    let payload = sample_payload(10, 42);
    let secret = "wire-test-hmac-secret";

    let discord_body =
        serde_json::to_string(&discord_embed(&payload, public, now())).expect("discord");
    let slack_body = serde_json::to_string(&slack_blocks(&payload, public)).expect("slack");
    let teams_body = serde_json::to_string(&teams_card(&payload, public)).expect("teams");
    let webhook_body = jackson_json(&serde_json::to_value(&payload).expect("value"));
    let webhook_headers = signature::headers(secret, now(), &webhook_body);

    for (path, label, body, headers) in [
        ("/discord", "Discord webhook", &discord_body, &[][..]),
        ("/slack", "Slack webhook", &slack_body, &[][..]),
        ("/teams", "Teams webhook", &teams_body, &[][..]),
        (
            "/webhook",
            "Notification webhook",
            &webhook_body,
            webhook_headers.as_slice(),
        ),
    ] {
        sender
            .post_json(JsonRequest {
                url: &format!("{}{path}", receiver.origin()),
                body,
                policy: Policy::InternalAllowed,
                label,
                headers,
            })
            .await
            .expect("local receiver accepts notification");
    }

    let requests = receiver.requests();
    assert_eq!(requests.len(), 4, "{requests:?}");
    for req in &requests {
        assert_eq!(req.method, "POST");
        assert!(
            req.header("content-type")
                .is_some_and(|ct| ct.starts_with("application/json")),
            "missing JSON content-type on {}: {:?}",
            req.target,
            req.headers
        );
    }

    let body_for = |target: &str| -> Value {
        let raw = &requests
            .iter()
            .find(|r| r.target == target)
            .expect("recorded request")
            .body;
        serde_json::from_str(raw).expect("valid JSON body")
    };

    assert_valid_discord(&body_for("/discord"));
    assert_valid_slack(&body_for("/slack"));
    assert_valid_teams(&body_for("/teams"));

    let webhook_req = requests
        .iter()
        .find(|r| r.target == "/webhook")
        .expect("webhook");
    let ts = webhook_req
        .header("x-vectispire-timestamp")
        .expect("timestamp header");
    let sig = webhook_req
        .header("x-vectispire-signature")
        .expect("signature header");
    assert_eq!(
        sig,
        format!("sha256={}", signature::hex(secret, ts, &webhook_req.body))
    );
    let webhook_json: Value = serde_json::from_str(&webhook_req.body).expect("webhook json");
    assert_eq!(webhook_json["new_count"], 10);
    assert_eq!(webhook_json["kev_count"], 1);
    assert_eq!(webhook_json["truncated"], 42);

    // Failures and redirects are surfaced as errors and never silently followed or swallowed.
    for path in ["/rate-limited", "/server-error", "/redirect"] {
        let result = sender
            .post_json(JsonRequest {
                url: &format!("{}{path}", receiver.origin()),
                body: &webhook_body,
                policy: Policy::InternalAllowed,
                label: "Notification webhook",
                headers: &webhook_headers,
            })
            .await;
        assert!(
            result.is_err(),
            "{path} must return an error, got {result:?}"
        );
    }
}

#[test]
fn oversized_findings_stay_within_discord_slack_and_teams_platform_limits() {
    let long_pkg = "org.example.very.long.namespace/subpackage-component-".repeat(4);
    let long_fix = "2026.12.29-security-patch-release-".repeat(4);
    let long_path = "services/backend/internal/modules/authentication/".repeat(4);
    let issues: Vec<Detail> = (0..10)
        .map(|i| Detail {
            id: i64::from(i + 1),
            identifier: Some(format!("GHSA-aaaa-bbbb-cccc-{i:04}-long-identifier")),
            kind: Some("vulnerability".to_owned()),
            severity: Some("critical".to_owned()),
            kev: true,
            epss_score: Some(0.95),
            package_name: Some(long_pkg.clone()),
            file_path: Some(long_path.clone()),
            fix_versions: Some(long_fix.clone()),
            link: None,
        })
        .collect();
    let payload = Payload {
        text: format!(
            "Vectispire — {}: 10 critical issue(s)",
            "long-target-".repeat(30)
        ),
        target: "long-target-".repeat(30),
        scan_id: 1234,
        new_count: 10,
        reopened_count: 0,
        resolved_count: 0,
        kev_count: 10,
        min_severity: "high".to_owned(),
        issues,
        truncated: 500,
        message_id: Some("msg-oversized".to_owned()),
    };
    let public = Some("https://vectispire.example.org");

    assert_valid_discord(&discord_embed(&payload, public, now()));
    assert_valid_slack(&slack_blocks(&payload, public));
    assert_valid_teams(&teams_card(&payload, public));
}
