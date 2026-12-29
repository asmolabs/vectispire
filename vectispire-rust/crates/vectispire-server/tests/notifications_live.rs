//! Live delivery of Discord, Slack, Microsoft Teams and generic signed webhook notifications through the real
//! [`OutboundPost`] sender (`scripts/test-notifications.sh`).
//!
//! Set one or more of:
//! - `VECTISPIRE_TEST_DISCORD_WEBHOOK_URL`
//! - `VECTISPIRE_TEST_SLACK_WEBHOOK_URL`
//! - `VECTISPIRE_TEST_TEAMS_WEBHOOK_URL`
//! - `VECTISPIRE_TEST_WEBHOOK_URL` (optional HMAC secret in `VECTISPIRE_TEST_WEBHOOK_SECRET`, optional
//!   `VECTISPIRE_TEST_WEBHOOK_ALLOW_PRIVATE=true` for a local receiver)
//!
//! Fails immediately when none is set: a suite that skips itself reports green having checked nothing.

#![expect(clippy::expect_used)]

use std::sync::Arc;
use vectispire_domain::notifications::{
    Detail, Payload, discord_embed, jackson_json, signature, slack_blocks, teams_card,
};
use vectispire_domain::outbound::{Guard, Policy};
use vectispire_kernel::instant::Instant;
use vectispire_server::outbound::{SharedResolver, SystemResolver};
use vectispire_server::pinned::OutboundPost;
use vectispire_server::send::{JsonPost, JsonRequest};

fn sample_payload(run: &str) -> Payload {
    Payload {
        text: format!("Vectispire integration test ({run}): 1 critical, 1 high"),
        target: format!("demo/api-{run}"),
        scan_id: 42,
        new_count: 2,
        reopened_count: 0,
        resolved_count: 0,
        kev_count: 1,
        min_severity: "high".to_owned(),
        issues: vec![
            Detail {
                id: 1,
                identifier: Some(format!("CVE-2026-{run}-crit")),
                kind: Some("vulnerability".to_owned()),
                severity: Some("critical".to_owned()),
                kev: true,
                epss_score: Some(0.82),
                package_name: Some("openssl".to_owned()),
                file_path: None,
                fix_versions: None,
                link: None,
            },
            Detail {
                id: 2,
                identifier: Some(format!("CVE-2026-{run}-high")),
                kind: Some("vulnerability".to_owned()),
                severity: Some("high".to_owned()),
                kev: false,
                epss_score: Some(0.14),
                package_name: Some("serde_json".to_owned()),
                file_path: None,
                fix_versions: None,
                link: None,
            },
        ],
        truncated: 0,
        message_id: Some(format!("live-test-{run}")),
    }
}

fn now() -> Instant {
    Instant::from_unix_millis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis()
            .try_into()
            .expect("millis fit in i64"),
    )
    .expect("valid instant")
}

#[tokio::test]
async fn configured_notification_channels_accept_vectispire_payloads() {
    let discord = std::env::var("VECTISPIRE_TEST_DISCORD_WEBHOOK_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let slack = std::env::var("VECTISPIRE_TEST_SLACK_WEBHOOK_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let teams = std::env::var("VECTISPIRE_TEST_TEAMS_WEBHOOK_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let webhook = std::env::var("VECTISPIRE_TEST_WEBHOOK_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());

    assert!(
        discord.is_some() || slack.is_some() || teams.is_some() || webhook.is_some(),
        "no webhook URL configured: set at least one of VECTISPIRE_TEST_{{DISCORD,SLACK,TEAMS,WEBHOOK}}_WEBHOOK_URL"
    );

    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let payload = sample_payload(run);
    let public_url = std::env::var("VECTISPIRE_TEST_PUBLIC_URL").ok();
    let allow_private = std::env::var("VECTISPIRE_TEST_WEBHOOK_ALLOW_PRIVATE").ok();
    let webhook_policy = if allow_private.as_deref() == Some("true") {
        Policy::InternalAllowed
    } else {
        Policy::PublicOnly
    };
    let resolver: SharedResolver = Arc::new(SystemResolver);
    let guard = Arc::new(Guard::new(resolver, Vec::new()));
    let sender = OutboundPost::new(guard);
    let at = now();

    if let Some(url) = discord {
        let body = serde_json::to_string(&discord_embed(&payload, public_url.as_deref(), at))
            .expect("discord embed JSON");
        sender
            .post_json(JsonRequest {
                url: &url,
                body: &body,
                policy: Policy::PublicOnly,
                label: "Discord webhook",
                headers: &[],
            })
            .await
            .expect("Discord webhook should accept embed");
    }

    if let Some(url) = slack {
        let body = serde_json::to_string(&slack_blocks(&payload, public_url.as_deref()))
            .expect("slack blocks JSON");
        sender
            .post_json(JsonRequest {
                url: &url,
                body: &body,
                policy: Policy::PublicOnly,
                label: "Slack webhook",
                headers: &[],
            })
            .await
            .expect("Slack webhook should accept blocks");
    }

    if let Some(url) = teams {
        let body = serde_json::to_string(&teams_card(&payload, public_url.as_deref()))
            .expect("teams card JSON");
        sender
            .post_json(JsonRequest {
                url: &url,
                body: &body,
                policy: Policy::PublicOnly,
                label: "Teams webhook",
                headers: &[],
            })
            .await
            .expect("Teams webhook should accept adaptive card");
    }

    if let Some(url) = webhook {
        let value = serde_json::to_value(&payload).expect("webhook payload value");
        let body = jackson_json(&value);
        let headers = match std::env::var("VECTISPIRE_TEST_WEBHOOK_SECRET") {
            Ok(secret) if !secret.is_empty() => signature::headers(&secret, at, &body),
            _ => Vec::new(),
        };
        sender
            .post_json(JsonRequest {
                url: &url,
                body: &body,
                policy: webhook_policy,
                label: "Notification webhook",
                headers: &headers,
            })
            .await
            .expect("Generic webhook should accept payload");
    }
}
