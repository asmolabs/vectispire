//! The notification centre — each channel's state, and the connectivity test a security lead sends
//! (Java's `NotificationTestService`).
//!
//! **Delivered or not, and nothing of why.** The answer to a test quoted the sender's own words — a refused
//! connection, a 404, the guard's sentence naming the internal address a name resolved to — so pointing a
//! channel at host after host made the button a scanner of the internal network. The cause goes to the
//! server log.
//!
//! **A screen's routes**: camelCase; a channel is named by its kind (`webhook`, `teams`, `slack`, `discord`,
//! `mail`) or its outbox type, and an unknown one is a 404 where Java answered 200 with `success: false`.
//! Mail is listed and never configured: this control plane has no SMTP relay.

use crate::notification_channel::ChannelKind;
use crate::notifications::{Detail, NotificationSettings, Payload};
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;

/// The events a channel announces, as the screen lists them.
pub const SUPPORTED_EVENTS: [&str; 4] = [
    "GATE_FAILED",
    "CRITICAL_KEV_DETECTED",
    "FOUR_EYES_APPROVAL_REQUIRED",
    "WEEKLY_POSTURE_REPORT",
];

/// The sentence a failed test answers.
pub const NOT_DELIVERED: &str = "The test message was not delivered: the destination is refused by the outbound \
                                 policy, could not be reached, or did not accept it. The cause is in the server log.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChannelStatus {
    pub kind: ChannelKind,
    pub name: String,
    /// Masked: the start and the end of a URL, never the token in between.
    pub destination: String,
    pub configured: bool,
    pub supported_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(rename = "NotificationTestResult"))]
pub struct TestResult {
    pub kind: ChannelKind,
    pub success: bool,
    pub message: String,
    pub tested_at: Instant,
}

/// The channel a test names: its kind or its outbox type, case aside.
#[must_use]
pub fn channel_named(name: &str) -> Option<ChannelKind> {
    let lower = name.to_lowercase();
    ChannelKind::from_wire(&lower).or_else(|| ChannelKind::by_outbox_type(&lower))
}

const fn display_name(kind: ChannelKind) -> &'static str {
    match kind {
        ChannelKind::Webhook => "Generic webhook / SIEM",
        ChannelKind::Teams => "Microsoft Teams (Adaptive Cards)",
        ChannelKind::Slack => "Slack (Block Kit)",
        ChannelKind::Discord => "Discord (Rich Embeds)",
        ChannelKind::Mail => "Email / SMTP",
    }
}

/// `maskDestination`: an address list as it is, a short URL as `***`, a long one cut to its ends.
#[must_use]
pub fn mask(destination: &str) -> String {
    if vectispire_kernel::text::java_strip(destination).is_empty() {
        return String::new();
    }
    if destination.contains('@') {
        return destination.to_owned();
    }
    let chars: Vec<char> = destination.chars().collect();
    if chars.len() <= 20 {
        return "***".to_owned();
    }
    let head: String = chars[..12].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{head}...{tail}")
}

/// Each channel the governor has switched on, with its masked destination.
#[must_use]
pub fn statuses(
    settings: &NotificationSettings,
    switched_on: impl Fn(ChannelKind) -> bool,
) -> Vec<ChannelStatus> {
    ChannelKind::ALL
        .iter()
        .copied()
        .filter(|kind| switched_on(*kind))
        .map(|kind| ChannelStatus {
            kind,
            name: display_name(kind).to_owned(),
            destination: mask(match kind {
                ChannelKind::Mail => &settings.mail_recipients,
                other => settings.url_of(other).unwrap_or_default(),
            }),
            configured: settings.is_configured(kind),
            supported_events: SUPPORTED_EVENTS.iter().map(|e| (*e).to_owned()).collect(),
        })
        .collect()
}

/// The test message: one critical, actively exploited finding of a scan that does not exist.
#[must_use]
pub fn test_payload(now: Instant) -> Payload {
    Payload {
        text: "🔔 Vectispire Connectivity Test — All systems operational".to_owned(),
        target: "test-target:main".to_owned(),
        scan_id: 999,
        new_count: 1,
        reopened_count: 0,
        resolved_count: 0,
        kev_count: 1,
        min_severity: "CRITICAL".to_owned(),
        issues: vec![Detail {
            id: 999,
            identifier: Some("CVE-2021-44228".to_owned()),
            kind: Some("sca".to_owned()),
            severity: Some("CRITICAL".to_owned()),
            kev: true,
            epss_score: Some(0.975),
            package_name: Some("org.apache.logging.log4j:log4j-core".to_owned()),
            file_path: Some("pom.xml".to_owned()),
            fix_versions: Some("2.17.1".to_owned()),
            link: None,
        }],
        truncated: 0,
        message_id: Some(format!("test-msg-{}", now.unix_millis())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_destination_is_masked_by_its_length() {
        assert_eq!(mask(""), "");
        assert_eq!(mask("a@b.c, d@e.f"), "a@b.c, d@e.f");
        assert_eq!(mask("https://x.io/h"), "***");
        assert_eq!(
            mask("https://hooks.slack.com/services/T000/B000/XXXXXXXX"),
            "https://hook...XXXXXXXX"
        );
    }

    #[test]
    fn a_channel_is_named_by_its_kind_or_its_outbox_type() {
        assert_eq!(channel_named("Slack"), Some(ChannelKind::Slack));
        assert_eq!(channel_named("scan_delta"), Some(ChannelKind::Webhook));
        assert_eq!(channel_named("pager"), None);
    }

    #[test]
    fn only_switched_on_channels_are_listed_and_mail_is_never_configured() {
        let settings = NotificationSettings::read(|key| match key {
            "notification_slack_url" => {
                Some("https://hooks.slack.com/services/T000/B000/XXXXXXXX".into())
            }
            "notification_mail_to" => Some("ops@example.org".into()),
            _ => None,
        });
        let listed = statuses(&settings, |kind| kind != ChannelKind::Discord);
        assert_eq!(listed.len(), 4);
        let slack = listed
            .iter()
            .find(|s| s.kind == ChannelKind::Slack)
            .expect("slack");
        assert!(slack.configured);
        let mail = listed
            .iter()
            .find(|s| s.kind == ChannelKind::Mail)
            .expect("mail");
        assert!(!mail.configured);
        assert_eq!(mail.destination, "ops@example.org");
    }
}
