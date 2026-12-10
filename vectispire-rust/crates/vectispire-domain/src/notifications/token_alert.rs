//! A token's change of state as each channel takes it — Java's `TokenAlertMessages`: the generic webhook's
//! JSON, Slack's blocks, a Teams card, a Discord embed (the mail is [`super::mail::token_alert`]).
//!
//! **Not the scan delta's shapes**: a token has no target, scan number or counts, and bent into a
//! [`super::Payload`] it would be a message with `scan_id: 0` a receiver's rules read as a scan. The generic
//! webhook carries `event: "token_state_changed"` instead, which a scan delta never has.
//!
//! **The connection's name is an administrator's text**, markup in Slack's `mrkdwn`, Discord's markdown or an
//! Adaptive Card: every rendering goes through the chats' escapes, as a scan delta's values do.
//!
//! **Queued once per channel** (`token_alert`, Java's `TokenAlertDelivery.TYPE`), the channel named in the
//! payload ([`Queued`]) — one row per destination, so one channel down is retried on its own.

use super::chat_text::{discord_text, slack_text, teams_text};
use super::mail::public_base;
use super::{ChannelKind, NotificationSettings};
use crate::tickets::token::{Notice, TokenAlert, one_line};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vectispire_kernel::instant::Instant;

/// The outbox `message_type` a token's alert to one channel is queued under. Stored on every row: it does
/// not move.
pub const TYPE: &str = "token_alert";

/// Told apart from a scan delta by this field, which a scan delta never carries.
pub const EVENT: &str = "token_state_changed";

/// Past this many UTF-16 units Slack refuses a header — and the whole message with it.
const SLACK_HEADER: usize = 150;

/// What is queued: the channel's key (`webhook`, `slack`, `teams`, `discord`, `mail`) and the alert —
/// `TokenAlertDelivery.Queued`, as Jackson writes the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    pub channel: String,
    pub alert: TokenAlert,
}

/// The channels a token's alert is queued for — `TokenAlerts.changed`: **the global ones alone**, configured
/// and switched on, in the order Java's channels list them; a team's own webhook is not one — a token is the
/// installation's, not a team's.
#[must_use]
pub fn channels(
    settings: &NotificationSettings,
    switched_on: impl Fn(ChannelKind) -> bool,
) -> Vec<ChannelKind> {
    [
        ChannelKind::Webhook,
        ChannelKind::Teams,
        ChannelKind::Slack,
        ChannelKind::Discord,
        ChannelKind::Mail,
    ]
    .into_iter()
    .filter(|kind| settings.is_configured(*kind) && switched_on(*kind))
    .collect()
}

/// The interface's page where the token is replaced; `None` when the deployment does not know its address.
#[must_use]
pub fn link(alert: &TokenAlert, public_url: Option<&str>) -> Option<String> {
    public_base(public_url).map(|base| format!("{base}{}", alert.credential.screen()))
}

fn instant(value: Option<Instant>) -> Value {
    value.map_or(Value::Null, |at| json!(at.java_string()))
}

/// `TokenAlertMessages.webhook`: the sentence first as `text`, so a chat receiver reading only that field shows
/// something readable, then the facts a receiver's rules can test.
#[must_use]
pub fn webhook(alert: &TokenAlert, message_id: &str) -> Value {
    json!({
        "text": alert.sentence(),
        "event": EVENT,
        "credential": alert.credential.wire_name(),
        "name": one_line(&alert.name),
        "reference": alert.reference,
        "state": alert.notice.wire_name(),
        "previous_state": alert.previous.wire_name(),
        "signature_id": alert.signal().signature_id(),
        "expires_at": instant(alert.expires_at),
        "refused_status": alert.refused_status,
        "refused_since": instant(alert.refused_since),
        "observed_at": alert.observed_at.java_string(),
        "message_id": message_id,
    })
}

/// `TokenAlertMessages.slack`: the header without the connection's name — a `plain_text` object has no escape
/// of its own — and within Slack's 150 characters.
#[must_use]
pub fn slack(alert: &TokenAlert, public_url: Option<&str>) -> Value {
    let headline = alert.anonymous_headline();
    let header = if headline.encode_utf16().count() <= SLACK_HEADER {
        headline
    } else {
        format!(
            "{}…",
            vectispire_kernel::text::truncate_utf16(&headline, SLACK_HEADER - 1)
        )
    };
    let mut blocks = vec![
        json!({"type": "header", "text": {"type": "plain_text", "text": header, "emoji": true}}),
        json!({"type": "section", "text": {"type": "mrkdwn", "text": slack_text(&alert.sentence())}}),
    ];
    if let Some(url) = link(alert, public_url) {
        blocks.push(json!({
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": {"type": "plain_text", "text": "Open in Vectispire", "emoji": true},
                "url": url,
            }],
        }));
    }
    json!({"text": slack_text(&alert.sentence()), "blocks": blocks})
}

fn colour(notice: Notice) -> (&'static str, u32) {
    match notice {
        Notice::Expired | Notice::Refused => ("attention", 0x00DC_2626),
        Notice::ExpiresSoon => ("warning", 0x00D9_7706),
        Notice::None => ("good", 0x0005_9669),
    }
}

/// `TokenAlertMessages.teams`: an Adaptive Card in the workflow's attachment envelope.
#[must_use]
pub fn teams(alert: &TokenAlert, public_url: Option<&str>) -> Value {
    let text = |value: String, weight: &str, size: &str, colour: &str| {
        json!({
            "type": "TextBlock",
            "text": value,
            "weight": weight,
            "size": size,
            "color": colour,
            "wrap": true,
        })
    };
    let mut card = serde_json::Map::new();
    card.insert("type".to_owned(), json!("AdaptiveCard"));
    card.insert(
        "$schema".to_owned(),
        json!("http://adaptivecards.io/schemas/adaptive-card.json"),
    );
    card.insert("version".to_owned(), json!("1.4"));
    card.insert(
        "body".to_owned(),
        json!([
            text(
                teams_text(&alert.headline()),
                "bolder",
                "medium",
                colour(alert.notice).0
            ),
            text(
                teams_text(&alert.sentence()),
                "default",
                "default",
                "default"
            ),
        ]),
    );
    if let Some(url) = link(alert, public_url) {
        card.insert(
            "actions".to_owned(),
            json!([{"type": "Action.OpenUrl", "title": "Open in Vectispire", "url": url}]),
        );
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": "",
            "content": Value::Object(card),
        }],
    })
}

/// `TokenAlertMessages.discord`: nothing it says may ping anybody, whatever a connection's name spelled.
#[must_use]
pub fn discord(alert: &TokenAlert, public_url: Option<&str>) -> Value {
    let mut embed = serde_json::Map::new();
    embed.insert("title".to_owned(), json!(discord_text(&alert.headline())));
    embed.insert(
        "description".to_owned(),
        json!(discord_text(&alert.sentence())),
    );
    embed.insert("color".to_owned(), json!(colour(alert.notice).1));
    embed.insert(
        "timestamp".to_owned(),
        json!(alert.observed_at.java_string()),
    );
    if let Some(url) = link(alert, public_url) {
        embed.insert("url".to_owned(), json!(url));
    }
    embed.insert(
        "footer".to_owned(),
        json!({"text": "Vectispire DevSecOps Platform"}),
    );
    json!({
        "username": "Vectispire Security",
        "embeds": [Value::Object(embed)],
        "allowed_mentions": {"parse": []},
    })
}
