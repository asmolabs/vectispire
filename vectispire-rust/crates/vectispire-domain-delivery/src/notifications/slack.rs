//! A scan's delta as Slack Block Kit — Java's `SlackBlockKit`.

use super::chat_text::{slack_text, truncate_slack_chars};
use super::{Payload, issues_link};
use serde_json::{Value, json};

/// The body posted to a Slack incoming webhook. Every value the message did not write itself goes through
/// [`slack_text`]; the fallback `text` is read as `mrkdwn` too.
#[must_use]
pub fn blocks(payload: &Payload, public_url: Option<&str>) -> Value {
    let mut blocks = vec![
        json!({
            "type": "header",
            "text": {"type": "plain_text", "text": "🛡️ Vectispire Security Alert", "emoji": true},
        }),
        json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": truncate_slack_chars(
                    &format!(
                        "*Target:* `{}` (Scan #{})\n*{}*",
                        slack_text(&payload.target),
                        payload.scan_id,
                        slack_text(&payload.text)
                    ),
                    3000,
                ),
            },
        }),
    ];

    let mut fields = vec![
        field(format!("*New:* {}", payload.new_count)),
        field(format!("*Reopened:* {}", payload.reopened_count)),
        field(format!("*Resolved:* {}", payload.resolved_count)),
    ];
    if payload.kev_count > 0 {
        fields.push(field(format!("*🚨 CISA KEV:* {}", payload.kev_count)));
    }
    blocks.push(json!({"type": "section", "fields": fields}));
    blocks.push(json!({"type": "divider"}));

    let mut issues = String::from("*Vulnerabilities & Findings:*\n");
    for issue in &payload.issues {
        let emoji = match issue.severity.as_deref().map(str::to_lowercase).as_deref() {
            Some("critical") => "🔴",
            Some("high") => "🟠",
            Some("medium") => "🟡",
            _ => "⚪",
        };
        // Java's `%s` of a null: an issue with neither an identifier nor a type reads "null".
        let named = issue.identifier.as_deref().or(issue.kind.as_deref());
        let name = named.map_or_else(|| "null".to_owned(), slack_text);
        let package = issue
            .package_name
            .as_deref()
            .map(|package| format!(" in `{}`", slack_text(package)))
            .unwrap_or_default();
        let fix = issue
            .fix_versions
            .as_deref()
            .map(|fix| format!(" (fix: {})", slack_text(fix)))
            .unwrap_or_default();
        let kev = if issue.kev { " `[CISA KEV]`" } else { "" };
        issues.push_str(&format!("{emoji} *{name}*{package}{fix}{kev}\n"));
    }
    if payload.truncated > 0 {
        issues.push_str(&format!("_...and {} more findings_\n", payload.truncated));
    }
    blocks.push(json!({"type": "section", "text": {"type": "mrkdwn", "text": truncate_slack_chars(&issues, 3000)}}));

    if let Some(link) = issues_link(public_url) {
        blocks.push(json!({
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": {"type": "plain_text", "text": "View in Vectispire", "emoji": true},
                "url": link,
                "style": "primary",
            }],
        }));
    }

    json!({"text": truncate_slack_chars(&slack_text(&payload.text), 3000), "blocks": blocks})
}

fn field(text: String) -> Value {
    json!({"type": "mrkdwn", "text": text})
}
