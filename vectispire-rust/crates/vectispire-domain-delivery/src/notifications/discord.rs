//! A scan's delta as a Discord rich embed — Java's `DiscordEmbed`. Every value the message did not write
//! goes through [`discord_text`], and the payload allows no mention at all.

use super::chat_text::{discord_text, truncate_discord_chars};
use super::{Payload, issues_link};
use serde_json::{Value, json};
use vectispire_kernel::instant::Instant;

const RED: u32 = 0x00DC_2626;
const AMBER: u32 = 0x00D9_7706;
const GREEN: u32 = 0x0005_9669;

/// The body posted to a Discord webhook, stamped `at` by the sender's clock.
#[must_use]
pub fn embed(payload: &Payload, public_url: Option<&str>, at: Instant) -> Value {
    let critical = payload.issues.iter().any(|issue| {
        issue
            .severity
            .as_deref()
            .is_some_and(|severity| severity.eq_ignore_ascii_case("critical"))
    });
    let color = if payload.kev_count > 0 || critical {
        RED
    } else if payload.new_count > 0 || payload.reopened_count > 0 {
        AMBER
    } else {
        GREEN
    };

    let mut embed = serde_json::Map::new();
    embed.insert(
        "title".to_owned(),
        json!(truncate_discord_chars(
            &format!(
                "🛡️ Vectispire: {} (Scan #{})",
                discord_text(&payload.target),
                payload.scan_id
            ),
            256,
        )),
    );
    embed.insert(
        "description".to_owned(),
        json!(truncate_discord_chars(&discord_text(&payload.text), 4096)),
    );
    embed.insert("color".to_owned(), json!(color));
    embed.insert("timestamp".to_owned(), json!(at.java_string()));
    if let Some(link) = issues_link(public_url) {
        embed.insert("url".to_owned(), json!(link));
    }

    let mut fields = vec![
        field("New Issues", payload.new_count.to_string(), true),
        field("Reopened", payload.reopened_count.to_string(), true),
        field("Resolved", payload.resolved_count.to_string(), true),
    ];
    if payload.kev_count > 0 {
        fields.push(field(
            "🚨 CISA KEV Exploited",
            payload.kev_count.to_string(),
            true,
        ));
    }
    if !payload.issues.is_empty() {
        let mut lines = String::new();
        for issue in &payload.issues {
            // Java's `%s` of a null: "null".
            let named = issue.identifier.as_deref().or(issue.kind.as_deref());
            let name = named.map_or_else(|| "null".to_owned(), discord_text);
            let package = issue
                .package_name
                .as_deref()
                .map(|package| format!(" ({})", discord_text(package)))
                .unwrap_or_default();
            let fix = issue
                .fix_versions
                .as_deref()
                .map(|fix| format!(" → fix: {}", discord_text(fix)))
                .unwrap_or_default();
            let severity = issue
                .severity
                .as_deref()
                .map_or_else(|| "FINDING".to_owned(), |s| discord_text(&s.to_uppercase()));
            lines.push_str(&format!("• **[{severity}]** {name}{package}{fix}\n"));
        }
        if payload.truncated > 0 {
            lines.push_str(&format!("_...and {} more findings_\n", payload.truncated));
        }
        fields.push(field(
            "Top Findings",
            truncate_discord_chars(&lines, 1024),
            false,
        ));
    }
    embed.insert("fields".to_owned(), Value::Array(fields));
    embed.insert(
        "footer".to_owned(),
        json!({"text": "Vectispire DevSecOps Platform"}),
    );

    json!({
        "username": "Vectispire Security",
        "embeds": [Value::Object(embed)],
        // Nothing this message says may ping anybody, whatever a value managed to spell.
        "allowed_mentions": {"parse": []},
    })
}

fn field(name: &str, value: String, inline: bool) -> Value {
    json!({"name": name, "value": value, "inline": inline})
}
