//! A scan's delta as a card Microsoft Teams renders — Java's `TeamsCard`.
//!
//! **A Power Automate workflow, not the retired connector**: an Adaptive Card wrapped in an attachment
//! envelope. A workflow handed a bare card posts nothing and reports success. Version 1.4 rather than the
//! latest: Teams lags the specification, and a card it does not know renders as an empty block.

use super::chat_text::teams_text;
use super::{Detail, Payload, issues_link};
use serde_json::{Value, json};
use vectispire_kernel::text::non_blank;

/// The only content type Teams accepts for an adaptive card.
const ADAPTIVE_CARD: &str = "application/vnd.microsoft.card.adaptive";

/// The envelope posted to the workflow.
#[must_use]
pub fn card(payload: &Payload, public_url: Option<&str>) -> Value {
    let mut body = vec![
        text(
            &teams_text(&payload.text),
            "bolder",
            "large",
            "default",
            false,
        ),
        text(
            &format!(
                "{}  ·  scan #{}",
                teams_text(&payload.target),
                payload.scan_id
            ),
            "default",
            "small",
            "default",
            true,
        ),
        facts(payload),
    ];
    for issue in &payload.issues {
        body.push(text(
            &teams_text(&issue_line(issue)),
            "bolder",
            "default",
            colour_of(issue.severity.as_deref()),
            false,
        ));
        let context = teams_text(&context(issue));
        if !context.is_empty() {
            body.push(text(&context, "default", "small", "default", true));
        }
    }
    if payload.truncated > 0 {
        // Said, never dropped: a card listing ten of four hundred reads as a scan that found ten.
        body.push(text(
            &format!("and {} more", payload.truncated),
            "default",
            "small",
            "default",
            true,
        ));
    }

    let mut card = json!({
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": body,
    });
    if let (Some(link), Some(members)) = (issues_link(public_url), card.as_object_mut()) {
        members.insert(
            "actions".to_owned(),
            json!([{"type": "Action.OpenUrl", "title": "Open in Vectispire", "url": link}]),
        );
    }

    json!({
        "type": "message",
        "attachments": [{
            "contentType": ADAPTIVE_CARD,
            // Required by the envelope: Teams refuses the attachment when the key is missing.
            "contentUrl": "",
            "content": card,
        }],
    })
}

/// The four colours Teams knows: Adaptive Cards have no palette, and a hexadecimal would be ignored.
fn colour_of(severity: Option<&str>) -> &'static str {
    match severity.map(str::to_lowercase).as_deref() {
        Some("critical" | "high") => "attention",
        Some("medium") => "warning",
        _ => "default",
    }
}

fn facts(payload: &Payload) -> Value {
    let mut facts = vec![
        fact("New", payload.new_count.to_string()),
        fact("Reopened", payload.reopened_count.to_string()),
        fact("Resolved", payload.resolved_count.to_string()),
    ];
    if payload.kev_count > 0 {
        // Only when there are any: a row reading 0 trains the eye to skip the line that matters.
        facts.push(fact("Actively exploited", payload.kev_count.to_string()));
    }
    facts.push(fact("Threshold", payload.min_severity.clone()));
    json!({"type": "FactSet", "facts": facts})
}

fn fact(title: &str, value: String) -> Value {
    json!({"title": title, "value": value})
}

fn issue_line(issue: &Detail) -> String {
    let severity = issue
        .severity
        .as_deref()
        .unwrap_or("unknown")
        .to_uppercase();
    // Java's concatenation of a null: "null".
    let name = issue
        .identifier
        .as_deref()
        .or(issue.kind.as_deref())
        .unwrap_or("null");
    let exploited = if issue.kev { "[exploited] " } else { "" };
    format!("{exploited}{severity} · {name}")
}

/// A value present and not blank (`isBlank`).
fn set(value: Option<&String>) -> Option<&str> {
    value
        .map(String::as_str)
        .filter(|v| non_blank(Some(v)).is_some())
}

/// Where it is and what fixes it — the two things a reader acts on.
fn context(issue: &Detail) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(package) = set(issue.package_name.as_ref()) {
        parts.push(package.to_owned());
    }
    if let Some(path) = set(issue.file_path.as_ref()) {
        parts.push(path.to_owned());
    }
    if let Some(fix) = set(issue.fix_versions.as_ref()) {
        parts.push(format!("fixed in {fix}"));
    }
    parts.join("  ·  ")
}

fn text(value: &str, weight: &str, size: &str, colour: &str, subtle: bool) -> Value {
    json!({
        "type": "TextBlock",
        "text": value,
        "weight": weight,
        "size": size,
        "color": colour,
        "isSubtle": subtle,
        // Without it a long identifier or path is cut to one line, and the path is what a reader acts on.
        "wrap": true,
    })
}
