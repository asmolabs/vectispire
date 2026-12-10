//! A message as an e-mail — Java's `MailMessage` (a scan's delta) and `TokenAlertMessages.mail` (a token's
//! change of state).
//!
//! **Plain text, and that is a decision**: an HTML message would mean escaping, into a body assembled from an
//! identifier, a file path and a fix version that come from the audited repository or an upstream advisory.
//! Text has no escaping to get wrong, renders the same everywhere, and survives being quoted into a ticket.
//! **In English**, as Java writes every message it mails: there is no server-side translation of a message
//! whose readers are a team's shared address.
//!
//! **The subject carries the verdict** — a mailbox shows a subject and nothing else until it is opened.
//! What the subject is made of may come from data (a target's name): the sender writes it on one line
//! ([`MailContent::one_line_subject`]), so nothing in it can start another header.
//!
//! Proven against the JVM running Java's own classes (`parity/Mail.java`, `tests/java_parity_mail.rs`).

use super::Payload;
use super::payload::Detail;
use crate::tickets::token::{TokenAlert, one_line};
use vectispire_kernel::text::{is_java_blank, non_blank};

/// A message: its subject and its body — `MailMessage.Content`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailContent {
    pub subject: String,
    pub body: String,
}

impl MailContent {
    /// The subject on one line, every control character a space — CR and LF included, so no value can end
    /// the header and start another (ASVS V12, header injection). What Java's `TokenAlert.oneLine` does to a
    /// name, applied to the whole subject at the send.
    #[must_use]
    pub fn one_line_subject(&self) -> String {
        one_line(&self.subject)
    }
}

/// The deployment's address with its trailing slashes dropped — `replaceAll("/+$", "")` — when it is set
/// and not blank.
pub(super) fn public_base(public_url: Option<&str>) -> Option<&str> {
    public_url
        .filter(|url| non_blank(Some(url)).is_some())
        .map(|url| url.trim_end_matches('/'))
}

/// `MailMessage.of`: a scan's delta.
#[must_use]
pub fn scan_delta(payload: &Payload, public_url: Option<&str>) -> MailContent {
    MailContent {
        subject: scan_subject(payload),
        body: scan_body(payload, public_url),
    }
}

fn scan_subject(payload: &Payload) -> String {
    let mut counts = Vec::new();
    if payload.new_count > 0 {
        counts.push(format!("{} new", payload.new_count));
    }
    if payload.reopened_count > 0 {
        counts.push(format!("{} reopened", payload.reopened_count));
    }
    // The exploited count leads when there is one: the only figure here that changes what somebody does
    // this afternoon.
    let lead = if payload.kev_count > 0 {
        "[exploited] "
    } else {
        ""
    };
    let what = if counts.is_empty() {
        "scan reported".to_owned()
    } else {
        counts.join(", ")
    };
    format!("{lead}Vectispire · {} · {what}", payload.target)
}

fn scan_body(payload: &Payload, public_url: Option<&str>) -> String {
    let mut lines = vec![
        payload.text.clone(),
        String::new(),
        format!("Target:    {}", payload.target),
        format!("Scan:      #{}", payload.scan_id),
        format!("New:       {}", payload.new_count),
        format!("Reopened:  {}", payload.reopened_count),
        format!("Resolved:  {}", payload.resolved_count),
    ];
    if payload.kev_count > 0 {
        lines.push(format!("Actively exploited: {}", payload.kev_count));
    }
    lines.push(format!("Threshold: {}", payload.min_severity));
    if !payload.issues.is_empty() {
        lines.push(String::new());
        lines.push("Findings".to_owned());
        lines.push("--------".to_owned());
        lines.extend(payload.issues.iter().map(issue_line));
        if payload.truncated > 0 {
            // Named rather than dropped: a list of ten out of four hundred reads as a scan that found ten.
            lines.push(format!(
                "… and {} more, not listed here.",
                payload.truncated
            ));
        }
    }
    if let Some(base) = public_base(public_url) {
        lines.push(String::new());
        lines.push(format!("{base}/issues"));
    }
    lines.push(String::new());
    // The identifier a receiver deduplicates on: delivery is at least once.
    lines.push(format!(
        "Message {}",
        payload.message_id.as_deref().unwrap_or("null")
    ));
    lines.join("\n")
}

fn issue_line(issue: &Detail) -> String {
    let mut line = String::from("  ");
    if issue.kev {
        line.push_str("[exploited] ");
    }
    line.push_str(
        &issue
            .severity
            .as_deref()
            .unwrap_or("unknown")
            .to_uppercase(),
    );
    line.push_str("  ");
    // Java's `StringBuilder.append` of a null: "null".
    line.push_str(
        issue
            .identifier
            .as_deref()
            .or(issue.kind.as_deref())
            .unwrap_or("null"),
    );
    // `value != null && !value.isBlank()`, then the value as it is — not stripped.
    let shown = |value: &Option<String>| value.clone().filter(|value| !is_java_blank(value));
    for value in [&issue.package_name, &issue.file_path] {
        if let Some(value) = shown(value) {
            line.push_str("  ");
            line.push_str(&value);
        }
    }
    if let Some(fix) = shown(&issue.fix_versions) {
        line.push_str(&format!("  (fixed in {fix})"));
    }
    line
}

/// `TokenAlertMessages.mail`: the subject is the headline, the body the sentence and the facts.
#[must_use]
pub fn token_alert(alert: &TokenAlert, public_url: Option<&str>, message_id: &str) -> MailContent {
    let mut lines = vec![
        alert.sentence(),
        String::new(),
        format!(
            "State:     {} (was {})",
            alert.notice.wire_name(),
            alert.previous.wire_name()
        ),
    ];
    if let Some(expiry) = alert.expires_at {
        lines.push(format!("Expiry:    {}", expiry.java_string()));
    }
    if let Some(status) = alert.refused_status {
        lines.push(format!(
            "Refused:   HTTP {status} since {}",
            alert
                .refused_since
                .map_or_else(|| "null".to_owned(), |at| at.java_string())
        ));
    }
    lines.push(format!("Noticed:   {}", alert.observed_at.java_string()));
    if let Some(link) = super::token_alert::link(alert, public_url) {
        lines.push(String::new());
        lines.push(link);
    }
    lines.push(String::new());
    lines.push(format!("Message {message_id}"));
    MailContent {
        subject: alert.headline(),
        body: lines.join("\n"),
    }
}
