//! A value made inert for the markup of the chat it is posted to — Java's `ChatText`.
//!
//! **Most of what a notification says was written by somebody else**: a package name comes from the
//! scanned repository's manifest, a file path from its tree, a rule identifier from a scanner. Interpolated
//! as they are, `<!channel>` pings a whole Slack channel and `[Open in Vectispire](https://…)` is a link that
//! reads as the product's own. Each chat has its own rule, applied to every value the message did not write.

const ZERO_WIDTH_SPACE: char = '\u{200B}';

/// Slack's own rule: `&`, `<` and `>` as entities, nothing else — every control sequence of `mrkdwn`
/// opens with `<`.
#[must_use]
pub fn slack_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Discord markdown escaped with backslashes, and a mention broken with a zero-width space after `@`.
#[must_use]
pub fn discord_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 8);
    for c in value.chars() {
        if "\\*_~`|>[]()#<".contains(c) {
            escaped.push('\\');
        }
        escaped.push(c);
        if c == '@' {
            escaped.push(ZERO_WIDTH_SPACE);
        }
    }
    escaped
}

/// An Adaptive Card's markdown, which honours no backslash: `](` — the middle of a link — and `{{` — a
/// card function — split with a zero-width space. What is shown is the same text.
#[must_use]
pub fn teams_text(value: &str) -> String {
    value
        .replace("](", &format!("]{ZERO_WIDTH_SPACE}("))
        .replace("{{", &format!("{{{ZERO_WIDTH_SPACE}{{"))
}
