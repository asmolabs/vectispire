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

/// Bounds a rendered field to `max_chars` Unicode scalar values so chat APIs never reject an alert with
/// `400 Bad Request` on long repository names, paths or fix-version lists. Applied after escaping so the
/// escaped output stays within the limit.
pub(super) fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = value.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Like [`truncate_chars`], but avoids leaving a dangling odd escape backslash at the cut point.
pub(super) fn truncate_discord_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = value.chars().take(max_chars - 1).collect();
    let trailing_backslashes = out.chars().rev().take_while(|&c| c == '\\').count();
    if trailing_backslashes % 2 == 1 {
        out.pop();
    }
    out.push('…');
    out
}

/// Like [`truncate_chars`], but drops an incomplete `&amp`/`&lt`/`&gt` entity at the cut point.
pub(super) fn truncate_slack_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = value.chars().take(max_chars - 1).collect();
    if let Some(amp) = out.rfind('&') {
        let tail = &out[amp..];
        if !tail.contains(';') && matches!(tail, "&" | "&a" | "&am" | "&l" | "&g") {
            out.truncate(amp);
        }
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncators_avoid_splitting_escapes_and_entities() {
        assert_eq!(truncate_discord_chars(r"abc\*def", 5), "abc…");
        assert_eq!(truncate_slack_chars("a&amp;b", 4), "a…");
        assert_eq!(truncate_slack_chars("a&amp;b", 5), "a…");
        assert_eq!(truncate_slack_chars("a&amp;b", 7), "a&amp;b");
    }
}
