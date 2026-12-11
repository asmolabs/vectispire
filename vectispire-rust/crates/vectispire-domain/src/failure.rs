//! Why a scan could not run: its kind, and its reason with the secrets taken out — Java's
//! `FailureKind` and `FailureReason`.
//!
//! **The reason is stored** (`t_scan.error`) and shown on every screen that lists scans, so whatever
//! a scanner or an agent printed — a URL with a token in it, a private key in a stack trace — is
//! scrubbed before it is kept. The rules are Java's, proven by the JVM (`parity/Golden.java`).

use regex::Regex;
use std::sync::LazyLock;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Whether another attempt could pass.
    pub enum FailureKind {
        Permanent => "permanent",
        Transient => "transient",
    }
}

impl FailureKind {
    /// What an agent reported: `permanent` (trimmed, any case) is permanent, anything else —
    /// absent included — transient.
    #[must_use]
    pub fn reported(value: Option<&str>) -> Self {
        match value
            .and_then(|v| Self::from_wire(&vectispire_kernel::text::java_trim(v).to_lowercase()))
        {
            Some(Self::Permanent) => Self::Permanent,
            Some(Self::Transient) | None => Self::Transient,
        }
    }
}

/// A stored reason is at most this many UTF-16 units, the last one an ellipsis.
pub const MAX_LENGTH: usize = 1_000;
const MASK: &str = "***";
const MIN_SECRET_LENGTH: usize = 6;

fn pattern(text: &str) -> Regex {
    Regex::new(text).unwrap_or_else(|e| unreachable!("a constant pattern compiles: {e}"))
}

static PEM_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
    )
});
static USER_INFO: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)\b([a-z][a-z0-9+.-]*://)([^\s/@]+)@"));
static SEALED: LazyLock<Regex> = LazyLock::new(|| pattern(r"sealed:v[0-9]+:[A-Za-z0-9+/=]+"));
static BEARER: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+"));
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r#"(?i)\b(token|password|passwd|secret|api[_-]?key|private[_-]?key)(\s*[=:]\s*)[^\s,;&"']+"#,
    )
});
/// Java's `\p{Cntrl}` is ASCII's controls only; Rust's `\p{Cc}` would take C1 too.
static CONTROLS: LazyLock<Regex> = LazyLock::new(|| pattern(r"[\x00-\x1F\x7F\u{2028}\u{2029}]+"));
static SPACES: LazyLock<Regex> = LazyLock::new(|| pattern(r" {2,}"));

/// `raw` with the known `secrets` masked, private keys, sealed envelopes, bearer tokens, `secret=…`
/// assignments and URL credentials removed, controls flattened, and bounded.
#[must_use]
pub fn scrub(raw: &str, secrets: &[&str]) -> String {
    if vectispire_kernel::text::java_strip(raw).is_empty() {
        return String::new();
    }
    let mut text = raw.to_owned();
    for secret in secrets {
        text = without(&text, secret);
    }
    let text = PEM_BLOCK.replace_all(&text, "[private key removed]");
    let text = SEALED.replace_all(&text, format!("sealed:{MASK}").as_str());
    let text = BEARER.replace_all(&text, format!("${{1}}{MASK}").as_str());
    let text = ASSIGNMENT.replace_all(&text, format!("${{1}}${{2}}{MASK}").as_str());
    let text = USER_INFO.replace_all(&text, |captures: &regex::Captures<'_>| {
        let (scheme, user) = (&captures[1], &captures[2]);
        if scheme.eq_ignore_ascii_case("ssh://") && !user.contains(':') {
            captures[0].to_owned()
        } else {
            format!("{scheme}{MASK}@")
        }
    });
    let text = CONTROLS.replace_all(&text, " ");
    let text = SPACES.replace_all(&text, " ");
    bounded(vectispire_kernel::text::java_trim(&text))
}

fn without(text: &str, secret: &str) -> String {
    let trimmed = vectispire_kernel::text::java_trim(secret);
    if trimmed.is_empty() {
        return text.to_owned();
    }
    let long_enough = |s: &str| s.encode_utf16().count() >= MIN_SECRET_LENGTH;
    let mut result = if long_enough(trimmed) {
        text.replace(trimmed, MASK)
    } else {
        text.to_owned()
    };
    // Java's `\R`: any line break.
    for line in trimmed.split([
        '\n', '\r', '\u{000B}', '\u{000C}', '\u{0085}', '\u{2028}', '\u{2029}',
    ]) {
        let part = vectispire_kernel::text::java_trim(line);
        if long_enough(part) && !part.starts_with("-----") {
            result = result.replace(part, MASK);
        }
    }
    result
}

fn bounded(text: &str) -> String {
    if text.encode_utf16().count() <= MAX_LENGTH {
        return text.to_owned();
    }
    format!(
        "{}…",
        vectispire_kernel::text::truncate_utf16(text, MAX_LENGTH - 1)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_default_to_transient() {
        assert_eq!(
            FailureKind::reported(Some(" PERMANENT ")),
            FailureKind::Permanent
        );
        assert_eq!(FailureKind::reported(Some("fatal")), FailureKind::Transient);
        assert_eq!(FailureKind::reported(None), FailureKind::Transient);
    }
}
