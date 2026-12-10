//! The two filters `/Users` evaluates — `userName eq "…"` and `externalId eq "…"` — and the refusal of every
//! other (RFC 7644 §3.4.2.2: `400 invalidFilter`).
//!
//! **Anything else is refused, never answered with every account.** An unsupported filter fell back to the
//! whole list: a directory asking `emails[value eq "a@example.org"]` before creating an account read the
//! first account of the list as its match, and could bind or overwrite the wrong one.
//!
//! Java's `SUPPORTED_FILTER`, with Java's meanings spelt out where Rust's `regex` differs: `\s` is the six
//! ASCII spaces (not Unicode's), `(?i)` folds ASCII only (`uſername` is not `userName`), and `.` stops at
//! every line terminator Java knows (`\n`, `\r`, U+0085, U+2028, U+2029). Proven by the JVM.

use regex::Regex;
use std::sync::LazyLock;
use vectispire_kernel::text::{java_strip, java_trim, truncate_utf16};

static SUPPORTED: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"^(?i-u:(username|externalid))[ \t\n\x0B\x0C\r]+(?i-u:eq)[ \t\n\x0B\x0C\r]+"((?:[^"\\]|\\[^\n\r\x{85}\x{2028}\x{2029}])*)"$"#,
    )
    .ok()
});

/// The account a filter names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserFilter {
    /// Lower-cased (`Locale.ROOT`), as usernames are stored by provisioning.
    UserName(String),
    ExternalId(String),
}

/// A filter this endpoint does not evaluate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "Unsupported filter \"{0}\": only userName eq \"…\" and externalId eq \"…\" are evaluated."
)]
pub struct InvalidFilter(String);

impl UserFilter {
    /// `None`: no filter — absent or blank — every account.
    pub fn parse(filter: Option<&str>) -> Result<Option<Self>, InvalidFilter> {
        let Some(filter) = filter.filter(|f| !java_strip(f).is_empty()) else {
            return Ok(None);
        };
        let trimmed = java_trim(filter);
        // `BoundedText.clip(filter, 200)`: never half a surrogate pair.
        let refused = || InvalidFilter(truncate_utf16(trimmed, 200).to_owned());
        let captures = SUPPORTED
            .as_ref()
            .and_then(|pattern| pattern.captures(trimmed))
            .ok_or_else(refused)?;
        let (Some(attribute), Some(value)) = (captures.get(1), captures.get(2)) else {
            return Err(refused());
        };
        let value = unescaped(value.as_str());
        Ok(Some(
            if attribute.as_str().eq_ignore_ascii_case("username") {
                Self::UserName(value.to_lowercase())
            } else {
                Self::ExternalId(value)
            },
        ))
    }
}

/// `replaceAll("\\\\(.)", "$1")`: a backslash and the character after it are that character. In a value the
/// pattern accepted, every backslash is followed by one that is not a line terminator.
fn unescaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(c) = characters.next() {
        match c {
            '\\' => out.extend(characters.next()),
            other => out.push(other),
        }
    }
    out
}
