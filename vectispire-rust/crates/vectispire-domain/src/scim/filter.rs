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

/// What a directory's filter selects, and what it is refused with. The JVM's own cases are in
/// `tests/java_parity_scim.rs`; these are the edges of each rule above, one at a time.
#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(filter: &str) -> Result<Option<UserFilter>, InvalidFilter> {
        UserFilter::parse(Some(filter))
    }

    #[test]
    fn no_filter_or_a_blank_one_is_every_account() {
        assert_eq!(UserFilter::parse(None), Ok(None));
        for blank in ["", " ", "\t\r\n", "\u{2003}"] {
            assert_eq!(parsed(blank), Ok(None), "{blank:?}");
        }
    }

    #[test]
    fn a_username_is_lower_cased_and_an_external_id_kept_as_written() {
        assert_eq!(
            parsed("userName eq \"Alice.Martin\""),
            Ok(Some(UserFilter::UserName("alice.martin".to_owned())))
        );
        assert_eq!(
            parsed("externalId eq \"Sub-ABC\""),
            Ok(Some(UserFilter::ExternalId("Sub-ABC".to_owned())))
        );
        // `Locale.ROOT`: a dotted capital I lowers as it does everywhere, not as Turkish would.
        assert_eq!(
            parsed("userName eq \"I\""),
            Ok(Some(UserFilter::UserName("i".to_owned())))
        );
    }

    #[test]
    fn the_whole_filter_must_match_not_a_part_of_it() {
        for filter in [
            "xuserName eq \"a\"",
            "userName eq \"a\"x",
            "userName eq \"a\"\"",
            "userNameeq \"a\"",
            "userName eq\"a\"",
            "userName ne \"a\"",
        ] {
            assert!(parsed(filter).is_err(), "{filter:?}");
        }
        // Spaces around the whole are trimmed first, not refused.
        assert_eq!(
            parsed("userName eq \"a\" "),
            Ok(Some(UserFilter::UserName("a".to_owned())))
        );
    }

    #[test]
    fn a_backslash_before_any_line_terminator_is_refused_and_before_anything_else_is_that_character()
     {
        for terminator in ['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'] {
            let filter = format!("externalId eq \"a\\{terminator}b\"");
            assert!(parsed(&filter).is_err(), "{filter:?}");
        }
        for (escaped, read) in [("\\\"", "\""), ("\\\\", "\\"), ("\\t", "t"), ("\\é", "é")] {
            assert_eq!(
                parsed(&format!("externalId eq \"{escaped}\"")),
                Ok(Some(UserFilter::ExternalId(read.to_owned()))),
                "{escaped:?}"
            );
        }
    }

    #[test]
    fn a_refusal_names_the_filter_trimmed_and_says_what_is_evaluated() {
        let refused = parsed("  emails[value eq \"a@example.org\"]  ").map_err(|e| e.to_string());
        assert_eq!(
            refused,
            Err("Unsupported filter \"emails[value eq \"a@example.org\"]\": only userName eq \"…\" and externalId eq \"…\" are evaluated.".to_owned())
        );
        // Clipped at 200 UTF-16 units exactly: 200 kept, the 201st dropped.
        let long = format!("{}{}", "z".repeat(200), "y");
        let named = parsed(&long).err().map(|e| e.0);
        assert_eq!(named, Some("z".repeat(200)));
    }
}
