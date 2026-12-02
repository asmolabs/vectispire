//! Java's whitespace rules, where they decide a stored value.
//!
//! Rust's `str::trim` and Java's `String.strip` disagree at the edges: Rust strips U+00A0
//! (no-break space) and Java does not; Java strips U+001C–U+001F and Rust does not. Wherever the
//! result enters a fingerprint or a unique column, an edge case answered differently on the two
//! sides is two identities for one thing, so those call sites use these functions instead.

/// `Character.isWhitespace`: Unicode space separators except the no-break ones, plus the ASCII
/// controls Java counts (tab, line feed, vertical tab, form feed, carriage return, U+001C–U+001F).
#[must_use]
pub fn is_java_whitespace(c: char) -> bool {
    match c {
        '\u{00A0}' | '\u{2007}' | '\u{202F}' => false,
        '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | '\u{001C}'..='\u{001F}' => true,
        // Zs, Zl and Zp, which is what Rust's `char::is_whitespace` covers beyond the controls
        // and U+0085 (a control Java does not count).
        '\u{0085}' => false,
        other => other.is_whitespace() && !other.is_control(),
    }
}

/// `String.strip()`.
#[must_use]
pub fn java_strip(value: &str) -> &str {
    value.trim_matches(is_java_whitespace)
}

/// `String.trim()`: every code point at or below U+0020.
#[must_use]
pub fn java_trim(value: &str) -> &str {
    value.trim_matches(|c: char| c <= ' ')
}

/// `None` when the value is absent or blank after `String.strip()`, the stripped text otherwise.
#[must_use]
pub fn non_blank(value: Option<&str>) -> Option<&str> {
    value.map(java_strip).filter(|v| !v.is_empty())
}

/// Java's `truncate(value, width)` for a column: at most `width` **UTF-16 code units**, never half
/// a surrogate pair. Columns are sized in Java's `String.length()`, so counting bytes or `char`s
/// here would cut a different place than the Java side and store a different value — and the
/// audit hash covers the stored value.
#[must_use]
pub fn truncate_utf16(value: &str, width: usize) -> &str {
    let mut units = 0;
    for (index, c) in value.char_indices() {
        units += c.len_utf16();
        if units > width {
            return &value[..index];
        }
    }
    value
}

/// Java's `Instant.toString()`: ISO-8601 in UTC, seconds always written, the fraction in groups of
/// three digits — none, milliseconds, microseconds or nanoseconds, the shortest that is exact.
/// Where a Java response wrote an instant with `toString()` rather than through Jackson, a client
/// reads exactly these characters.
#[must_use]
pub fn java_instant(value: chrono::DateTime<chrono::Utc>) -> String {
    let base = value.format("%Y-%m-%dT%H:%M:%S");
    let nanos = value.timestamp_subsec_nanos();
    if nanos == 0 {
        format!("{base}Z")
    } else if nanos.is_multiple_of(1_000_000) {
        format!("{base}.{:03}Z", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!("{base}.{:06}Z", nanos / 1_000)
    } else {
        format!("{base}.{nanos:09}Z")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_counts_utf16_and_keeps_pairs_whole() {
        assert_eq!(truncate_utf16("abc", 2), "ab");
        assert_eq!(truncate_utf16("a😀b", 2), "a");
        assert_eq!(truncate_utf16("a😀b", 3), "a😀");
        assert_eq!(truncate_utf16("é", 1), "é");
    }

    #[test]
    fn no_break_space_is_kept_as_java_keeps_it() {
        assert_eq!(java_strip("\u{00A0}x\u{00A0}"), "\u{00A0}x\u{00A0}");
        assert_eq!(java_strip("\u{001F} x \u{2003}"), "x");
    }

    #[test]
    fn trim_removes_every_control() {
        assert_eq!(java_trim("\u{0001} a \u{0000}"), "a");
        assert_eq!(java_trim("\u{2003}a"), "\u{2003}a");
    }
}
