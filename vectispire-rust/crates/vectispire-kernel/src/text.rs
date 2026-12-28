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

/// `String.isBlank()`: empty, or nothing but [`is_java_whitespace`].
#[must_use]
pub fn is_java_blank(value: &str) -> bool {
    value.chars().all(is_java_whitespace)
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

/// At most `max` Unicode scalar values of `value` (for quoting back to a caller or bounding by character count).
#[must_use]
pub fn clip(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

/// `String.equalsIgnoreCase`: the same length in UTF-16 units, and each character equal, or equal
/// upper-cased, or equal lower-cased after that — Java's simple (one-to-one) case mappings, so `ß`
/// is not `SS` and the Kelvin sign is `k`. Approximated by the full mappings where they are one
/// character: the characters whose full upper case is longer and whose simple one is another
/// character (Greek with a subscript iota) compare as themselves here.
#[must_use]
pub fn java_equals_ignore_case(a: &str, b: &str) -> bool {
    fn simple(mut mapped: impl Iterator<Item = char>, c: char) -> char {
        match (mapped.next(), mapped.next()) {
            (Some(single), None) => single,
            _ => c,
        }
    }
    let upper = |c: char| simple(c.to_uppercase(), c);
    // `İ` is the one character whose full lower-case mapping is longer than its simple one (`i`).
    let lower = |c: char| match c {
        '\u{130}' => 'i',
        c => simple(c.to_lowercase(), c),
    };
    a.encode_utf16().count() == b.encode_utf16().count()
        && a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || upper(x) == upper(y) || lower(upper(x)) == lower(upper(y)))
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

    #[test]
    fn clip_bounds_by_chars() {
        assert_eq!(clip("abcdef", 3), "abc");
        assert_eq!(clip("ab", 5), "ab");
        assert_eq!(clip("a😀b", 2), "a😀");
    }
}
