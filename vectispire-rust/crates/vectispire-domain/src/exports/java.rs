//! What the JVM decides inside an exported document without anybody having written it down: a string's
//! `hashCode` (inside product and vulnerability identifiers), the order a `HashMap` iterates in (the
//! order of a document's products and components), and how Jackson spells a number and a control
//! character. **Each is a contract only because the documents are**: a CSAF product id or a CycloneDX
//! `bom-ref` computed otherwise names another product in the next document a consumer compares it with.
//! Proven by values the JVM computed (`parity/Exports.java`, `tests/java_parity.rs`).

use serde::Serialize;
use std::cmp::Ordering;
use std::io;

/// `String.hashCode()`: 31 × h + c over the UTF-16 code units, wrapping.
#[must_use]
pub fn string_hash(value: &str) -> i32 {
    value.encode_utf16().fold(0_i32, |h, unit| {
        h.wrapping_mul(31).wrapping_add(i32::from(unit))
    })
}

/// `Math.abs(value.hashCode())`, as the documents print it — negative for the one string whose hash is
/// `Integer.MIN_VALUE`, as in Java.
#[must_use]
pub fn abs_hash(value: &str) -> i32 {
    string_hash(value).wrapping_abs()
}

/// `java.util.HashMap`'s initial table and the load factor's threshold on it.
const INITIAL_CAPACITY: usize = 16;
/// A bin this long is turned into a tree once the table holds 64 buckets; below that, the table grows.
const TREEIFY_THRESHOLD: usize = 8;
const MIN_TREEIFY_CAPACITY: usize = 64;

/// `HashMap.hash`: the high half folded into the low one.
fn spread(hash: i32) -> usize {
    let h = hash as u32;
    (h ^ (h >> 16)) as usize
}

/// The order a `HashMap<String, _>` filled with `putIfAbsent` in `keys`' order iterates its entries in:
/// the indices of the first occurrence of each distinct key, in iteration order.
///
/// A bucket's list keeps insertion order through every resize (the split preserves it), so the order
/// is the final table's bucket order, insertion order within a bucket. What changes the final table is
/// the count of entries (past three quarters of the table, it doubles) and a bin reaching nine entries
/// while the table is smaller than 64 buckets (it doubles instead of becoming a tree).
///
/// **Not reproduced**: a bin of nine or more entries in a table of 64 buckets or more, which Java turns
/// into a red-black tree whose iteration starts at its root. Nine strings in one bucket happen by
/// construction only, never by chance.
#[must_use]
pub fn hash_map_order(keys: &[&str]) -> Vec<usize> {
    let mut distinct: Vec<(usize, usize)> = Vec::new(); // (index of first occurrence, spread hash)
    let mut seen = std::collections::HashSet::new();
    let mut capacity = INITIAL_CAPACITY;
    let mut buckets = vec![0_usize; capacity];
    for (index, key) in keys.iter().enumerate() {
        if !seen.insert(*key) {
            continue;
        }
        let hash = spread(string_hash(key));
        let bucket = hash & (capacity - 1);
        let already = buckets[bucket];
        buckets[bucket] += 1;
        distinct.push((index, hash));
        // `treeifyBin` grows a small table instead of making a tree; then `++size > threshold` is asked
        // of the threshold as it now stands. Both may happen on one insertion.
        let mut grown = false;
        if already >= TREEIFY_THRESHOLD && capacity < MIN_TREEIFY_CAPACITY {
            capacity *= 2;
            grown = true;
        }
        if distinct.len() > capacity / 4 * 3 {
            capacity *= 2;
            grown = true;
        }
        if grown {
            buckets = vec![0; capacity];
            for (_, hash) in &distinct {
                buckets[hash & (capacity - 1)] += 1;
            }
        }
    }
    let mut order: Vec<(usize, usize, usize)> = distinct
        .iter()
        .enumerate()
        .map(|(insertion, (index, hash))| (hash & (capacity - 1), insertion, *index))
        .collect();
    order.sort_unstable();
    order.into_iter().map(|(_, _, index)| index).collect()
}

/// `String.compareTo`: by UTF-16 code unit, then by length.
#[must_use]
pub fn compare_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `String.CASE_INSENSITIVE_ORDER`: unit by unit, the upper case then the lower case of each compared,
/// then the length. A case mapping that is not one character (`ß` → `SS`) leaves the character as it
/// is, as Java's `Character.toUpperCase(char)` does.
#[must_use]
pub fn compare_case_insensitive(a: &str, b: &str) -> Ordering {
    fn single(mut mapped: impl Iterator<Item = char>) -> Option<char> {
        let first = mapped.next()?;
        mapped.next().is_none().then_some(first)
    }
    let fold = |unit: u16| -> u32 {
        let Some(c) = char::from_u32(u32::from(unit)) else {
            return u32::from(unit);
        };
        let upper = single(c.to_uppercase()).unwrap_or(c);
        u32::from(single(upper.to_lowercase()).unwrap_or(upper))
    };
    let mut left = a.encode_utf16();
    let mut right = b.encode_utf16();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x == y => {}
            (Some(x), Some(y)) => match fold(x).cmp(&fold(y)) {
                Ordering::Equal => {}
                other => return other,
            },
        }
    }
}

/// `String.isBlank()`'s complement, returning the value untouched — `Texts.blankToNull`.
#[must_use]
pub fn present(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !crate::text::java_strip(v).is_empty())
}

/// Whether `identifier` starts with `CVE-` once upper-cased — `toUpperCase(Locale.ROOT).startsWith`.
#[must_use]
pub fn is_cve(identifier: Option<&str>) -> bool {
    identifier.is_some_and(|id| {
        id.get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("cve-"))
    })
}

/// The document as Jackson writes it, compact: a number as `Double.toString` spells it (`4.3E-4`), a
/// control character escaped with upper-case hexadecimal (`\u001F`), the rest as `serde_json` writes it.
pub fn to_jackson_vec<T: Serialize>(value: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, JacksonFormatter);
    value.serialize(&mut serializer)?;
    Ok(out)
}

/// The document as `writerWithDefaultPrettyPrinter()` writes it — Jackson 2's `DefaultPrettyPrinter`: an
/// object's members each on a line indented two spaces a level, `" : "` between a name and its value,
/// an array's values on one line between `[ ` and ` ]`, `{ }` and `[ ]` when empty, `\n` as the line
/// separator; numbers and escapes as [`to_jackson_vec`] writes them. The project export and a checklist's
/// statement are written so.
pub fn to_jackson_pretty_vec<T: Serialize>(value: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(
        &mut out,
        JacksonPretty {
            nesting: 0,
            has_value: Vec::new(),
        },
    );
    value.serialize(&mut serializer)?;
    Ok(out)
}

/// `DefaultPrettyPrinter`'s state: the object nesting (an array is inline and does not count) and, per
/// open container, whether it has written a value yet.
#[derive(Debug)]
struct JacksonPretty {
    nesting: usize,
    has_value: Vec<bool>,
}

impl JacksonPretty {
    fn indent<W: ?Sized + io::Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"\n")?;
        for _ in 0..self.nesting {
            writer.write_all(b"  ")?;
        }
        Ok(())
    }
}

impl serde_json::ser::Formatter for JacksonPretty {
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        JacksonFormatter.write_f64(writer, value)
    }

    fn write_f32<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f32) -> io::Result<()> {
        JacksonFormatter.write_f32(writer, value)
    }

    fn write_char_escape<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        escape: serde_json::ser::CharEscape,
    ) -> io::Result<()> {
        JacksonFormatter.write_char_escape(writer, escape)
    }

    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.has_value.push(false);
        writer.write_all(b"[")
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.has_value.pop();
        writer.write_all(b" ]")
    }

    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if let Some(last) = self.has_value.last_mut() {
            *last = true;
        }
        writer.write_all(if first { b" " } else { b", " })
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }

    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.nesting += 1;
        self.has_value.push(false);
        writer.write_all(b"{")
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.nesting = self.nesting.saturating_sub(1);
        if self.has_value.pop().unwrap_or(false) {
            self.indent(writer)?;
        } else {
            writer.write_all(b" ")?;
        }
        writer.write_all(b"}")
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if let Some(last) = self.has_value.last_mut() {
            *last = true;
        }
        if !first {
            writer.write_all(b",")?;
        }
        self.indent(writer)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b" : ")
    }
}

#[derive(Debug, Clone, Copy)]
struct JacksonFormatter;

impl serde_json::ser::Formatter for JacksonFormatter {
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        writer.write_all(crate::scan_artifacts::jackson::java_double_text(value).as_bytes())
    }

    fn write_f32<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f32) -> io::Result<()> {
        self.write_f64(writer, f64::from(value))
    }

    fn write_char_escape<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        escape: serde_json::ser::CharEscape,
    ) -> io::Result<()> {
        use serde_json::ser::CharEscape;
        let text: &[u8] = match escape {
            CharEscape::Quote => b"\\\"",
            CharEscape::ReverseSolidus => b"\\\\",
            CharEscape::Solidus => b"\\/",
            CharEscape::Backspace => b"\\b",
            CharEscape::FormFeed => b"\\f",
            CharEscape::LineFeed => b"\\n",
            CharEscape::CarriageReturn => b"\\r",
            CharEscape::Tab => b"\\t",
            CharEscape::AsciiControl(byte) => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                let bytes = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(byte >> 4)],
                    HEX[usize::from(byte & 0xF)],
                ];
                return writer.write_all(&bytes);
            }
        };
        writer.write_all(text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_wraps_and_its_absolute_value_keeps_the_minimum() {
        assert_eq!(string_hash(""), 0);
        assert_eq!(string_hash("a"), 97);
        // "polygenelubricants" is the classic string whose hash is Integer.MIN_VALUE.
        assert_eq!(string_hash("polygenelubricants"), i32::MIN);
        assert_eq!(abs_hash("polygenelubricants"), i32::MIN);
    }

    #[test]
    fn control_characters_are_escaped_as_jackson_escapes_them() {
        let text = String::from_utf8(to_jackson_vec(&"a\u{1f}\n\"").unwrap()).unwrap();
        assert_eq!(text, "\"a\\u001F\\n\\\"\"");
        let number = String::from_utf8(to_jackson_vec(&0.00043_f64).unwrap()).unwrap();
        assert_eq!(number, "4.3E-4");
    }

    #[test]
    fn case_insensitive_order_folds_and_then_measures() {
        assert_eq!(compare_case_insensitive("abc", "ABD"), Ordering::Less);
        assert_eq!(compare_case_insensitive("ABC", "abc"), Ordering::Equal);
        assert_eq!(compare_case_insensitive("ab", "ABC"), Ordering::Less);
    }

    #[test]
    fn a_cve_is_read_whatever_its_case() {
        assert!(is_cve(Some("cve-2024-1")));
        assert!(!is_cve(Some("GHSA-1")));
        assert!(!is_cve(Some("CVE")));
        assert!(!is_cve(None));
    }
}
