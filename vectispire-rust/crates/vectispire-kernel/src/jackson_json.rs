//! JSON **as Jackson 2 writes it** — the one writer for every document whose bytes Java hashed, signed or
//! stored: the agent's result body, a measurement's evidence, a forge reading, a plugin outcome, the
//! synthesized OpenAPI document, the exports, the evidence bundle, a webhook's posted body (the outbox row it
//! was queued in is `serde_json`'s, read back before the post), a rule set's stored files, a plugin's stored
//! manifest.
//!
//! A document is a private `#[derive(Serialize)]` struct beside the domain type, its fields in the order
//! Java declared the record's components (Jackson's key order), `null` written where Java writes `null`;
//! it goes through [`to_jackson_string`] or [`to_jackson_pretty_vec`]. **Never concatenated by hand**: five
//! hand-written copies of the string escaper had grown here, and one hand-built document is one forgotten
//! comma or `null` away from a digest that matches nothing Java stored.
//!
//! Where Jackson parts with `serde_json`'s default, as measured on Jackson 2.22.4 (`json_tree`'s cases,
//! `exports::java_parity`, `parity/AgentWire.java`, `parity/ApiInventory.java`):
//! - a control character other than the five short escapes is `\u00XX` **in upper-case hexadecimal**
//!   (`\u001F`, where `serde_json` writes `\u001f`);
//! - `"` and `\` are escaped, `\b \t \n \f \r` short; everything else — `/`, DEL, U+2028, U+2029, every
//!   non-ASCII character — is written as it is;
//! - a floating-point number is `Double.toString`'s spelling (`4.3E-4`, `1.0E7`, `2.5`); an integer is its
//!   digits.
//!
//! **Not reproduced**: a non-finite double, which `serde_json` writes `null` and Jackson `"NaN"`; no
//! document written here holds one.

use serde::Serialize;
use serde_json::ser::{CharEscape, Formatter};
use std::io;

/// The document as Jackson's `writeValueAsBytes` writes it, compact.
///
/// # Errors
/// What the value's `Serialize` refuses — a map keyed by something `serde_json` cannot write as a name.
pub fn to_jackson_vec<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut out,
        JacksonFormatter,
    ))?;
    Ok(out)
}

/// The document as `writerWithDefaultPrettyPrinter()` (or `INDENT_OUTPUT`) writes it — Jackson 2's
/// `DefaultPrettyPrinter`: an object's members each on a line indented two spaces per object level,
/// `" : "` between a name and its value, `{ }` when empty; an array inline, `[ 1, 2 ]`, `[ ]` when empty,
/// an object inside it opening on the same line; `\n` between lines and none at the end. Numbers and
/// escapes as [`to_jackson_vec`] writes them.
///
/// # Errors
/// What the value's `Serialize` refuses.
pub fn to_jackson_pretty_vec<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut out,
        JacksonPretty::default(),
    ))?;
    Ok(out)
}

/// [`to_jackson_vec`] as text, returning any serialization error to the caller.
///
/// # Errors
/// What the value's `Serialize` refuses — a map keyed by something `serde_json` cannot write as a name.
pub fn try_to_jackson_string<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<String> {
    try_written(to_jackson_vec(value))
}

/// [`to_jackson_pretty_vec`] as text, returning any serialization error to the caller.
///
/// # Errors
/// What the value's `Serialize` refuses.
pub fn try_to_jackson_pretty_string<T: Serialize + ?Sized>(
    value: &T,
) -> serde_json::Result<String> {
    try_written(to_jackson_pretty_vec(value))
}

/// [`to_jackson_vec`] as text, for a document whose `Serialize` cannot fail: derived structs of strings,
/// integers, booleans, options and sequences, and `serde_json::Value`. The writer is a `Vec` (no I/O
/// error) and every name is a string; the one failure `serde_json` has left — a map keyed by something
/// other than a string or an integer — is a defect of the document's type, never of its data.
pub fn to_jackson_string<T: Serialize + ?Sized>(value: &T) -> String {
    written(to_jackson_vec(value))
}

/// [`to_jackson_pretty_vec`] as text, for a document whose `Serialize` cannot fail (see
/// [`to_jackson_string`]).
pub fn to_jackson_pretty_string<T: Serialize + ?Sized>(value: &T) -> String {
    written(to_jackson_pretty_vec(value))
}

fn try_written(bytes: serde_json::Result<Vec<u8>>) -> serde_json::Result<String> {
    String::from_utf8(bytes?).map_err(serde::ser::Error::custom)
}

fn written(bytes: serde_json::Result<Vec<u8>>) -> String {
    match try_written(bytes) {
        Ok(text) => text,
        // serde_json writes a `str` as it is, and every escape and number in ASCII.
        Err(e) => unreachable!("a document of strings, numbers and names cannot be refused: {e}"),
    }
}

/// Jackson's compact generator: its escapes and its number spelling, `serde_json`'s layout.
#[derive(Debug, Clone, Copy)]
struct JacksonFormatter;

impl Formatter for JacksonFormatter {
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        writer.write_all(java_double_text(value).as_bytes())
    }

    fn write_f32<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f32) -> io::Result<()> {
        self.write_f64(writer, f64::from(value))
    }

    /// `serde_json` asks for an escape for `"`, `\` and the C0 controls only — never for DEL, U+2028 or
    /// U+2029, which Jackson does not escape either.
    fn write_char_escape<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        escape: CharEscape,
    ) -> io::Result<()> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let text: &[u8] = match escape {
            CharEscape::Quote => b"\\\"",
            CharEscape::ReverseSolidus => b"\\\\",
            // Jackson leaves `/` alone; `serde_json` never asks, but the answer is Jackson's.
            CharEscape::Solidus => b"/",
            CharEscape::Backspace => b"\\b",
            CharEscape::FormFeed => b"\\f",
            CharEscape::LineFeed => b"\\n",
            CharEscape::CarriageReturn => b"\\r",
            CharEscape::Tab => b"\\t",
            CharEscape::AsciiControl(byte) => {
                return writer.write_all(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(byte >> 4)],
                    HEX[usize::from(byte & 0xF)],
                ]);
            }
        };
        writer.write_all(text)
    }
}

/// `DefaultPrettyPrinter`'s state: per open object, whether a member has been written. An array is inline
/// (`FixedSpaceIndenter`), so it neither indents nor needs a state.
#[derive(Debug, Default)]
struct JacksonPretty {
    objects: Vec<bool>,
}

impl JacksonPretty {
    fn newline<W: ?Sized + io::Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"\n")?;
        for _ in 0..self.objects.len() {
            writer.write_all(b"  ")?;
        }
        Ok(())
    }
}

impl Formatter for JacksonPretty {
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        JacksonFormatter.write_f64(writer, value)
    }

    fn write_f32<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f32) -> io::Result<()> {
        JacksonFormatter.write_f32(writer, value)
    }

    fn write_char_escape<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        escape: CharEscape,
    ) -> io::Result<()> {
        JacksonFormatter.write_char_escape(writer, escape)
    }

    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"[")
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b" ]")
    }

    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        writer.write_all(if first { b" " } else { b", " })
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }

    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.objects.push(false);
        writer.write_all(b"{")
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        if self.objects.pop().unwrap_or(false) {
            self.newline(writer)?;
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
        if let Some(has_member) = self.objects.last_mut() {
            *has_member = true;
        }
        if !first {
            writer.write_all(b",")?;
        }
        self.newline(writer)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b" : ")
    }

    fn end_object_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        Ok(())
    }
}

/// `Double.toString`: the shortest decimal that reads back as the same double, written plainly with
/// at least one fraction digit between 10⁻³ and 10⁷, and as `d.dddE±n` outside.
///
/// Subnormals are not covered: for one whose shortest decimal has a single digit, the JDK prefers a
/// closer two-digit one (`4.9E-324` for `Double.MIN_VALUE`, where this writes `5.0E-324`).
#[must_use]
pub fn java_double_text(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() {
            "-0.0"
        } else {
            "0.0"
        }
        .to_owned();
    }
    if !value.is_finite() {
        return if value.is_nan() {
            "NaN"
        } else if value > 0.0 {
            "Infinity"
        } else {
            "-Infinity"
        }
        .to_owned();
    }
    let decimal = Decimal::of(value);
    let sign = if decimal.negative { "-" } else { "" };
    let digits = &decimal.digits;
    let magnitude = value.abs();
    if (1e-3..1e7).contains(&magnitude) {
        // Plain: the point after `exponent + 1` digits, padded with zeros on either side.
        let point = decimal.exponent + 1;
        let (whole, fraction) = if point <= 0 {
            let zeros = "0".repeat(usize::try_from(-point).unwrap_or_default());
            ("0".to_owned(), format!("{zeros}{digits}"))
        } else {
            let point = usize::try_from(point).unwrap_or_default();
            if point >= digits.len() {
                (
                    format!("{digits}{}", "0".repeat(point - digits.len())),
                    "0".to_owned(),
                )
            } else {
                (digits[..point].to_owned(), digits[point..].to_owned())
            }
        };
        format!("{sign}{whole}.{fraction}")
    } else {
        let (first, rest) = digits.split_at(1);
        let rest = if rest.is_empty() { "0" } else { rest };
        format!("{sign}{first}.{rest}E{}", decimal.exponent)
    }
}

/// A finite, non-zero double as its shortest round-tripping decimal: `0.d₁d₂…` written as the digits
/// `d₁d₂…` and the power of ten of `d₁`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decimal {
    pub negative: bool,
    /// Significant digits, no leading or trailing zero.
    pub digits: String,
    /// The value is `d₁.d₂d₃… × 10^exponent`.
    pub exponent: i32,
}

impl Decimal {
    #[must_use]
    pub fn of(value: f64) -> Self {
        // `{:e}` writes the shortest round-tripping digits — the same digits `Double.toString`
        // chooses for every normal double — as `d.ddde±n`.
        let text = format!("{:e}", value.abs());
        let (mantissa, exponent) = text.split_once('e').unwrap_or((text.as_str(), "0"));
        let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
        let digits = digits.trim_end_matches('0');
        Self {
            negative: value.is_sign_negative(),
            digits: if digits.is_empty() { "0" } else { digits }.to_owned(),
            exponent: exponent.parse().unwrap_or_default(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Each expectation was measured on Jackson 2.22.4 and is recorded where it was measured: the
    /// escapes in `scan_artifacts::jackson`'s former writer test and `exports::java`'s, the numbers in
    /// `tests/java_parity.rs` (`Double.toString`), the pretty layout in `evidence_bundle`'s test.
    #[test]
    fn a_string_is_escaped_as_jackson_escapes_it() {
        assert_eq!(
            to_jackson_string("q\"\\\u{1}\u{1f}\u{8}\u{c}\n\r\t\u{7f}é\u{2028}/😀<>'"),
            "\"q\\\"\\\\\\u0001\\u001F\\b\\f\\n\\r\\t\u{7f}é\u{2028}/😀<>'\""
        );
        assert_eq!(to_jackson_string("a\u{1f}\n\""), "\"a\\u001F\\n\\\"\"");
    }

    /// Every C0 control: the five short escapes, the rest `\u00XX` in upper case — `\u000B`, `\u001A`,
    /// where `serde_json` writes `\u000b`, `\u001a`. U+2029 is written as it is. The measured rule above
    /// applied to the whole range (Jackson's `CharTypes` escapes all 32 so, with its upper-case digits).
    #[test]
    fn every_control_character_has_jackson_s_spelling() {
        let all: String = (0_u8..0x20).map(char::from).collect();
        assert_eq!(
            to_jackson_string(&format!("{all}\u{2029}")),
            "\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000B\\f\\r\\u000E\\u000F\
             \\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019\\u001A\\u001B\\u001C\\u001D\
             \\u001E\\u001F\u{2029}\""
        );
    }

    #[test]
    fn a_number_is_spelled_as_double_to_string_spells_it() {
        assert_eq!(to_jackson_string(&0.00043_f64), "4.3E-4");
        assert_eq!(to_jackson_string(&1.0e7_f64), "1.0E7");
        assert_eq!(to_jackson_string(&2.5_f64), "2.5");
        assert_eq!(to_jackson_string(&1.0_f64), "1.0");
        assert_eq!(to_jackson_string(&-12_i64), "-12");
        assert_eq!(to_jackson_string(&u64::MAX), "18446744073709551615");
    }

    #[test]
    fn the_pretty_printer_is_jackson_s_default_one() {
        let value = json!({
            "a": [],
            "b": {},
            "c": [1, {"d": null, "e": [2.5, "x\u{1f}"]}],
            "f": 1.0e7
        });
        assert_eq!(
            to_jackson_pretty_string(&value),
            "{\n  \"a\" : [ ],\n  \"b\" : { },\n  \"c\" : [ 1, {\n    \"d\" : null,\n    \"e\" : [ 2.5, \"x\\u001F\" ]\n  } ],\n  \"f\" : 1.0E7\n}"
        );
        assert_eq!(to_jackson_pretty_string(&json!({})), "{ }");
        assert_eq!(to_jackson_pretty_string(&json!([])), "[ ]");
    }

    #[test]
    fn try_variants_surface_serialize_errors() {
        struct Fallible;
        impl Serialize for Fallible {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("refused"))
            }
        }

        assert_eq!(
            try_to_jackson_string(&json!({"k": "a\u{1f}"})).unwrap(),
            "{\"k\":\"a\\u001F\"}"
        );
        assert_eq!(
            try_to_jackson_pretty_string(&json!({"k": 1.0e7})).unwrap(),
            "{\n  \"k\" : 1.0E7\n}"
        );
        assert!(try_to_jackson_string(&Fallible).is_err());
        assert!(try_to_jackson_pretty_string(&Fallible).is_err());
    }
}
