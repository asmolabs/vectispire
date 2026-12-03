//! How Jackson 2 reads a JSON value into a Java field, and how it writes text — the rules the control
//! plane's mapper (`CoreConfiguration.objectMapper`: `Jdk8Module`, `JavaTimeModule`, unknown fields
//! ignored, every other feature at its default) applies to an agent's result.
//!
//! **An external contract, so each rule here is Jackson's, quirks included**: a primitive `int` reads
//! `null`, `""` and `"null"` as `0` and `12.7` as `12`; an enumeration reads its constant's *name* and
//! its *ordinal*; a string field takes a number or a boolean as its text. Every rule was measured on
//! Jackson 2.22.4 — the version `libs.versions.toml` pins — against the Java records themselves, and
//! the cases are carried in `scan_artifacts`'s tests. What a document Java refuses must be refused
//! here, or an agent's malformed body is ingested by one control plane and refused by the other.

use super::Unreadable;
use crate::text::java_trim;
use serde_json::{Map, Number, Value};

pub(super) type Read<T> = Result<T, Unreadable>;

/// A field of an object: absent, or present with its value (`null` included).
pub(super) fn field<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    object.get(name)
}

/// A record (a Java `record` or POJO): `null` and absent are no record; anything but an object —
/// `""` included, which Jackson refuses to coerce — is not one.
pub(super) fn record(value: Option<&Value>) -> Read<Option<&Map<String, Value>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(object)) => Ok(Some(object)),
        Some(_) => Err(Unreadable::new("not an object")),
    }
}

/// A list: `null` and absent are no list (`Optional.empty()` under `Jdk8Module`); anything but an
/// array is refused — Jackson does not take a single value as a list of one by default.
pub(super) fn list<'a, T>(
    value: Option<&'a Value>,
    mut element: impl FnMut(&'a Value) -> Read<T>,
) -> Read<Option<Vec<T>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(values)) => values
            .iter()
            .enumerate()
            .map(|(index, value)| element(value).map_err(|e| e.at_index(index)))
            .collect::<Read<Vec<T>>>()
            .map(Some),
        Some(_) => Err(Unreadable::new("not an array")),
    }
}

/// A `java.lang.String` field: a number or a boolean is taken as its text, an object or an array is
/// refused.
///
/// **Not to the byte for a number written in floating-point form**: Jackson keeps the text as it was
/// written (`1.50`, `1e2`), and `serde_json` without `arbitrary_precision` keeps only the value, so
/// this writes the value's shortest form (`1.5`, `100`). An agent writes its strings as strings.
pub(super) fn string(value: Option<&Value>) -> Read<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(Value::Number(number)) => Ok(Some(number_text(number))),
        Some(Value::Bool(flag)) => Ok(Some(flag.to_string())),
        Some(Value::Array(_) | Value::Object(_)) => Err(Unreadable::new("not a string")),
    }
}

fn number_text(number: &Number) -> String {
    number.to_string()
}

/// A primitive `int`: what Jackson reads as no value — `null`, absent, `""`, a blank string, the
/// text `"null"` — is `0`.
pub(super) fn int(value: Option<&Value>) -> Read<i32> {
    integer(value).map(Option::unwrap_or_default)
}

/// A `java.lang.Integer`: `None` for what Jackson reads as no value.
///
/// A floating-point number is cut toward zero once it is within range (`12.7` is `12`, `2147483647.9`
/// is refused); a string is trimmed and read as `Integer.parseInt` reads it — a sign, then digits.
/// **ASCII digits only**: `Integer.parseInt` also reads every other Unicode digit (`"١٢"` is 12 to the
/// JVM), which this refuses; no executor writes a line number in Arabic-Indic digits.
pub(super) fn integer(value: Option<&Value>) -> Read<Option<i32>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number_as_int(number).map(Some),
        Some(Value::String(text)) => {
            let trimmed = java_trim(text);
            if trimmed.is_empty() || trimmed == "null" {
                Ok(None)
            } else {
                parse_int(trimmed).map(Some)
            }
        }
        Some(Value::Bool(_)) => Err(Unreadable::new("a boolean where an int is expected")),
        Some(Value::Array(_) | Value::Object(_)) => Err(Unreadable::new("not an int")),
    }
}

fn number_as_int(number: &Number) -> Read<i32> {
    let out_of_range = || Unreadable::new("numeric value out of range of int");
    if let Some(whole) = number.as_i64() {
        return i32::try_from(whole).map_err(|_| out_of_range());
    }
    if number.is_u64() {
        return Err(out_of_range());
    }
    let real = number.as_f64().ok_or_else(out_of_range)?;
    // Jackson's `getValueAsInt` compares the double with the int range before casting.
    if real < f64::from(i32::MIN) || real > f64::from(i32::MAX) {
        return Err(out_of_range());
    }
    // Within range, `as` truncates toward zero exactly as the JVM's `(int)` does.
    #[allow(clippy::cast_possible_truncation)]
    Ok(real.trunc() as i32)
}

fn parse_int(text: &str) -> Read<i32> {
    let not_an_int = || Unreadable::new("not a valid int value");
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(not_an_int());
    }
    // Accumulated negatively, as `Integer.parseInt` does, so `-2147483648` is read and `2147483648`
    // is not.
    digits
        .bytes()
        .try_fold(0_i32, |sum, digit| {
            sum.checked_mul(10)?.checked_sub(i32::from(digit - b'0'))
        })
        .and_then(|negated| {
            if negative {
                Some(negated)
            } else {
                negated.checked_neg()
            }
        })
        .ok_or_else(|| Unreadable::new("numeric value out of range of int"))
}

/// A primitive `boolean`: `null`, absent, `""`, a blank string and `"null"` are `false`; an integer
/// is `true` unless it is `0`; a string is trimmed and must be `true`, `True`, `TRUE`, `false`,
/// `False` or `FALSE`.
pub(super) fn boolean(value: Option<&Value>) -> Read<bool> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(Value::Number(number)) => match (number.as_i64(), number.is_u64()) {
            (Some(whole), _) => Ok(whole != 0),
            (None, true) => Ok(true),
            (None, false) => Err(Unreadable::new(
                "a floating-point number where a boolean is expected",
            )),
        },
        Some(Value::String(text)) => match java_trim(text) {
            "" | "null" | "false" | "False" | "FALSE" => Ok(false),
            "true" | "True" | "TRUE" => Ok(true),
            _ => Err(Unreadable::new("not a boolean")),
        },
        Some(Value::Array(_) | Value::Object(_)) => Err(Unreadable::new("not a boolean")),
    }
}

/// A Java enumeration with Jackson's default reading — no `@JsonCreator`: the constant's **name**,
/// exactly, or once trimmed; or its **ordinal**, as a number or as a one-digit string (`"05"` is not
/// one). `names` are the constants in declaration order; the answer is the index of the one read.
pub(super) fn enumeration(value: Option<&Value>, names: &[&str]) -> Read<Option<usize>> {
    let unknown = || Unreadable::new("not one of the values accepted for the enum");
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let position = |name: &str| names.iter().position(|n| *n == name);
            if let Some(index) = position(text) {
                return Ok(Some(index));
            }
            let trimmed = java_trim(text);
            if trimmed.is_empty() {
                return Err(Unreadable::new("an empty string where an enum is expected"));
            }
            if let Some(index) = position(trimmed) {
                return Ok(Some(index));
            }
            match trimmed.as_bytes() {
                [digit @ b'0'..=b'9'] => Some(usize::from(digit - b'0'))
                    .filter(|index| *index < names.len())
                    .map(Some)
                    .ok_or_else(unknown),
                _ => Err(unknown()),
            }
        }
        // A floating-point number is refused, `-0` with it: `serde_json` reads `-0` as -0.0.
        Some(Value::Number(number)) => number
            .as_i64()
            .and_then(|index| usize::try_from(index).ok())
            .filter(|index| *index < names.len())
            .map(Some)
            .ok_or_else(|| Unreadable::new("an enum index outside the legal range")),
        Some(Value::Bool(_) | Value::Array(_) | Value::Object(_)) => {
            Err(Unreadable::new("not an enum value"))
        }
    }
}

/// An enumeration read through a `@JsonCreator` taking a `String`: the value as Jackson coerces it to
/// a string — a number or a boolean as its text, an object or an array refused.
pub(super) fn creator_string(value: Option<&Value>) -> Read<Option<String>> {
    string(value)
}

/// Jackson's `JsonNode.asText(null)` on a node reached by `path(…)`: absent and `null` are `None`, a
/// string is itself, a number and a boolean their text, an object or an array the empty string.
pub(crate) fn as_text(node: Option<&Value>) -> Option<String> {
    match node {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Bool(flag)) => Some(flag.to_string()),
        Some(Value::Number(number)) => Some(java_number_text(number)),
        Some(Value::Array(_) | Value::Object(_)) => Some(String::new()),
    }
}

/// A number as a Jackson tree prints it: an integral one as it is, a floating-point one as
/// `Double.toString` does (`1.0E7`, `2.5`, `1.0E-4`).
///
/// An integer beyond 64 bits differs: Jackson keeps it whole (`BigIntegerNode`), `serde_json` reads it
/// as a double.
pub(crate) fn java_number_text(number: &Number) -> String {
    match (number.as_i64(), number.as_u64(), number.as_f64()) {
        (Some(whole), _, _) => whole.to_string(),
        (None, Some(whole), _) => whole.to_string(),
        (None, None, Some(real)) => java_double_text(real),
        (None, None, None) => number.to_string(),
    }
}

/// `Double.toString`: the shortest decimal that reads back as the same double, written plainly with
/// at least one fraction digit between 10⁻³ and 10⁷, and as `d.dddE±n` outside.
///
/// Subnormals are not covered: for one whose shortest decimal has a single digit, the JDK prefers a
/// closer two-digit one (`4.9E-324` for `Double.MIN_VALUE`, where this writes `5.0E-324`).
#[must_use]
pub(crate) fn java_double_text(value: f64) -> String {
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
pub(crate) struct Decimal {
    pub negative: bool,
    /// Significant digits, no leading or trailing zero.
    pub digits: String,
    /// The value is `d₁.d₂d₃… × 10^exponent`.
    pub exponent: i32,
}

impl Decimal {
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

/// A value written as Jackson's `JsonNode.toString()` writes it: compact, strings escaped as
/// [`write_string`] does, floating-point numbers as `Double.toString`.
///
/// **The members of an object come out in `serde_json`'s order** — sorted by key without its
/// `preserve_order` feature, where Jackson keeps the document's. The values are the same document.
pub(crate) fn write_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => out.push_str(&java_number_text(number)),
        Value::String(text) => write_string(out, text),
        Value::Array(values) => {
            out.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, value);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (index, (name, value)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(out, name);
                out.push(':');
                write_value(out, value);
            }
            out.push('}');
        }
    }
}

/// A JSON string as Jackson's generator writes it: `"` and `\` escaped, `\b \f \n \r \t` short, every
/// other control character as `\u00XX` **in upper case** (where `serde_json` writes lower case), and
/// everything else — DEL, U+2028, `/`, `<` — as it is.
pub(crate) fn write_string(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if u32::from(control) < 0x20 => {
                let code = u32::from(control);
                out.push_str("\\u00");
                out.push(char::from(HEX[(code >> 4) as usize]));
                out.push(char::from(HEX[(code & 0xF) as usize]));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_primitive_int_reads_what_jackson_reads() {
        let read = |v: Value| int(Some(&v)).ok();
        assert_eq!(read(json!(null)), Some(0));
        assert_eq!(int(None).ok(), Some(0));
        assert_eq!(read(json!("")), Some(0));
        assert_eq!(read(json!("  ")), Some(0));
        assert_eq!(read(json!("null")), Some(0));
        assert_eq!(read(json!(" 12 ")), Some(12));
        assert_eq!(read(json!("+5")), Some(5));
        assert_eq!(read(json!("-0")), Some(0));
        assert_eq!(read(json!("0000000000012")), Some(12));
        assert_eq!(read(json!("-2147483648")), Some(i32::MIN));
        assert_eq!(read(json!(12.7)), Some(12));
        assert_eq!(read(json!(-12.7)), Some(-12));
        assert_eq!(read(json!(-0.9)), Some(0));
        assert_eq!(read(json!(2_147_483_647.0)), Some(i32::MAX));
        for refused in [
            json!("12.7"),
            json!("7."),
            json!("0x10"),
            json!("- 1"),
            json!("1 2"),
            json!("NaN"),
            json!("2147483648"),
            json!(true),
            json!([]),
            json!([5]),
            json!({}),
            json!(3_000_000_000_i64),
            json!(2_147_483_647.9),
            json!(-2_147_483_648.5),
        ] {
            assert_eq!(int(Some(&refused)).ok(), None, "{refused}");
        }
    }

    #[test]
    fn an_enum_reads_its_name_or_its_ordinal() {
        let names = ["A", "B", "C"];
        let read = |v: Value| enumeration(Some(&v), &names).ok();
        assert_eq!(read(json!("B")), Some(Some(1)));
        assert_eq!(read(json!(" B ")), Some(Some(1)));
        assert_eq!(read(json!(2)), Some(Some(2)));
        assert_eq!(read(json!("2")), Some(Some(2)));
        assert_eq!(read(json!(" 2")), Some(Some(2)));
        assert_eq!(read(json!(null)), Some(None));
        for refused in [
            json!("b"),
            json!(""),
            json!("  "),
            json!("02"),
            json!("3"),
            json!(3),
            json!(-1),
            json!(1.0),
            json!(true),
            json!(["A"]),
        ] {
            assert_eq!(read(refused.clone()), None, "{refused}");
        }
    }

    #[test]
    fn strings_are_escaped_as_jackson_escapes_them() {
        let mut out = String::new();
        write_string(
            &mut out,
            "q\"\\\u{1}\u{1f}\u{8}\u{c}\n\r\t\u{7f}é\u{2028}/😀<>'",
        );
        assert_eq!(
            out,
            "\"q\\\"\\\\\\u0001\\u001F\\b\\f\\n\\r\\t\u{7f}é\u{2028}/😀<>'\""
        );
    }
}
