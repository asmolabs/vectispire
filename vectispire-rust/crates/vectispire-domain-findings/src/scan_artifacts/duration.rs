//! A scan's duration as `ScanArtifacts.duration` carries it — `@JsonFormat(shape = STRING) Duration`,
//! read by `JavaTimeModule`'s `DurationDeserializer` — and as the scan keeps it: `Duration.toMillis()`
//! in `t_scan.duration_ms`.
//!
//! **Two forms, both an agent's**: ISO-8601 text (`PT12.345S`), which the contract publishes, and a
//! number of seconds (`12.345000000`), which agents wrote before the contract was pinned.

use super::Unreadable;
use super::jackson::Read;
use serde_json::{Number, Value};
use vectispire_kernel::jackson_json::Decimal;
use vectispire_kernel::text::java_trim;

/// How long a scan took, as the milliseconds `Duration.toMillis()` gives — cut toward zero, so
/// `PT0.0009S` and `-PT0.0009S` are both `0`.
///
/// Holding one means the JVM would have stored it: a duration whose milliseconds do not fit a `long`
/// made `toMillis` throw — a 500, after Jackson had read it — and is refused when read here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScanDuration {
    millis: i64,
}

impl ScanDuration {
    #[must_use]
    pub const fn from_millis(millis: i64) -> Self {
        Self { millis }
    }

    /// The column's value.
    #[must_use]
    pub const fn millis(self) -> i64 {
        self.millis
    }

    /// `Duration.parse(text).toMillis()`; `None` where either throws.
    ///
    /// `[-+]?P(nD)?(T(nH)?(nM)?(n([.,]f{0,9})?S)?)?`, case-insensitive, every `n` signed: what the JDK
    /// accepts, including its one quirk — a `T` with no time after it is refused only when it is an
    /// upper-case `T` (`P1DT` is refused, `P1Dt` is a day), because `Duration.parse` compares the
    /// character with `'T'` alone.
    #[must_use]
    pub fn from_iso8601(text: &str) -> Option<Self> {
        Iso::parse(text)?.millis().map(Self::from_millis)
    }

    /// `Duration.ofMillis(millis).toString()` — what the agent writes in `duration`, the contract's
    /// `format: duration`. **A protocol value**: proven against the JVM (`parity/AgentWire.java`).
    ///
    /// Java's form: `PT0S` for zero; hours and minutes only when not zero; the seconds with the
    /// fraction's trailing zeros cut; and a negative fraction carried as `-0.5S` rather than
    /// `-1.5S`, from a whole-second count rounded toward zero.
    #[must_use]
    pub fn to_iso8601(self) -> String {
        if self.millis == 0 {
            return "PT0S".to_owned();
        }
        let seconds = self.millis.div_euclid(1000);
        let nanos = self.millis.rem_euclid(1000) * 1_000_000;
        // Java's `effectiveTotalSecs`: a negative duration with a fraction counts one second fewer.
        let total = if seconds < 0 && nanos > 0 {
            seconds + 1
        } else {
            seconds
        };
        let (hours, minutes, secs) = (total / 3600, (total % 3600) / 60, total % 60);
        let mut out = String::from("PT");
        if hours != 0 {
            out.push_str(&format!("{hours}H"));
        }
        if minutes != 0 {
            out.push_str(&format!("{minutes}M"));
        }
        if secs == 0 && nanos == 0 && out.len() > 2 {
            return out;
        }
        if seconds < 0 && nanos > 0 && secs == 0 {
            out.push_str("-0");
        } else {
            out.push_str(&secs.to_string());
        }
        if nanos > 0 {
            // Java appends `nanos + 10⁹` (or `2·10⁹ − nanos` when negative), cuts the trailing zeros,
            // and overwrites the leading digit with the point.
            let fraction = if seconds < 0 {
                2_000_000_000 - nanos
            } else {
                nanos + 1_000_000_000
            };
            let fraction = fraction.to_string();
            let fraction = fraction.trim_end_matches('0');
            out.push('.');
            out.push_str(fraction.get(1..).unwrap_or_default());
        }
        out.push('S');
        out
    }

    /// A JSON number of seconds, as `DurationDeserializer` reads one: an integer through
    /// `Duration.ofSeconds`, a decimal to the nanosecond and cut toward zero.
    fn from_seconds(number: &Number) -> Option<Self> {
        if let Some(seconds) = number.as_i64() {
            return seconds.checked_mul(1000).map(Self::from_millis);
        }
        if number.is_u64() {
            // Beyond a `long`: Jackson refuses it.
            return None;
        }
        let seconds = number.as_f64()?;
        if seconds == 0.0 {
            return Some(Self::from_millis(0));
        }
        // **The decimal, not the double.** `12.345` is the double 12.3449999…, whose milliseconds
        // would cut to 12344 where the JVM, reading a `BigDecimal`, stores 12345. The shortest
        // decimal that reads back as the double is the text an agent wrote for every value of up to
        // fifteen significant digits — and Jackson writes nine fraction digits at most.
        let decimal = Decimal::of(seconds);
        let digits: i128 = decimal.digits.parse().ok()?;
        let length = i32::try_from(decimal.digits.len()).ok()?;
        // milliseconds = digits × 10^(exponent − (length − 1) + 3), cut toward zero.
        let shift = decimal.exponent - (length - 1) + 3;
        let millis = if shift >= 0 {
            // Past 10^19 seconds no `long` holds the milliseconds; stop before i128 would overflow.
            if decimal.exponent >= 19 {
                return None;
            }
            digits.checked_mul(10_i128.checked_pow(u32::try_from(shift).ok()?)?)?
        } else {
            10_i128
                .checked_pow(u32::try_from(-shift).ok()?)
                .map_or(0, |divisor| digits / divisor)
        };
        let millis = if decimal.negative { -millis } else { millis };
        i64::try_from(millis).ok().map(Self::from_millis)
    }
}

/// The `duration` field: absent or `null` is no duration, and so is a blank string — Jackson trims
/// the text and reads an empty one as `null`.
pub(super) fn read(value: Option<&Value>) -> Read<Option<ScanDuration>> {
    let unreadable = || Unreadable::new("not a duration, or one whose milliseconds overflow");
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = java_trim(text);
            if trimmed.is_empty() {
                Ok(None)
            } else {
                ScanDuration::from_iso8601(trimmed)
                    .map(Some)
                    .ok_or_else(unreadable)
            }
        }
        Some(Value::Number(number)) => ScanDuration::from_seconds(number)
            .map(Some)
            .ok_or_else(unreadable),
        Some(Value::Bool(_) | Value::Array(_) | Value::Object(_)) => Err(unreadable()),
    }
}

/// `Duration.parse`, step by step, with its overflow checks in its order.
struct Iso {
    negate: bool,
    /// `days·86400 + hours·3600 + minutes·60 + seconds`, each product and sum checked as a `long`.
    seconds: i64,
    /// The fraction, signed like the seconds' own sign: `PT-0.5S` is −0.5 s.
    nanos: i64,
}

impl Iso {
    fn parse(text: &str) -> Option<Self> {
        let mut cursor = Cursor {
            text: text.as_bytes(),
        };
        let negate = match cursor.peek() {
            Some(b'-') => {
                cursor.advance();
                true
            }
            Some(b'+') => {
                cursor.advance();
                false
            }
            _ => false,
        };
        if !cursor.eat_letter(b'P') {
            return None;
        }
        let days = cursor.number_before(b'D', &[]);
        let mut hours = None;
        let mut minutes = None;
        let mut seconds = None;
        if let Some(t) = cursor.peek().filter(|c| c.eq_ignore_ascii_case(&b'T')) {
            cursor.advance();
            hours = cursor.number_before(b'H', &[]);
            minutes = cursor.number_before(b'M', &[]);
            seconds = cursor.number_before(b'S', b".,");
            // The JDK's `charMatch(text, …, 'T')`: case-sensitive, unlike the pattern.
            if t == b'T' && hours.is_none() && minutes.is_none() && seconds.is_none() {
                return None;
            }
        }
        if !cursor.at_end() {
            return None;
        }
        if days.is_none() && hours.is_none() && minutes.is_none() && seconds.is_none() {
            return None;
        }
        let whole = |field: Option<Field<'_>>, unit: i64| -> Option<i64> {
            field.map_or(Some(0), |f| parse_long(f.number)?.checked_mul(unit))
        };
        let days_as_seconds = whole(days, 86_400)?;
        let hours_as_seconds = whole(hours, 3_600)?;
        let minutes_as_seconds = whole(minutes, 60)?;
        let plain_seconds = whole(seconds, 1)?;
        let nanos = match seconds {
            Some(Field {
                number,
                fraction: Some(fraction),
            }) if !fraction.is_empty() => {
                // As if padded with zeros to nine digits.
                let value = fraction
                    .iter()
                    .chain(std::iter::repeat(&b'0'))
                    .take(9)
                    .fold(0_i64, |value, digit| value * 10 + i64::from(digit - b'0'));
                if number.first() == Some(&b'-') {
                    -value
                } else {
                    value
                }
            }
            _ => 0,
        };
        let total = days_as_seconds.checked_add(
            hours_as_seconds.checked_add(minutes_as_seconds.checked_add(plain_seconds)?)?,
        )?;
        Some(Self {
            negate,
            seconds: total,
            nanos,
        })
    }

    /// `ofSeconds(seconds, nanos)`, negated when the text began with `-`, then `toMillis()`.
    fn millis(&self) -> Option<i64> {
        // `ofSeconds` folds the nanoseconds into the seconds with `addExact`.
        self.seconds
            .checked_add(self.nanos.div_euclid(1_000_000_000))?;
        let mut nanos = i128::from(self.seconds) * 1_000_000_000 + i128::from(self.nanos);
        if self.negate {
            nanos = -nanos;
            // `negated()` refuses a result whose seconds need more than 63 bits.
            i64::try_from(nanos.div_euclid(1_000_000_000)).ok()?;
        }
        // `toMillis` cuts toward zero, and throws past a `long`.
        i64::try_from(nanos / 1_000_000).ok()
    }
}

#[derive(Clone, Copy)]
struct Field<'a> {
    /// `[-+]?[0-9]+`
    number: &'a [u8],
    /// `[0-9]{0,9}` after `.` or `,`, for the seconds.
    fraction: Option<&'a [u8]>,
}

struct Cursor<'a> {
    text: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.first().copied()
    }

    fn advance(&mut self) {
        self.text = self.text.get(1..).unwrap_or_default();
    }

    fn at_end(&self) -> bool {
        self.text.is_empty()
    }

    fn eat_letter(&mut self, letter: u8) -> bool {
        let eaten = self.peek().is_some_and(|c| c.eq_ignore_ascii_case(&letter));
        if eaten {
            self.advance();
        }
        eaten
    }

    /// `([-+]?[0-9]+)(?:[.,]([0-9]{0,9}))?<unit>` if it is next; the cursor does not move otherwise —
    /// the pattern's optional groups, which can only start with a sign or a digit.
    fn number_before(&mut self, unit: u8, points: &[u8]) -> Option<Field<'a>> {
        let text = self.text;
        let sign = usize::from(matches!(text.first(), Some(b'-' | b'+')));
        let digits = text[sign..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        let mut end = sign + digits;
        let number = &text[..end];
        let mut fraction = None;
        if text.get(end).is_some_and(|c| points.contains(c)) {
            let start = end + 1;
            let length = text[start..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if length > 9 {
                return None;
            }
            fraction = Some(&text[start..start + length]);
            end = start + length;
        }
        if !text.get(end).is_some_and(|c| c.eq_ignore_ascii_case(&unit)) {
            return None;
        }
        self.text = &text[end + 1..];
        Some(Field { number, fraction })
    }
}

/// `Long.parseLong` on what the pattern let through: a sign, then ASCII digits.
fn parse_long(text: &[u8]) -> Option<i64> {
    std::str::from_utf8(text).ok()?.parse().ok()
}
