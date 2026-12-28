//! A moment on the UTC time line — the one time type every crate names.
//!
//! **Ours, not a library's.** chrono was declared unmaintained (RUSTSEC-2026-0543) with every crate
//! of the workspace naming `DateTime<Utc>` in its signatures; the `time` crate replaced it, and this
//! type keeps the next such change inside one file. It also carries the two ways the Java side
//! writes an instant, which a client or a hash reads character for character:
//!
//! - [`Instant::java_string`] — `Instant.toString()` and Jackson's `ISO_INSTANT`: the fraction in
//!   groups of three digits, the shortest that is exact (`…:00Z`, `…:00.100Z`, `…:00.123400Z`). It is
//!   also how an `Instant` serialises.
//! - [`Instant::canonical_millis`] — `appendInstant(3)`: exactly three digits, truncated, the form the
//!   audit chain hashes.
//!
//! The columns keep microseconds, so values read back compare equal only once truncated to them;
//! [`Instant::truncated_to_micros`] is what the server's clock hands out.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::{Add, AddAssign, Sub};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// A length of time.
pub type Duration = time::Duration;

/// A UTC instant. Always held at offset zero, so two equal moments are equal values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(OffsetDateTime);

/// A text that is not an RFC 3339 instant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not an RFC 3339 instant: {0}")]
pub struct UnreadableInstant(String);

impl Instant {
    /// The Unix epoch.
    pub const EPOCH: Self = Self(OffsetDateTime::UNIX_EPOCH);

    /// The system clock. Only a clock calls this — the domain takes its moment as a parameter.
    ///
    /// Absent from the browser build: on `wasm32-unknown-unknown` `SystemTime::now` panics, so the
    /// interface calling it would compile and then die in the browser. Without it, it fails to compile.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    #[must_use]
    pub fn from_unix_millis(millis: i64) -> Option<Self> {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000)
            .ok()
            .map(Self)
    }

    /// `2026-01-01T00:00:00Z`, `…+02:00`, any fraction: read and moved to UTC.
    pub fn parse(text: &str) -> Result<Self, UnreadableInstant> {
        OffsetDateTime::parse(text, &Rfc3339)
            .map(Self::from)
            .map_err(|_| UnreadableInstant(text.chars().take(64).collect()))
    }

    /// A calendar date and time in UTC, for fixtures and tests.
    #[must_use]
    pub fn utc(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Option<Self> {
        let month = time::Month::try_from(month).ok()?;
        let date = time::Date::from_calendar_date(year, month, day).ok()?;
        let time = time::Time::from_hms(hour, minute, second).ok()?;
        Some(Self(date.with_time(time).assume_utc()))
    }

    #[must_use]
    pub fn unix_millis(self) -> i64 {
        i64::try_from(self.0.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
    }

    #[must_use]
    pub fn subsec_nanos(self) -> u32 {
        self.0.nanosecond()
    }

    /// Down to the microsecond the columns keep.
    #[must_use]
    pub fn truncated_to_micros(self) -> Self {
        let nanos = self.0.nanosecond();
        self.0
            .replace_nanosecond(nanos - nanos % 1_000)
            .map_or(self, Self)
    }

    /// Down to the second — how a message a person reads quotes an instant.
    #[must_use]
    pub fn truncated_to_seconds(self) -> Self {
        self.0.replace_nanosecond(0).map_or(self, Self)
    }

    /// The value a driver binds.
    #[must_use]
    pub const fn offset_date_time(self) -> OffsetDateTime {
        self.0
    }

    /// `YYYY-MM-DDTHH:MM:SS`, the part every form shares.
    fn seconds(self) -> String {
        let (d, t) = (self.0.date(), self.0.time());
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            d.year(),
            u8::from(d.month()),
            d.day(),
            t.hour(),
            t.minute(),
            t.second()
        )
    }

    /// Java's `Instant.toString()` — see the module documentation.
    #[must_use]
    pub fn java_string(self) -> String {
        let base = self.seconds();
        let nanos = self.0.nanosecond();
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

    /// Java's `appendInstant(3)`: three digits, truncated — the audit chain's form.
    #[must_use]
    pub fn canonical_millis(self) -> String {
        format!("{}.{:03}Z", self.seconds(), self.0.nanosecond() / 1_000_000)
    }

    /// `YYYY-MM-DD HH:MM:SS`, for a screen.
    #[must_use]
    pub fn display_seconds(self) -> String {
        self.seconds().replace('T', " ")
    }
}

impl From<OffsetDateTime> for Instant {
    fn from(value: OffsetDateTime) -> Self {
        Self(value.to_offset(UtcOffset::UTC))
    }
}

impl From<Instant> for OffsetDateTime {
    fn from(value: Instant) -> Self {
        value.0
    }
}

impl Add<Duration> for Instant {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self {
        Self(self.0 + rhs)
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, rhs: Duration) {
        self.0 += rhs;
    }
}

impl Sub<Duration> for Instant {
    type Output = Self;

    fn sub(self, rhs: Duration) -> Self {
        Self(self.0 - rhs)
    }
}

impl Sub for Instant {
    type Output = Duration;

    fn sub(self, rhs: Self) -> Duration {
        self.0 - rhs.0
    }
}

impl fmt::Display for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.java_string())
    }
}

impl fmt::Debug for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Instant({})", self.java_string())
    }
}

impl Serialize for Instant {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.java_string())
    }
}

impl<'de> Deserialize<'de> for Instant {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The contract's shape of what `Serialize` writes above: Java's `Instant.toString()`, an RFC 3339 date-time.
#[cfg(feature = "schema")]
impl schemars::JsonSchema for Instant {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Instant".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "format": "date-time"})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_and_arithmetic() {
        let at = Instant::parse("2026-03-04T05:06:07.123456789+02:00").expect("rfc 3339");
        assert_eq!(
            at.java_string(),
            "2026-03-04T03:06:07.123456789Z",
            "moved to UTC"
        );
        assert_eq!(
            at.canonical_millis(),
            "2026-03-04T03:06:07.123Z",
            "truncated, not rounded"
        );
        assert_eq!(
            at.truncated_to_micros().java_string(),
            "2026-03-04T03:06:07.123456Z"
        );
        assert_eq!(at.display_seconds(), "2026-03-04 03:06:07");
        let base = Instant::utc(2026, 1, 1, 0, 0, 0).expect("date");
        assert_eq!((base + Duration::minutes(90)) - base, Duration::minutes(90));
        assert_eq!(Instant::from_unix_millis(base.unix_millis()), Some(base));
        assert_eq!(serde_json_roundtrip(base), base);
    }

    fn serde_json_roundtrip(at: Instant) -> Instant {
        let text = serde_json::to_string(&at).expect("serialise");
        assert_eq!(text, "\"2026-01-01T00:00:00Z\"");
        serde_json::from_str(&text).expect("deserialise")
    }
}
