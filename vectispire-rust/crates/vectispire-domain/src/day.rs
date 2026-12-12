//! A calendar day in UTC — the bucket of every series here. Not the server's zone: two instances in
//! two zones must draw the same chart.

use serde::{Serialize, Serializer};
use std::fmt;
use vectispire_kernel::instant::{Duration, Instant};

/// One UTC calendar day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(time::Date);

impl Day {
    /// The day `at` falls on, in UTC.
    #[must_use]
    pub fn of(at: Instant) -> Self {
        Self(at.offset_date_time().date())
    }

    /// Its first instant, midnight UTC.
    #[must_use]
    pub fn start(self) -> Instant {
        Instant::from(self.0.midnight().assume_utc())
    }

    /// The day after — the same day at the end of the calendar `time` represents.
    #[must_use]
    pub fn next(self) -> Self {
        Self(self.0.next_day().unwrap_or(self.0))
    }

    /// `days` days earlier, or the first day `time` represents.
    #[must_use]
    pub fn minus_days(self, days: i64) -> Self {
        Self(
            self.0
                .checked_sub(Duration::days(days))
                .unwrap_or(time::Date::MIN),
        )
    }

    /// The Monday of its week — `with(TemporalAdjusters.previousOrSame(MONDAY))`: the weekly report's and
    /// the checklist reminders' week.
    #[must_use]
    pub fn monday(self) -> Self {
        self.minus_days(i64::from(self.0.weekday().number_days_from_monday()))
    }

    /// Every day from `self` to `last`, both included.
    pub fn through(self, last: Self) -> impl Iterator<Item = Self> {
        std::iter::successors(Some(self), move |day| {
            (*day < last && day.next() != *day).then(|| day.next())
        })
        .take_while(move |day| *day <= last)
    }

    /// `YearMonth.toString()`: `2026-08`.
    #[must_use]
    pub fn year_month(self) -> String {
        format!("{:04}-{:02}", self.0.year(), u8::from(self.0.month()))
    }
}

impl fmt::Display for Day {
    /// `LocalDate.toString()`: `2026-08-25`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}",
            self.0.year(),
            u8::from(self.0.month()),
            self.0.day()
        )
    }
}

impl Serialize for Day {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Day {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Instant::parse(&format!("{text}T00:00:00Z"))
            .map(Self::of)
            .map_err(serde::de::Error::custom)
    }
}

/// The contract's shape of what `Serialize` writes above: `YYYY-MM-DD`.
#[cfg(feature = "schema")]
impl schemars::JsonSchema for Day {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Day".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "format": "date"})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_day_is_utc_and_walks_inclusively() {
        let late = Instant::utc(2026, 2, 28, 23, 30, 0).expect("instant");
        let day = Day::of(late);
        assert_eq!(day.to_string(), "2026-02-28");
        assert_eq!(day.next().to_string(), "2026-03-01");
        assert_eq!(
            day.start(),
            Instant::utc(2026, 2, 28, 0, 0, 0).expect("instant")
        );
        assert_eq!(day.minus_days(28).to_string(), "2026-01-31");
        assert_eq!(day.through(day.next().next()).count(), 3);
        assert_eq!(day.through(day).count(), 1);
        assert_eq!(day.year_month(), "2026-02");
    }
}
