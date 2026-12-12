//! The backlog over time — Java's `BacklogTrend` and `GET /api/v1/dashboard/trends`.
//!
//! **All the date arithmetic is here, not in SQL**: two engines spell date truncation two ways, and the
//! grouped query that is wrong would be wrong on the engine nobody develops on. The store returns two
//! instants per issue; the days are counted in a pure function.
//!
//! The conventions, each a choice somebody would make differently: a bucket is a **UTC** calendar day;
//! "open" means open **at the end** of the day; the mean time to resolve covers what was resolved **in
//! the window** — `null`, never zero, when nothing was.

use crate::day::Day;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;

/// The days a series may cover — asked, defaulted, refused outside its bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowDays(u32);

/// A window outside its bounds. The screen offers its few choices; anything else is a client's bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("days must be between {min} and {max}.")]
pub struct WindowRefused {
    pub min: u32,
    pub max: u32,
}

impl WindowDays {
    /// The longest series drawn: the window is also the number of days walked over every issue.
    pub const MAX: u32 = 365;

    /// `days`, or `default` when absent; refused outside `min..=MAX`.
    ///
    /// # Errors
    /// [`WindowRefused`] for a value outside the bounds.
    pub fn parse(days: Option<i64>, default: u32, min: u32) -> Result<Self, WindowRefused> {
        let refused = WindowRefused {
            min,
            max: Self::MAX,
        };
        match days {
            None => Ok(Self(default)),
            Some(days) => u32::try_from(days)
                .ok()
                .filter(|d| (min..=Self::MAX).contains(d))
                .map(Self)
                .ok_or(refused),
        }
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// One issue's life, as the two columns it already has. `resolved_at` is `None` while open — never an
/// epoch sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lifespan {
    pub first_seen: Option<Instant>,
    pub resolved_at: Option<Instant>,
}

/// One day of the series.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TrendPoint {
    /// An ISO date, UTC.
    pub day: Day,
    /// Open at the end of the day.
    pub open: u64,
    pub opened: u64,
    pub resolved: u64,
}

/// `GET /api/v1/dashboard/trends`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Trends {
    pub points: Vec<TrendPoint>,
    /// `null` when nothing was resolved in the window — not zero, which reads as "fixed the day it
    /// appeared".
    pub mean_days_to_resolve: Option<f64>,
    /// The population behind the mean.
    pub resolved_in_window: u64,
    /// The day this installation's grades changed formula (decision 0036, written by V69), or `null`.
    pub score_formula_changed_on: Option<Day>,
}

fn within(moment: Instant, start: Instant, end: Instant) -> bool {
    moment >= start && moment < end
}

const SECONDS_PER_DAY: f64 = 86_400.0;

/// `BacklogTrend.over` with the window ending on `today`: `window` days, both ends included.
#[must_use]
pub fn over(
    lifespans: &[Lifespan],
    today: Day,
    window: WindowDays,
    formula_changed_on: Option<Day>,
) -> Trends {
    let from = today.minus_days(i64::from(window.get()) - 1);
    let points = from
        .through(today)
        .map(|day| {
            let (start, end) = (day.start(), day.next().start());
            let mut point = TrendPoint {
                day,
                open: 0,
                opened: 0,
                resolved: 0,
            };
            for issue in lifespans {
                // A row with no first sighting cannot be placed on the axis.
                let Some(first_seen) = issue.first_seen else {
                    continue;
                };
                if within(first_seen, start, end) {
                    point.opened += 1;
                }
                if issue.resolved_at.is_some_and(|r| within(r, start, end)) {
                    point.resolved += 1;
                }
                if first_seen < end && issue.resolved_at.is_none_or(|r| r >= end) {
                    point.open += 1;
                }
            }
            point
        })
        .collect();

    let (start, end) = (from.start(), today.next().start());
    let resolved: Vec<f64> = lifespans
        .iter()
        .filter_map(|issue| {
            let (first, resolved) = (issue.first_seen?, issue.resolved_at?);
            within(resolved, start, end).then(|| {
                // Clamped at zero: a resolution before the sighting is bad data, and a negative age
                // would read as an improvement.
                #[allow(clippy::cast_precision_loss)]
                let seconds = (resolved - first).whole_seconds().max(0) as f64;
                seconds / SECONDS_PER_DAY
            })
        })
        .collect();
    #[allow(clippy::cast_precision_loss)]
    let mean = (!resolved.is_empty()).then(|| resolved.iter().sum::<f64>() / resolved.len() as f64);
    Trends {
        points,
        mean_days_to_resolve: mean,
        resolved_in_window: u64::try_from(resolved.len()).unwrap_or(u64::MAX),
        score_formula_changed_on: formula_changed_on,
    }
}

/// The internal row V69 writes at the upgrade to 0.11.0, where there were grades.
pub const SCORE_FORMULA_CHANGED_ON: &str = "internal.scorecard_formula_changed_on";

/// The stored day, trimmed — or nothing for a row that does not read as a date (edited by hand): no
/// line rather than a line on a wrong day.
#[must_use]
pub fn formula_changed_on(stored: Option<&str>) -> Option<Day> {
    let text = vectispire_kernel::text::java_trim(stored?);
    let well_formed = text.len() == 10
        && text.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    if !well_formed {
        return None;
    }
    Instant::parse(&format!("{text}T00:00:00Z"))
        .ok()
        .map(Day::of)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: u8, hour: u8) -> Instant {
        Instant::utc(2026, 3, day, hour, 0, 0).expect("instant")
    }

    #[test]
    fn open_counts_at_the_end_of_the_day_and_the_mean_is_absent_when_nothing_resolved() {
        let issues = [
            Lifespan {
                first_seen: Some(at(1, 23)),
                resolved_at: Some(at(3, 1)),
            },
            Lifespan {
                first_seen: Some(at(2, 10)),
                resolved_at: None,
            },
            Lifespan {
                first_seen: None,
                resolved_at: None,
            },
        ];
        let window = WindowDays::parse(Some(3), 90, 1).expect("window");
        let trends = over(&issues, Day::of(at(3, 12)), window, None);
        let open: Vec<u64> = trends.points.iter().map(|p| p.open).collect();
        assert_eq!(open, vec![1, 2, 1]);
        assert_eq!(trends.points[0].day.to_string(), "2026-03-01");
        assert_eq!(trends.resolved_in_window, 1);
        let mean = trends.mean_days_to_resolve.expect("one resolution");
        assert!((mean - 26.0 / 24.0).abs() < 1e-12);

        let quiet = over(&issues[1..], Day::of(at(3, 12)), window, None);
        assert_eq!(quiet.mean_days_to_resolve, None);
    }

    #[test]
    fn a_window_outside_its_bounds_is_refused_and_a_hand_edited_day_draws_nothing() {
        assert_eq!(WindowDays::parse(None, 90, 1).map(WindowDays::get), Ok(90));
        assert!(WindowDays::parse(Some(0), 90, 1).is_err());
        assert!(WindowDays::parse(Some(366), 90, 1).is_err());
        assert_eq!(
            WindowDays::parse(Some(6), 30, 7).map_err(|e| e.to_string()),
            Err("days must be between 7 and 365.".into())
        );
        assert_eq!(
            formula_changed_on(Some(" 2026-10-03 ")).map(|d| d.to_string()),
            Some("2026-10-03".into())
        );
        assert_eq!(formula_changed_on(Some("03/10/2026")), None);
        assert_eq!(formula_changed_on(Some("2026-13-40")), None);
        assert_eq!(formula_changed_on(None), None);
    }
}
