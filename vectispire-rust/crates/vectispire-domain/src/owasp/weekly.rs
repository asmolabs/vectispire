//! The grid week by week — Java's `CoverageWeek`, `OwaspWeeklyCoverageService` (what a capture writes) and
//! `OwaspWeeklyHistoryService` (what a reader is answered).
//!
//! **Two sources, said apart.** A week the record captured reads its state and counts from the record,
//! combined over the reader's targets by the grid's own rule ([`super::coverage::across_targets`]). A week
//! before the record — or one it holds nothing of for these targets — is *reconstructed* from the issues'
//! dates: its state and settled count are `null`, never computed now for then. `reopened` is `null` on a
//! week that began before reopenings were recorded (V68), where zero would claim what nobody saw.

use super::coverage::{CATEGORIES, Split, State, across_targets};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vectispire_kernel::instant::{Duration, Instant};

/// How many weeks one request may span: a year. A wider window is refused, not cut.
pub const MAX_WEEKS: i64 = 52;
/// How many weeks a request naming no window reads: a quarter, ending with the current week.
pub const DEFAULT_WEEKS: i64 = 12;
/// How old the current week's capture may be before it is written again.
pub const CAPTURE_INTERVAL: Duration = Duration::hours(6);

/// The Monday at 00:00 UTC of the week `at` falls in — one cut for every reader of a deployment.
#[must_use]
pub fn week_of(at: Instant) -> Instant {
    let date = at.offset_date_time().date();
    let monday = date - Duration::days(i64::from(date.weekday().number_days_from_monday()));
    Instant::from(monday.midnight().assume_utc())
}

/// The first Monday at or after `at`: a week that began before it missed some of it.
#[must_use]
pub fn first_week_from(at: Instant) -> Instant {
    let monday = week_of(at);
    if monday == at {
        monday
    } else {
        monday + Duration::days(7)
    }
}

/// The ISO date of an instant, `YYYY-MM-DD`.
#[must_use]
pub fn day(at: Instant) -> String {
    let date = at.offset_date_time().date();
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

/// A window a reader cannot be answered for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WindowError {
    #[error("{0} must be an ISO date, YYYY-MM-DD: \"{1}\".")]
    Unreadable(&'static str, String),
    #[error("{0} must be a date between 1970 and 9998.")]
    OutOfRange(&'static str),
    #[error("from comes after to.")]
    Backwards,
    #[error("At most {MAX_WEEKS} weeks per request; this one spans {0}.")]
    TooWide(i64),
}

fn parse_day(name: &'static str, raw: &str) -> Result<Instant, WindowError> {
    let trimmed = vectispire_kernel::text::java_trim(raw);
    let unreadable = || WindowError::Unreadable(name, trimmed.chars().take(64).collect());
    let bytes = trimmed.as_bytes();
    let shaped = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    if !shaped {
        return Err(unreadable());
    }
    let number = |range: std::ops::Range<usize>| trimmed[range].parse::<i32>().ok();
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return Err(unreadable());
    };
    let date = u8::try_from(month)
        .ok()
        .and_then(|m| time::Month::try_from(m).ok())
        .and_then(|m| time::Date::from_calendar_date(year, m, u8::try_from(day).ok()?).ok())
        .ok_or_else(unreadable)?;
    if !(1970..=9998).contains(&year) {
        return Err(WindowError::OutOfRange(name));
    }
    Ok(week_of(Instant::from(date.midnight().assume_utc())))
}

/// The Mondays asked for, oldest first: `to` defaults to the current week and is never after it, `from` to
/// [`DEFAULT_WEEKS`] weeks before `to`.
///
/// # Errors
/// An unreadable date, a window running backwards or spanning more than [`MAX_WEEKS`] weeks.
pub fn window(
    from: Option<&str>,
    to: Option<&str>,
    now: Instant,
) -> Result<Vec<Instant>, WindowError> {
    let blank =
        |v: Option<&str>| v.is_none_or(|v| vectispire_kernel::text::java_strip(v).is_empty());
    let current = week_of(now);
    let to = if blank(to) {
        current
    } else {
        parse_day("to", to.unwrap_or_default())?.min(current)
    };
    let from = if blank(from) {
        to - Duration::days(7 * (DEFAULT_WEEKS - 1))
    } else {
        parse_day("from", from.unwrap_or_default())?
    };
    if from > to {
        return Err(WindowError::Backwards);
    }
    let count = (to - from).whole_days() / 7 + 1;
    if count > MAX_WEEKS {
        return Err(WindowError::TooWide(count));
    }
    Ok((0..count).map(|n| from + Duration::days(7 * n)).collect())
}

/// The weekly record summed over a reader's targets: per week, category and recorded state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateCount {
    pub week_start: Instant,
    pub category: String,
    /// The state as stored; one this version does not know is left out of the combination.
    pub state: String,
    pub open: i64,
    pub settled: i64,
    pub captured_at: Instant,
}

/// What the issues' dates say of one category in one week.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flow {
    pub open_at_end: i64,
    pub opened: i64,
    pub resolved: i64,
    pub reopened: i64,
}

impl std::ops::AddAssign for Flow {
    fn add_assign(&mut self, other: Self) {
        self.open_at_end += other.open_at_end;
        self.opened += other.opened;
        self.resolved += other.resolved;
        self.reopened += other.reopened;
    }
}

/// One category in one week.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WeekCategory {
    pub category: String,
    pub title: String,
    /// The recorded state combined over the targets; `null` when not recorded.
    pub state: Option<State>,
    pub open: i64,
    /// `null` on a reconstructed week: the triage of that date is not known.
    pub settled: Option<i64>,
    pub opened: i64,
    pub resolved: i64,
    /// `null` on a week that began before reopenings were recorded.
    pub reopened: Option<i64>,
}

/// One week, ten categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Week {
    /// Its Monday; the week runs to the next Monday at 00:00 UTC, excluded.
    pub week_start: String,
    /// The record holds nothing of this week for these targets.
    pub reconstructed: bool,
    pub captured_at: Option<Instant>,
    /// Categories reading `FINDINGS` or `NO_FINDING` — a scanner looked; `null` when reconstructed.
    pub categories_measured: Option<i64>,
    pub open: i64,
    pub settled: Option<i64>,
    pub opened: i64,
    pub resolved: i64,
    pub reopened: Option<i64>,
    pub categories: Vec<WeekCategory>,
}

/// The weeks, for one reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WeeklyCoverage {
    pub from: String,
    pub to: String,
    pub scope: Option<super::coverage::OwaspScope>,
    /// The Monday of the first week whose `reopened` is known, whether or not it is in the window.
    pub reopened_recorded_from: Option<String>,
    pub weeks: Vec<Week>,
}

/// One week, from what the record holds of it and what the dates say.
#[must_use]
pub fn week(
    start: Instant,
    recorded: &[&StateCount],
    flows: &BTreeMap<String, Flow>,
    reopenings_known: bool,
) -> Week {
    let reconstructed = recorded.is_empty();
    let categories: Vec<WeekCategory> = CATEGORIES
        .iter()
        .map(|(id, title)| {
            let flow = flows.get(*id).copied().unwrap_or_default();
            let reopened = reopenings_known.then_some(flow.reopened);
            if reconstructed {
                return WeekCategory {
                    category: (*id).to_owned(),
                    title: (*title).to_owned(),
                    state: None,
                    open: flow.open_at_end,
                    settled: None,
                    opened: flow.opened,
                    resolved: flow.resolved,
                    reopened,
                };
            }
            let lines: Vec<Split> = recorded
                .iter()
                .filter(|row| row.category == *id)
                .filter_map(|row| {
                    State::from_wire(&row.state).map(|state| Split {
                        id: (*id).to_owned(),
                        state,
                        open: row.open,
                        settled: row.settled,
                    })
                })
                .collect();
            let combined = across_targets(id, &lines);
            WeekCategory {
                category: (*id).to_owned(),
                title: (*title).to_owned(),
                state: combined.as_ref().map(|c| c.state),
                open: combined.as_ref().map_or(0, |c| c.open),
                settled: Some(combined.as_ref().map_or(0, |c| c.settled)),
                opened: flow.opened,
                resolved: flow.resolved,
                reopened,
            }
        })
        .collect();
    let sum = |f: &dyn Fn(&WeekCategory) -> i64| categories.iter().map(f).sum::<i64>();
    Week {
        week_start: day(start),
        reconstructed,
        captured_at: recorded.iter().map(|r| r.captured_at).max(),
        categories_measured: (!reconstructed).then(|| {
            i64::try_from(
                categories
                    .iter()
                    .filter(|c| matches!(c.state, Some(State::Findings | State::NoFinding)))
                    .count(),
            )
            .unwrap_or(i64::MAX)
        }),
        open: sum(&|c| c.open),
        settled: (!reconstructed).then(|| sum(&|c| c.settled.unwrap_or(0))),
        opened: sum(&|c| c.opened),
        resolved: sum(&|c| c.resolved),
        reopened: reopenings_known.then(|| sum(&|c| c.reopened.unwrap_or(0))),
        categories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i32, m: u8, d: u8, h: u8) -> Instant {
        Instant::utc(y, m, d, h, 0, 0).expect("instant")
    }

    #[test]
    fn a_week_is_named_by_its_monday_in_utc() {
        // 2026-06-07 is a Sunday; 2026-06-01 the Monday before it.
        assert_eq!(week_of(at(2026, 6, 7, 23)), at(2026, 6, 1, 0));
        assert_eq!(week_of(at(2026, 6, 1, 0)), at(2026, 6, 1, 0));
        assert_eq!(first_week_from(at(2026, 6, 1, 0)), at(2026, 6, 1, 0));
        assert_eq!(first_week_from(at(2026, 6, 2, 0)), at(2026, 6, 8, 0));
    }

    #[test]
    fn the_window_is_read_as_java_reads_it() {
        let now = at(2026, 6, 3, 10);
        let weeks = window(None, None, now).expect("default");
        assert_eq!(weeks.len(), 12);
        assert_eq!(weeks.last(), Some(&at(2026, 6, 1, 0)));
        assert_eq!(
            window(Some("2026-06-03"), Some("2027-01-01"), now).expect("capped"),
            vec![at(2026, 6, 1, 0)]
        );
        assert_eq!(
            window(Some("2026-6-3"), None, now),
            Err(WindowError::Unreadable("from", "2026-6-3".into()))
        );
        assert_eq!(
            window(Some("2026-02-30"), None, now),
            Err(WindowError::Unreadable("from", "2026-02-30".into()))
        );
        assert_eq!(
            window(Some("1969-12-31"), None, now),
            Err(WindowError::OutOfRange("from"))
        );
        assert_eq!(
            window(Some("2026-06-01"), Some("2026-05-01"), now),
            Err(WindowError::Backwards)
        );
        assert_eq!(
            window(Some("2025-01-01"), None, now),
            Err(WindowError::TooWide(75))
        );
        assert_eq!(
            window(Some("2025-06-09"), None, now).expect("a year").len(),
            52
        );
    }
}
