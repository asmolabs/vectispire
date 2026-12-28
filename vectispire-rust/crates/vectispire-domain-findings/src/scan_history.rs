//! What `GET /api/v1/scans` narrows the history to, beyond the targets the caller sees: statuses, a branch, a
//! period of creation and the scans that opened issues.
//!
//! **Filtered by the server, never by the screen**: the history is read a page at a time, and a filter applied to
//! the twenty rows shown would hide the twenty-first failure behind a "next" that seems to lead nowhere.
//!
//! Every value is checked here and reaches the statement bound, never written into it: a status from the closed
//! list, a branch as text compared for equality, two dates as instants.

use crate::scan::ScanStatus;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_trim;

/// A branch name's ceiling: git allows longer, no forge shows one, and the request cannot make the statement
/// carry an unbounded text.
pub const BRANCH_MAX: usize = 255;

/// The query string's values, as sent.
#[derive(Debug, Clone, Default)]
pub struct ScanHistoryParams<'a> {
    /// Statuses separated by commas: `pending,scanning` is what is still in flight.
    pub status: Option<&'a str>,
    pub branch: Option<&'a str>,
    /// `YYYY-MM-DD`, UTC: the first day of the period, included.
    pub from: Option<&'a str>,
    /// `YYYY-MM-DD`, UTC: the last day of the period, included.
    pub to: Option<&'a str>,
    /// `true`: only the scans that opened at least one issue.
    pub new_issues: bool,
}

/// The narrowing, checked. Empty `statuses`: every status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanHistoryFilter {
    pub statuses: Vec<ScanStatus>,
    pub branch: Option<String>,
    /// Created at or after.
    pub from: Option<Instant>,
    /// Created before — the midnight after the period's last day.
    pub before: Option<Instant>,
    pub with_new_issues: bool,
}

/// Why the narrowing was refused: a 400 naming what is accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScanHistoryError {
    #[error(
        "Unknown status \"{0}\". Expected one or more of: pending, scanning, completed, failed, separated by commas."
    )]
    Status(String),
    #[error("\"branch\" is at most {BRANCH_MAX} characters.")]
    BranchTooLong,
    #[error("\"{0}\" is not a date: expected YYYY-MM-DD, got \"{1}\".")]
    NotADate(&'static str, String),
    #[error("\"to\" comes before \"from\".")]
    Disordered,
}

impl ScanHistoryFilter {
    /// The checked narrowing, or the first value refused.
    pub fn parse(params: &ScanHistoryParams<'_>) -> Result<Self, ScanHistoryError> {
        let statuses = statuses(params.status)?;
        let branch = present(params.branch).map(str::to_owned);
        if branch
            .as_ref()
            .is_some_and(|b| b.chars().count() > BRANCH_MAX)
        {
            return Err(ScanHistoryError::BranchTooLong);
        }
        let from = day("from", params.from)?;
        let last = day("to", params.to)?;
        if let (Some(from), Some(last)) = (from, last)
            && last < from
        {
            return Err(ScanHistoryError::Disordered);
        }
        Ok(Self {
            statuses,
            branch,
            from,
            // The day after the last, checked: `to=9999-12-31` has no next day, and its period ends with time — no
            // bound, rather than the overflow's panic and a 500.
            before: last.and_then(|at| {
                time::OffsetDateTime::from(at)
                    .checked_add(Duration::days(1))
                    .map(Instant::from)
            }),
            with_new_issues: params.new_issues,
        })
    }
}

fn present(raw: Option<&str>) -> Option<&str> {
    raw.map(java_trim).filter(|r| !r.is_empty())
}

/// Each status once, in the list's order; an empty item between two commas is ignored.
fn statuses(raw: Option<&str>) -> Result<Vec<ScanStatus>, ScanHistoryError> {
    let mut found = Vec::new();
    for item in present(raw).into_iter().flat_map(|r| r.split(',')) {
        if java_trim(item).is_empty() {
            continue;
        }
        let status = ScanStatus::lenient(item)
            .ok_or_else(|| ScanHistoryError::Status(item.chars().take(64).collect()))?;
        if !found.contains(&status) {
            found.push(status);
        }
    }
    Ok(found)
}

/// A strict `YYYY-MM-DD`, as that day's midnight in UTC.
fn day(name: &'static str, raw: Option<&str>) -> Result<Option<Instant>, ScanHistoryError> {
    let Some(text) = present(raw) else {
        return Ok(None);
    };
    let refused = || ScanHistoryError::NotADate(name, text.chars().take(64).collect());
    let shaped = text.len() == 10
        && text.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !shaped {
        return Err(refused());
    }
    Instant::parse(&format!("{text}T00:00:00Z"))
        .map(Some)
        .map_err(|_| refused())
}

/// What the scan history can be read in order of — each a column of `t_scan` the storage names, the target's
/// name being another table's. Unasked, the newest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanSort {
    Created,
    Status,
    Duration,
    Findings,
    NewIssues,
}

impl ScanSort {
    pub const ALL: [Self; 5] = [
        Self::Created,
        Self::Status,
        Self::Duration,
        Self::Findings,
        Self::NewIssues,
    ];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Status => "status",
            Self::Duration => "duration",
            Self::Findings => "findings",
            Self::NewIssues => "new_issues",
        }
    }
}

/// The column and the direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOrder {
    pub by: ScanSort,
    pub descending: bool,
}

impl Default for ScanOrder {
    fn default() -> Self {
        Self {
            by: ScanSort::Created,
            descending: true,
        }
    }
}

/// A `sort` that names none of the orders: the request's word, and the ones it may use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Unknown sort \"{0}\". Expected one of: {expected}, each with a leading - to reverse it.", expected = ScanSort::ALL.map(ScanSort::wire_name).join(", "))]
pub struct UnknownSort(pub String);

impl ScanOrder {
    /// `created`, `-created`, …: a wire name, a leading `-` for descending. `None` for anything else.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (descending, name) = raw
            .strip_prefix('-')
            .map_or((false, raw), |rest| (true, rest));
        ScanSort::ALL
            .into_iter()
            .find(|s| s.wire_name() == name.to_lowercase())
            .map(|by| Self { by, descending })
    }

    /// The order a request asks: the default when it asks none (absent or blank), its own when it names one,
    /// and a refusal naming the choices otherwise — the word is never passed on to the statement.
    pub fn asked(sort: Option<&str>) -> Result<Self, UnknownSort> {
        match sort.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::default()),
            Some(raw) => Self::parse(raw).ok_or_else(|| UnknownSort(raw.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(params: ScanHistoryParams<'_>) -> Result<ScanHistoryFilter, String> {
        ScanHistoryFilter::parse(&params).map_err(|e| e.to_string())
    }

    #[test]
    fn nothing_asked_narrows_nothing() {
        assert_eq!(
            parse(ScanHistoryParams::default()).expect("valid"),
            ScanHistoryFilter::default()
        );
    }

    #[test]
    fn statuses_are_a_closed_list_read_once_each() {
        let filter = parse(ScanHistoryParams {
            status: Some(" Pending, scanning,,pending "),
            ..ScanHistoryParams::default()
        })
        .expect("valid");
        assert_eq!(
            filter.statuses,
            vec![ScanStatus::Pending, ScanStatus::Scanning]
        );
        let refused = parse(ScanHistoryParams {
            status: Some("failed,' or 1=1 --"),
            ..ScanHistoryParams::default()
        })
        .expect_err("refused");
        assert!(refused.contains("Unknown status"), "{refused}");
    }

    #[test]
    fn the_period_is_whole_days_its_last_one_included() {
        let filter = parse(ScanHistoryParams {
            from: Some("2026-12-10"),
            to: Some("2026-12-17"),
            ..ScanHistoryParams::default()
        })
        .expect("valid");
        assert_eq!(
            filter.from,
            Some(Instant::parse("2026-12-10T00:00:00Z").expect("instant"))
        );
        assert_eq!(
            filter.before,
            Some(Instant::parse("2026-12-18T00:00:00Z").expect("instant"))
        );
        // One day is a period too.
        assert!(
            parse(ScanHistoryParams {
                from: Some("2026-12-17"),
                to: Some("2026-12-17"),
                ..ScanHistoryParams::default()
            })
            .is_ok()
        );
    }

    #[test]
    fn dates_are_strict_and_in_order() {
        for bad in ["17/12/2026", "2026-12-1", "2026-02-30", "2026-12-17T00:00"] {
            let refused = parse(ScanHistoryParams {
                from: Some(bad),
                ..ScanHistoryParams::default()
            })
            .expect_err(bad);
            assert!(refused.contains("is not a date"), "{bad}: {refused}");
        }
        let refused = parse(ScanHistoryParams {
            from: Some("2026-12-17"),
            to: Some("2026-12-10"),
            ..ScanHistoryParams::default()
        })
        .expect_err("disordered");
        assert!(refused.contains("before"), "{refused}");
    }

    #[test]
    fn the_last_day_there_is_ends_with_time_rather_than_overflowing() {
        let filter = ScanHistoryFilter::parse(&ScanHistoryParams {
            to: Some("9999-12-31"),
            ..ScanHistoryParams::default()
        })
        .expect("the last day is a day");
        assert_eq!(filter.before, None);
    }

    #[test]
    fn a_branch_is_trimmed_and_bounded() {
        let filter = parse(ScanHistoryParams {
            branch: Some("  main "),
            ..ScanHistoryParams::default()
        })
        .expect("valid");
        assert_eq!(filter.branch.as_deref(), Some("main"));
        let long = "b".repeat(BRANCH_MAX + 1);
        assert!(
            parse(ScanHistoryParams {
                branch: Some(&long),
                ..ScanHistoryParams::default()
            })
            .is_err()
        );
    }

    #[test]
    fn no_sort_is_the_newest_first_and_a_named_one_is_read_with_its_direction() {
        assert_eq!(ScanOrder::asked(None), Ok(ScanOrder::default()));
        assert_eq!(ScanOrder::asked(Some("  ")), Ok(ScanOrder::default()));
        assert_eq!(
            ScanOrder::default(),
            ScanOrder {
                by: ScanSort::Created,
                descending: true
            }
        );
        assert_eq!(
            ScanOrder::asked(Some(" -Duration ")),
            Ok(ScanOrder {
                by: ScanSort::Duration,
                descending: true
            })
        );
        assert_eq!(
            ScanOrder::asked(Some("new_issues")),
            Ok(ScanOrder {
                by: ScanSort::NewIssues,
                descending: false
            })
        );
    }

    #[test]
    fn an_unknown_sort_is_refused_naming_the_choices() {
        let refusal = ScanOrder::asked(Some("s.id; drop table t_scan")).expect_err("refused");
        assert_eq!(
            refusal.to_string(),
            "Unknown sort \"s.id; drop table t_scan\". Expected one of: created, status, duration, findings, \
             new_issues, each with a leading - to reverse it."
        );
    }
}
