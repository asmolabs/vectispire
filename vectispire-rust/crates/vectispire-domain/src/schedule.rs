//! The schedule a target is under, as the server decides it — Java's `Schedules.inForce` and
//! `TargetSchedules`, so that no screen holds a copy of the rule.

use crate::instant::Duration;

wire_enum! {
    pub enum ScheduleMode {
        /// "Never rescan this", set by an operator.
        Manual => "manual",
        Cron => "cron",
        Interval => "interval",
        /// Neither of its own: the installation's default interval, which may be none.
        Default => "default",
    }
}

/// The setting holding the installation's default interval, in days; `0` (the catalogue's) is none.
pub const DEFAULT_INTERVAL_SETTING: &str = "scan_default_interval_days";

/// A target's schedule as its row states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedulable<'a> {
    pub manual_only: bool,
    pub cron: Option<&'a str>,
    pub interval_minutes: Option<i32>,
}

/// What is in force, and how often a target runs under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InForce {
    pub mode: ScheduleMode,
    /// `None` for a cron expression, for manual only, and for the default when the installation has
    /// none — a target that, in effect, is not rescanned.
    pub interval: Option<Duration>,
}

impl Schedulable<'_> {
    /// **A cron expression decides by being there**, readable or not: `CronExpressions.parse` turns an
    /// unreadable one into "never", not into "use the interval" — a broken expression must not quietly
    /// start a drifting interval nobody asked for.
    #[must_use]
    pub fn in_force(self, default_interval: Duration) -> InForce {
        let interval = self
            .interval_minutes
            .map(|minutes| Duration::minutes(i64::from(minutes)))
            .filter(|d| d.is_positive());
        // `isBlank`: what `String.strip` would empty.
        let has_cron = crate::text::non_blank(self.cron).is_some();
        let (mode, interval) = if self.manual_only {
            (ScheduleMode::Manual, None)
        } else if has_cron {
            (ScheduleMode::Cron, None)
        } else if let Some(interval) = interval {
            (ScheduleMode::Interval, Some(interval))
        } else {
            (
                ScheduleMode::Default,
                Some(default_interval).filter(|d| d.is_positive()),
            )
        };
        InForce { mode, interval }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedulable(manual_only: bool, cron: Option<&str>, minutes: Option<i32>) -> Schedulable<'_> {
        Schedulable {
            manual_only,
            cron,
            interval_minutes: minutes,
        }
    }

    #[test]
    fn manual_wins_then_cron_then_interval_then_the_default() {
        let week = Duration::days(7);
        let none = Duration::ZERO;
        assert_eq!(
            schedulable(true, Some("0 2 * * *"), Some(60)).in_force(week),
            InForce {
                mode: ScheduleMode::Manual,
                interval: None
            }
        );
        assert_eq!(
            schedulable(false, Some("not a cron"), Some(60)).in_force(week),
            InForce {
                mode: ScheduleMode::Cron,
                interval: None
            }
        );
        assert_eq!(
            schedulable(false, Some("  "), Some(60)).in_force(week),
            InForce {
                mode: ScheduleMode::Interval,
                interval: Some(Duration::minutes(60))
            }
        );
        assert_eq!(
            schedulable(false, None, Some(0)).in_force(week),
            InForce {
                mode: ScheduleMode::Default,
                interval: Some(week)
            }
        );
        assert_eq!(
            schedulable(false, None, None).in_force(none),
            InForce {
                mode: ScheduleMode::Default,
                interval: None
            }
        );
    }
}
