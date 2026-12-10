//! The schedule a target is under, as the server decides it — Java's `Schedules` and `TargetSchedules`,
//! so that no screen holds a copy of the rule: what is in force, and whether a target is due.
//!
//! **When a target falls due is carried across the switch**: a target scanned every night at two, or on
//! its own moment of the week, keeps that moment. So the walk of a cron expression is Spring's
//! ([`crate::cron`]) and the default interval's slot is `Schedules.offset`'s formula, both proven by the
//! JVM (`parity/Scheduling.java`).

use crate::cron::CronSchedule;
use crate::target::ScanTarget;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::wire_enum;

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

/// The setting holding the installation's default interval, in days; `0` is none.
pub const DEFAULT_INTERVAL_SETTING: &str = "scan_default_interval_days";

/// `Schedules.DEFAULT_INTERVAL`, the catalogue's default for the setting: weekly.
pub const CATALOGUE_DEFAULT_DAYS: i64 = 7;

/// The default interval a stored setting means — `SettingsService.asInt`: **no row is the catalogue's
/// seven days**, and so is a value `Integer.parseInt` cannot read (an empty one included); `0` is none.
#[must_use]
pub fn default_interval(stored: Option<&str>) -> Duration {
    Duration::days(
        stored
            .and_then(crate::sla::java_parse_int)
            .unwrap_or(CATALOGUE_DEFAULT_DAYS),
    )
}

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
        let has_cron = vectispire_kernel::text::non_blank(self.cron).is_some();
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

/// How far ahead a cron expression is walked to judge its cadence (`Schedules.CADENCE_STEPS`).
const CADENCE_STEPS: usize = 20_000;

impl Schedulable<'_> {
    /// `Schedules.runsAtLeastEvery`: whether the schedule in force runs the target at least once per
    /// `period` — manual only never; a cron expression when no two of its occurrences over twice the period
    /// (62 days at least) are further apart; an interval or the default when it is no longer than it.
    #[must_use]
    pub fn runs_at_least_every(
        self,
        default_interval: Duration,
        period: Duration,
        now: Instant,
    ) -> bool {
        if !period.is_positive() {
            return false;
        }
        let in_force = self.in_force(default_interval);
        match in_force.mode {
            ScheduleMode::Manual => false,
            ScheduleMode::Interval | ScheduleMode::Default => in_force
                .interval
                .is_some_and(|interval| interval.is_positive() && interval <= period),
            ScheduleMode::Cron => {
                let Some(cron) = self.cron.and_then(CronSchedule::parse) else {
                    return false;
                };
                let span = period + period;
                let horizon = now
                    + if span < Duration::days(62) {
                        Duration::days(62)
                    } else {
                        span
                    };
                let mut from = now;
                for _ in 0..CADENCE_STEPS {
                    let Some(next) = cron.next_after(from) else {
                        return false;
                    };
                    if next - from > period {
                        return false;
                    }
                    if next > horizon {
                        return true;
                    }
                    from = next;
                }
                false
            }
        }
    }
}

/// A target as the scheduler judges it: which one (it decides the default interval's slot), its schedule,
/// and when the scheduler last took it up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheduled<'a> {
    pub target: ScanTarget,
    pub schedule: Schedulable<'a>,
    pub last_scheduled_at: Option<Instant>,
}

impl Scheduled<'_> {
    /// `Schedules.isDue`: manual only never; a cron expression when an occurrence has passed since the
    /// last round (an unreadable one never — it must not fall back to a drifting interval); the target's
    /// interval once elapsed; else the installation's default, on the target's own moment of it.
    #[must_use]
    pub fn is_due(&self, default_interval: Duration, now: Instant) -> bool {
        let schedule = self.schedule;
        if schedule.manual_only {
            return false;
        }
        // `isBlank` decides whether there is an expression; the expression itself is read as stored,
        // unstripped — `String.strip` would make `0 2 * * *\u{2003}` readable, which Spring refuses.
        if let Some(expression) = schedule
            .cron
            .filter(|c| vectispire_kernel::text::non_blank(Some(c)).is_some())
        {
            return CronSchedule::parse(expression)
                .is_some_and(|cron| cron_due(&cron, self.last_scheduled_at, now));
        }
        match schedule
            .interval_minutes
            .map(|minutes| Duration::minutes(i64::from(minutes)))
            .filter(|d| d.is_positive())
        {
            Some(interval) => interval_due(interval, self.last_scheduled_at, now),
            None => default_due(self.target, default_interval, self.last_scheduled_at, now),
        }
    }
}

/// `Schedules.cronDue`: **counted from the last round, not from now**, so a tick running late — a
/// restart at two — catches up the occurrence it missed instead of skipping to the next one; and one
/// catch-up only, however many occurrences passed. A target never taken up is due at once, but only
/// once the expression is known to fire at all.
fn cron_due(cron: &CronSchedule, last: Option<Instant>, now: Instant) -> bool {
    match last {
        None => cron.next_after(now).is_some(),
        Some(last) => cron.next_after(last).is_some_and(|next| next <= now),
    }
}

/// `Schedules.intervalDue`: counted from the last round, and due at once for a target never taken up.
fn interval_due(interval: Duration, last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| now >= last + interval)
}

/// `Schedules.defaultDue`: due when the target's own moment of the interval has come round since its
/// last round — so an estate that started together comes apart at the first round instead of being
/// scanned in one minute every week.
fn default_due(
    target: ScanTarget,
    interval: Duration,
    last: Option<Instant>,
    now: Instant,
) -> bool {
    if !interval.is_positive() {
        return false;
    }
    last.is_none_or(|last| last < latest_slot(target, interval, now))
}

/// `Schedules.latestSlot`: the last moment at or before `now` at which this target's default round falls.
#[must_use]
pub fn latest_slot(target: ScanTarget, interval: Duration, now: Instant) -> Instant {
    let period = interval.whole_seconds().max(1);
    let seconds = now.offset_date_time().unix_timestamp();
    let slot = seconds - (seconds - slot_offset(target, interval)).rem_euclid(period);
    Instant::from(
        time::OffsetDateTime::from_unix_timestamp(slot).unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
    )
}

/// `Schedules.offset`, in seconds: where in the interval the target falls, from its kind and id only —
/// SplitMix64's finaliser, so that ids filed in one sitting land far apart. **Changing it moves every
/// target once**, which is why it is Java's, bit for bit.
#[must_use]
pub fn slot_offset(target: ScanTarget, interval: Duration) -> i64 {
    let seed = match target {
        ScanTarget::Repository(id) => id.0.wrapping_mul(2),
        ScanTarget::Container(id) => id.0.wrapping_mul(2).wrapping_add(1),
    };
    mix(seed).rem_euclid(interval.whole_seconds().max(1))
}

/// SplitMix64's finaliser, on Java's `long`: wrapping arithmetic and logical shifts.
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
const fn mix(value: i64) -> i64 {
    let mut z = (value as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_row_is_the_catalogues_week_and_zero_is_none() {
        assert_eq!(default_interval(None), Duration::days(7));
        assert_eq!(default_interval(Some("")), Duration::days(7));
        assert_eq!(default_interval(Some("weekly")), Duration::days(7));
        assert_eq!(default_interval(Some(" 3 ")), Duration::days(3));
        assert_eq!(default_interval(Some("0")), Duration::ZERO);
    }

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
