//! How long a finding of a given severity may stay open — Java's `RemediationSla` and the four settings
//! `SlaService.policy` reads.
//!
//! Four decisions, Java's: the clock starts at `firstSeenAt` (never the last sighting, or a nightly scan
//! resets every window); a settled or resolved issue has no deadline; a window of zero (or less) is *no
//! deadline*, never "due immediately"; and "due soon" is a fixed week, not a fraction of the window.

use crate::issue::Severity;
use std::collections::BTreeMap;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Where an issue stands against its window, as the backlog sends it (`slaState`).
    pub enum SlaState {
        OnTime => "on_time",
        DueSoon => "due_soon",
        Overdue => "overdue",
    }
}

/// The setting holding each severity's window, in days, with the catalogue's default. Negligible and
/// unknown carry none.
pub const WINDOWS: [(Severity, &str, i64); 4] = [
    (Severity::Critical, "sla_critical_days", 15),
    (Severity::High, "sla_high_days", 30),
    (Severity::Medium, "sla_medium_days", 90),
    (Severity::Low, "sla_low_days", 180),
];

/// Past this, "due soon".
const DUE_SOON: Duration = Duration::days(7);

/// The windows in force. Only positive ones are kept.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemediationSla {
    windows: BTreeMap<Severity, Duration>,
}

/// Where one issue stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assessment {
    pub due_at: Instant,
    pub state: SlaState,
    /// Days until due, negative when late — `ChronoUnit.DAYS.between(now, dueAt)`, truncated toward zero.
    pub days: i64,
}

impl RemediationSla {
    /// From each severity's window in days; zero and negative are dropped (no deadline).
    #[must_use]
    pub fn of_days(days: impl IntoIterator<Item = (Severity, i64)>) -> Self {
        Self {
            windows: days
                .into_iter()
                .filter(|&(_, days)| days > 0)
                .map(|(severity, days)| (severity, Duration::days(days)))
                .collect(),
        }
    }

    /// The policy from the four settings as stored — `None` for a key with no row. `SettingsService.asInt`:
    /// a value that is not an integer reads as the catalogue's default.
    #[must_use]
    pub fn from_settings(stored: impl Fn(&str) -> Option<String>) -> Self {
        Self::of_days(WINDOWS.iter().map(|&(severity, key, default)| {
            let days = stored(key)
                .and_then(|value| java_parse_int(&value))
                .unwrap_or(default);
            (severity, days)
        }))
    }

    /// Where one issue stands, or `None` when no deadline applies: resolved, settled, or a severity
    /// with no window.
    #[must_use]
    pub fn assess(
        &self,
        severity: Severity,
        first_seen_at: Instant,
        open: bool,
        settled: bool,
        now: Instant,
    ) -> Option<Assessment> {
        if !open || settled {
            return None;
        }
        let window = *self.windows.get(&severity)?;
        let due_at = first_seen_at + window;
        // Lateness is decided by the instant; the day count is for display only.
        let state = if now > due_at {
            SlaState::Overdue
        } else if due_at - DUE_SOON <= now {
            SlaState::DueSoon
        } else {
            SlaState::OnTime
        };
        Some(Assessment {
            due_at,
            state,
            days: (due_at - now).whole_days(),
        })
    }

    /// The window a severity is given, or `None` when it has none — `RemediationSla.windowFor`.
    #[must_use]
    pub fn window_for(&self, severity: Severity) -> Option<Duration> {
        self.windows.get(&severity).copied()
    }

    /// The instant before which an issue of each severity with a window is late.
    #[must_use]
    pub fn overdue_thresholds(&self, now: Instant) -> BTreeMap<Severity, Instant> {
        self.windows
            .iter()
            .map(|(&severity, &window)| (severity, now - window))
            .collect()
    }
}

/// `Integer.parseInt(value.trim())`: an optional sign and ASCII digits within an `int`. Java also reads
/// non-ASCII digits; a setting written so falls back to its default here (`ARCHITECTURE.md`).
#[must_use]
pub fn java_parse_int(value: &str) -> Option<i64> {
    let text = vectispire_kernel::text::java_trim(value);
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i32>().ok().map(i64::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: u8, hour: u8) -> Instant {
        Instant::utc(2026, 6, day, hour, 0, 0).expect("instant")
    }

    #[test]
    fn the_window_runs_from_the_first_sighting() {
        let sla = RemediationSla::of_days([(Severity::Critical, 15), (Severity::Low, 0)]);
        let first = at(1, 0);
        let on_time = sla
            .assess(Severity::Critical, first, true, false, at(2, 0))
            .expect("a window");
        assert_eq!(
            (on_time.state, on_time.days, on_time.due_at),
            (SlaState::OnTime, 14, at(16, 0))
        );
        let soon = sla
            .assess(Severity::Critical, first, true, false, at(9, 0))
            .expect("a window");
        assert_eq!((soon.state, soon.days), (SlaState::DueSoon, 7));
        // Twenty-three hours late is "0 days" and still late: the instant decides.
        let late = sla
            .assess(Severity::Critical, first, true, false, at(16, 23))
            .expect("a window");
        assert_eq!((late.state, late.days), (SlaState::Overdue, 0));
        let later = sla
            .assess(Severity::Critical, first, true, false, at(18, 1))
            .expect("a window");
        assert_eq!((later.state, later.days), (SlaState::Overdue, -2));
        // Zero is no deadline; settled and resolved have none.
        assert_eq!(
            sla.assess(Severity::Low, first, true, false, at(2, 0)),
            None
        );
        assert_eq!(
            sla.assess(Severity::Critical, first, true, true, at(2, 0)),
            None
        );
        assert_eq!(
            sla.assess(Severity::Critical, first, false, false, at(2, 0)),
            None
        );
        assert_eq!(
            sla.assess(Severity::Unknown, first, true, false, at(2, 0)),
            None
        );
    }

    #[test]
    fn settings_fall_back_to_the_catalogue() {
        let sla = RemediationSla::from_settings(|key| match key {
            "sla_critical_days" => Some(" 3 ".to_owned()),
            "sla_high_days" => Some("soon".to_owned()),
            "sla_medium_days" => Some("0".to_owned()),
            _ => None,
        });
        assert_eq!(
            sla,
            RemediationSla::of_days([
                (Severity::Critical, 3),
                (Severity::High, 30),
                (Severity::Low, 180),
            ])
        );
        assert_eq!(java_parse_int("+7"), Some(7));
        assert_eq!(java_parse_int("-7"), Some(-7));
        assert_eq!(java_parse_int("99999999999"), None);
        assert_eq!(java_parse_int("٣"), None);
    }
}
