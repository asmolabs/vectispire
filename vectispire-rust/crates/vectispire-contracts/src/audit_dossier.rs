//! The wire side of the domain's `audit_dossier`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::audit_dossier`.

use time::Duration;

use crate::day::Day;
use vectispire_kernel::instant::Instant;

/// The dossier's file name: one period, one name, whichever way it was taken.
#[must_use]
pub fn file_name(period: &Period) -> String {
    format!("vectispire-audit-dossier-{}-{}.zip", period.from, period.to)
}

/// The dates asked for, both included, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    pub from: Day,
    pub to: Day,
}

impl Period {
    /// The first instant of the period.
    #[must_use]
    pub fn start(&self) -> Instant {
        self.from.start()
    }

    /// The first instant **after** the period: `to` is included whole.
    #[must_use]
    pub fn until(&self) -> Instant {
        self.to.next().start()
    }

    #[must_use]
    pub fn contains(&self, at: Instant) -> bool {
        at >= self.start() && at < self.until()
    }

    /// # Errors
    /// [`InvalidPeriod`].
    pub fn parse(from: Option<&str>, to: Option<&str>) -> Result<Self, InvalidPeriod> {
        let day = |text: Option<&str>| -> Result<Day, InvalidPeriod> {
            let text = text
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or(InvalidPeriod::Missing)?;
            // Exactly ten characters: `2026-1-1` or a time appended is a different question than asked.
            if text.len() != 10 {
                return Err(InvalidPeriod::NotADate(text.chars().take(32).collect()));
            }
            Instant::parse(&format!("{text}T00:00:00Z"))
                .map(Day::of)
                .map_err(|_| InvalidPeriod::NotADate(text.chars().take(32).collect()))
        };
        let (from, to) = (day(from)?, day(to)?);
        if to < from {
            return Err(InvalidPeriod::Reversed);
        }
        if to.start() - from.start() >= Duration::days(MAX_DAYS) {
            return Err(InvalidPeriod::TooLong);
        }
        Ok(Self { from, to })
    }
}

/// The longest period one dossier covers: five years, past any audit cycle (ISO 27001's is three).
pub const MAX_DAYS: i64 = 1830;

/// A period refused, in the words the 400 carries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPeriod {
    #[error("An audit dossier covers a period: give \"from\" and \"to\" as YYYY-MM-DD.")]
    Missing,
    #[error("\"{0}\" is not a date: write it YYYY-MM-DD.")]
    NotADate(String),
    #[error("The period ends before it starts: \"to\" is before \"from\".")]
    Reversed,
    #[error("A dossier covers at most {MAX_DAYS} days; take one per period.")]
    TooLong,
}
