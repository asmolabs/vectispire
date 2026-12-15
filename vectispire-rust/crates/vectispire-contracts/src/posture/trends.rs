//! The wire side of the domain's `posture::trends`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::posture::trends`.

use crate::day::Day;
use serde::Deserialize;
use serde::Serialize;

/// The days a series may cover — asked, defaulted, refused outside its bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowDays(u32);

impl WindowDays {
    /// The longest series drawn: the window is also the number of days walked over every issue.
    pub const MAX: u32 = 365;

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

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

/// A window outside its bounds. The screen offers its few choices; anything else is a client's bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("days must be between {min} and {max}.")]
pub struct WindowRefused {
    pub min: u32,
    pub max: u32,
}
