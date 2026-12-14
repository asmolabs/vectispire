//! The wire side of the domain's `owasp::weekly`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::owasp::weekly`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

use super::coverage::State;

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
