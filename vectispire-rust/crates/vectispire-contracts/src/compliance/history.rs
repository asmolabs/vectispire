//! The wire side of the domain's `compliance::history`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::history`.

use super::engine::Status;
use super::framework::Framework;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// One framework's capture for one month — a row of `t_compliance_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ComplianceSnapshot {
    /// `YearMonth.toString()`: `2026-08`.
    pub period: String,
    pub framework: Framework,
    pub score: i32,
    pub status: Status,
    pub targets: i32,
    pub observed: i32,
    pub fresh: i32,
    pub freshness_days: i32,
    pub end_of_life_enabled: bool,
    pub code_analysis_reaches: bool,
    pub controls_total: i32,
    pub controls_declared: i32,
    pub soa_findings: i32,
    pub captured_at: Instant,
}

wire_enum! {
    /// Why the verdict is where it is, relative to the month before — by its constant's name.
    pub enum Movement {
        First => "FIRST",
        EstateGrew => "ESTATE_GREW",
        EstateShrank => "ESTATE_SHRANK",
        RulesChanged => "RULES_CHANGED",
        Improved => "IMPROVED",
        Declined => "DECLINED",
        Steady => "STEADY",
    }
}

/// One month, attributed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub snapshot: ComplianceSnapshot,
    /// The score change since the month before; zero on the first capture.
    pub delta: i32,
    pub movement: Movement,
    /// One sentence, meant to sit under the point on a chart.
    pub because: String,
}

/// One framework's progression, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Series {
    pub framework: Framework,
    pub steps: Vec<Step>,
    /// Every step shares the shape of the last one. **Read this before the trend**: a series whose
    /// estate kept changing has a shape, not a trend.
    pub comparable: bool,
}
