//! The wire side of the domain's `posture::analytics`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::posture::analytics`.

use crate::scorecard::SecurityGrade;
use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;

use crate::day::Day;

/// One target of the maturity ranking: its card's score and grade, and the counts beside them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetMaturityScore {
    pub target_id: i64,
    pub target_kind: TargetKind,
    pub target_name: String,
    pub open_critical: u64,
    pub open_high: u64,
    pub open_medium: u64,
    pub open_low: u64,
    /// All time, like `target_mttr_days`; neither enters the score.
    pub total_resolved: u64,
    pub target_mttr_days: Option<f64>,
    /// `null` exactly when the grade is `NO_DATA`; such a target ranks after every graded one.
    pub security_score: Option<i64>,
    pub maturity_grade: SecurityGrade,
    pub risk_points: Option<f64>,
}

/// `GET /api/v1/dashboard/posture-analytics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PostureTrendAnalytics {
    pub window_days: u32,
    pub overall_mttr_days: Option<f64>,
    /// By upper-cased severity, `UNKNOWN` for an issue with none.
    pub mttr_by_severity: BTreeMap<String, Option<f64>>,
    pub total_opened_in_window: u64,
    pub total_resolved_in_window: u64,
    /// Resolved over opened, in per cent, one decimal.
    pub net_resolution_rate_percentage: f64,
    pub daily_series: Vec<DailyPosturePoint>,
    pub target_scoreboard: Vec<TargetMaturityScore>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DailyPosturePoint {
    pub date: Day,
    pub open_backlog: u64,
    pub newly_discovered: u64,
    pub newly_resolved: u64,
    pub rolling_mttr_days: Option<f64>,
}
