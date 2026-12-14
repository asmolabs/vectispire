//! The wire side of the domain's `scorecard::card`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scorecard::card`.

use super::SecurityGrade;
use serde::Deserialize;
use serde::Serialize;

/// Java's `SecurityScorecard`, field for field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SecurityScorecard {
    pub target_id: Option<i64>,
    /// `repository`, `container`, `project` or `solution`.
    pub target_kind: Option<String>,
    pub target_name: Option<String>,
    /// `null` exactly when the grade is `NO_DATA`; else 1 to 100, at most the observed share.
    pub score: Option<i64>,
    pub grade: SecurityGrade,
    /// `null` exactly when the score is.
    pub risk_points: Option<f64>,
    pub total_targets: usize,
    pub observed_targets: usize,
    pub open_critical_count: u64,
    pub open_high_count: u64,
    pub open_kev_count: u64,
    pub overdue_count: i64,
    pub license_violation_count: u64,
    pub has_attestation: bool,
    /// A scope's: the observed target its score is read from. `null` on a target's card and with no data.
    pub weakest_target: Option<WeakestTarget>,
    pub recommendations: Vec<String>,
}

/// Java's `PortfolioScorecard`: the estate a reader sees, **with no grade of its own** (decision 0036).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PortfolioScorecard {
    pub total_targets: usize,
    pub observed_targets: usize,
    /// Every grade, `NO_DATA` included, in the scale's order; a zero row stays.
    pub grades: Vec<GradeCount>,
    pub weakest_target: Option<WeakestTarget>,
    pub risk_points: f64,
    pub open_critical_count: u64,
    pub open_high_count: u64,
    pub open_kev_count: u64,
    pub overdue_count: i64,
    pub license_violation_count: u64,
}

/// The target a scope's or the portfolio's weakest link is — one the caller sees, graded as its own card
/// grades it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WeakestTarget {
    /// `repository` or `container`.
    pub target_kind: String,
    pub target_id: i64,
    pub target_name: String,
    /// Its own card's score, before the scope's coverage cap.
    pub score: i64,
    pub grade: SecurityGrade,
    pub risk_points: f64,
}

/// How many of the caller's targets read one grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct GradeCount {
    pub grade: SecurityGrade,
    pub targets: u64,
}
