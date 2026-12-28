//! The wire side of the domain's `scorecard::simulation`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scorecard::simulation`.

use serde::Deserialize;
use serde::Serialize;

use super::SecurityGrade;

/// The weights a request asks for; each one left out is the production one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SimulationQuery {
    pub exploited: Option<f64>,
    pub critical: Option<f64>,
    pub high: Option<f64>,
    pub medium: Option<f64>,
    pub low: Option<f64>,
    pub licence: Option<f64>,
    pub k: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulation {
    pub weights: ScoreSimulationWeights,
    pub targets: Vec<ScoreSimulationTarget>,
    /// Every grade, `NO_DATA` included, in the scale's order; a zero row stays.
    pub grades: Vec<ScoreSimulationGrade>,
    /// Projects, then solutions, each by name.
    pub scopes: Vec<ScoreSimulationScope>,
}

/// The parameters the simulation ran with.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationWeights {
    pub exploited: f64,
    pub critical: f64,
    pub high: f64,
    pub medium: f64,
    pub low: f64,
    pub licence: f64,
    pub k: f64,
}

/// One target under both formulas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationTarget {
    pub target_kind: String,
    pub target_id: i64,
    pub target_name: String,
    pub current_score: Option<i64>,
    pub current_grade: SecurityGrade,
    pub candidate_score: Option<i64>,
    pub candidate_grade: SecurityGrade,
    pub candidate_exact: Option<f64>,
    pub candidate_risk_points: Option<f64>,
    pub exploited: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub licences: u64,
}

/// One project or solution under both formulas, over the targets of it the caller sees.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationScope {
    pub kind: String,
    pub id: i64,
    pub name: String,
    pub partial: bool,
    pub target_count: usize,
    pub observed_targets: usize,
    pub current_score: Option<i64>,
    pub current_grade: SecurityGrade,
    pub candidate_score: Option<i64>,
    pub candidate_grade: SecurityGrade,
    pub candidate_exact: Option<f64>,
    pub candidate_risk_points: Option<f64>,
    pub exploited: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub licences: u64,
    pub current_licences: u64,
    /// False since 0.11.0, when the card started counting a scope's licences once; kept so a
    /// regression would show here.
    pub current_double_counted: bool,
    pub weakest_score: Option<i64>,
    pub weakest_grade: SecurityGrade,
    pub weakest_target: Option<ScoreSimulationWeakestTarget>,
}

/// How many of the listed targets read this grade under each formula.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationGrade {
    pub grade: SecurityGrade,
    pub current: u64,
    pub candidate: u64,
}

/// The target a scope's weakest-link score is read from — listed among the response's `targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScoreSimulationWeakestTarget {
    pub target_kind: String,
    pub target_id: i64,
    pub target_name: String,
}
