//! The wire side of the domain's `compliance::summary`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::summary`.

use super::engine::Status;
use super::framework::Framework;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;

use super::engine::ComplianceEvaluation;
use super::mttr::MttrResult;

/// One target's row of the matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetCompliance {
    pub target_id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub gate_status: String,
    pub open_issues_count: i64,
    pub overdue_count: i64,
    pub overall_score: i32,
    /// Computed, never read back from a column: the enum outright.
    pub overall_status: Status,
    /// The measured frameworks only: one with no data is left out (the screen shows a dash).
    pub framework_scores: BTreeMap<Framework, i32>,
}

/// Java's `ComplianceSummary`, field for field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ComplianceSummary {
    pub evaluations: Vec<ComplianceEvaluation>,
    pub mttr: MttrResult,
    pub overdue_count: i64,
    /// Always zero: Java computes nothing for it.
    pub due_soon_count: i64,
    pub total_monitored_targets: i32,
    pub passing_gate_targets: i32,
    pub observed_targets: i32,
    pub fresh_targets: i32,
    pub targets: Vec<TargetCompliance>,
}
