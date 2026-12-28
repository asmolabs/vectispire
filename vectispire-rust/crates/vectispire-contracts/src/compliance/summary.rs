//! The wire side of the domain's `compliance::summary`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::summary`.

use super::engine::Status;
use super::framework::Framework;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;

use super::engine::ComplianceEvaluation;
use super::mttr::MttrResult;
use crate::scan::ScanStatus;
use vectispire_kernel::instant::Instant;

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
    /// The row is measured: the target's last successful scan is within the freshness window. A failed or
    /// running scan after it does not change that; without it every framework reads no data.
    pub observed: bool,
    /// The newest successful scan, however old — the one the row is measured on when `observed`.
    pub last_success_at: Option<Instant>,
    /// The newest scan, whatever its status: a failed latest attempt is shown beside the measurement, not
    /// hidden behind it.
    pub last_scan_status: Option<ScanStatus>,
    pub last_scan_at: Option<Instant>,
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
    /// Observed targets whose backlog holds under their gate policy.
    pub passing_gate_targets: i32,
    /// Targets scanned successfully at least once, however long ago.
    pub observed_targets: i32,
    /// Targets observed for compliance: their last successful scan is within the freshness window.
    pub fresh_targets: i32,
    pub targets: Vec<TargetCompliance>,
}
