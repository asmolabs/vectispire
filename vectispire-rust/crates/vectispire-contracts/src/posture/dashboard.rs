//! The wire side of the domain's `posture::dashboard`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::posture::dashboard`.

use super::security::OverviewCounts;
use crate::api::ViolationView;
use crate::scan::ScanStatus;
use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// The banner: the gate's counts, and the one figure about time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Posture {
    #[serde(flatten)]
    pub counts: OverviewCounts,
    /// Open issues past their remediation window. Zero when every window is disabled, which reads the
    /// same here as "nothing is late": the settings screen is where the difference lives.
    pub overdue_count: i64,
}

/// A target that fails its policy, with the first violations the gate names — so there is something to act
/// on from the home page — and how many it names in all.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FailingTarget {
    pub kind: TargetKind,
    pub target_id: i64,
    pub name: String,
    pub observed: bool,
    /// The first [`DASHBOARD_VIOLATIONS`], in the gate's order.
    pub violations: Vec<ViolationView>,
    /// Every violation the gate names for the target, those not carried included.
    pub violation_count: usize,
}

/// One of the caller's latest scans, named as the operator knows the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RecentScan {
    pub id: i64,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    pub target_kind: TargetKind,
    /// A repository's with the scan's branch — **the scan's, not the repository's**: a branch changed
    /// since must not relabel a finished scan. An image's alone.
    pub target_name: String,
    pub status: Lenient<ScanStatus>,
    pub findings_count: i32,
    pub error: Option<String>,
    pub created_at: Instant,
}

/// `GET /api/v1/dashboard`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DashboardOverview {
    pub posture: Posture,
    /// The open, unsettled backlog per severity; a severity nobody has is absent rather than zero.
    pub backlog_by_severity: BTreeMap<String, i64>,
    /// Apart, and never mixed into the security backlog: it blocks nothing.
    pub quality_total: i64,
    pub failing: Vec<FailingTarget>,
    pub recent_scans: Vec<RecentScan>,
}
