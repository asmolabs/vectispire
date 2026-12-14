//! The wire side of the domain's `posture::security`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::posture::security`.

use crate::api::ViolationView;
use crate::gate::Observation;
use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

use std::collections::BTreeMap;

/// The banner's counts — `SecurityOverview.Overview`'s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct OverviewCounts {
    pub failing_count: usize,
    pub total_count: usize,
    /// Counted over the **evaluated** issues' violations, not the backlog: a KEV a triage decision or
    /// `fixableOnly` discarded does not weigh on the verdict.
    pub kev_count: usize,
    pub never_scanned_count: usize,
    pub last_scan_failed_count: usize,
}

/// What the newest scan says, as the screen compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ObservationView {
    Ok,
    NeverScanned,
    LastScanFailed,
    InProgress,
}

impl From<Observation> for ObservationView {
    fn from(observation: Observation) -> Self {
        match observation {
            Observation::Ok => Self::Ok,
            Observation::NeverScanned => Self::NeverScanned,
            Observation::LastScanFailed => Self::LastScanFailed,
            Observation::InProgress => Self::InProgress,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PolicyView {
    /// `built-in`, `target` or `global`.
    pub source: String,
    pub version: Option<i32>,
}

/// One target's line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetView {
    pub kind: TargetKind,
    pub target_id: i64,
    pub name: String,
    pub verdict: VerdictView,
    pub policy: PolicyView,
    pub observation: ObservationView,
    pub last_scan_at: Option<Instant>,
    pub last_scan_id: Option<i64>,
    pub passed: bool,
    /// The newest scan is a finished, successful one — false while a scan runs, even when the verdict
    /// rests on an earlier one.
    pub observed: bool,
}

/// `GET /api/v1/security/overview`: every target the caller sees, judged by the gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SecurityOverview {
    pub targets: Vec<TargetView>,
    #[serde(flatten)]
    pub counts: OverviewCounts,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VerdictView {
    pub passed: bool,
    pub evaluated: usize,
    pub violations: Vec<ViolationView>,
    /// Keyed by the severities' wire names.
    pub counts_by_severity: BTreeMap<String, u64>,
}
