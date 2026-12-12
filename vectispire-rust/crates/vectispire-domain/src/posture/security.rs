//! Where each target stands, in one picture — Java's `GET /api/v1/security/overview`
//! (`SecurityOverviewView`) and the counts the dashboard's banner shares with it.
//!
//! **No verdict of its own**: every target's is the gate's (`compliance::summary::overview`, over
//! `gate::resolve` and `gate::evaluate`), the one `POST /gate` answers a pipeline.

use crate::api::ViolationView;
use crate::compliance::summary::TargetPosture;
use crate::gate::{GateRule, Observation};
use crate::target::TargetKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;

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

impl OverviewCounts {
    #[must_use]
    pub fn of(postures: &[TargetPosture]) -> Self {
        let observed = |o: Observation| postures.iter().filter(|p| p.observation == o).count();
        Self {
            failing_count: postures.iter().filter(|p| !p.passed).count(),
            total_count: postures.len(),
            kev_count: postures
                .iter()
                .flat_map(|p| &p.verdict.violations)
                .filter(|v| v.rule == GateRule::Kev)
                .count(),
            never_scanned_count: observed(Observation::NeverScanned),
            last_scan_failed_count: observed(Observation::LastScanFailed),
        }
    }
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

impl From<&TargetPosture> for TargetView {
    fn from(p: &TargetPosture) -> Self {
        Self {
            kind: p.target.kind(),
            target_id: p.target.id(),
            name: p.name.clone(),
            verdict: VerdictView {
                passed: p.verdict.passed,
                evaluated: p.verdict.evaluated,
                violations: p
                    .verdict
                    .violations
                    .iter()
                    .map(ViolationView::from)
                    .collect(),
                counts_by_severity: p
                    .verdict
                    .counts_by_severity
                    .iter()
                    .map(|(s, c)| (s.wire_name().to_owned(), *c))
                    .collect(),
            },
            policy: PolicyView {
                source: p.policy.source.api_name().to_owned(),
                version: p.policy.version,
            },
            observation: p.observation.into(),
            last_scan_at: p.last_scan.map(|s| s.created_at),
            last_scan_id: p.last_scan.map(|s| s.id),
            passed: p.passed,
            observed: p.observed(),
        }
    }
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

impl SecurityOverview {
    #[must_use]
    pub fn of(postures: &[TargetPosture]) -> Self {
        Self {
            targets: postures.iter().map(TargetView::from).collect(),
            counts: OverviewCounts::of(postures),
        }
    }
}
