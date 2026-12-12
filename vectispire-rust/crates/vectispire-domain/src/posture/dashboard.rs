//! The home page — Java's `GET /api/v1/dashboard` (`DashboardController`, `DashboardQueryService`).
//!
//! **It computes no aggregate of its own.** The posture is the gate's, the one the security screen
//! shows and `POST /gate` evaluates; the backlog is the issue store's. A dashboard that reimplements its
//! figures ends up showing different ones from the detail screens — and it is the one people believe.

use super::security::OverviewCounts;
use crate::api::ViolationView;
use crate::compliance::summary::TargetPosture;
use crate::scan::ScanStatus;
use crate::scan_view::ScanRecord;
use crate::scorecard::card::Names;
use crate::target::{ScanTarget, TargetKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::text::java_strip;

/// How many recent scans the page lists.
pub const RECENT_SCANS: u32 = 8;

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

/// A target that fails its policy, with the violations the gate names — so there is something to act
/// on from the home page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FailingTarget {
    pub kind: TargetKind,
    pub target_id: i64,
    pub name: String,
    pub observed: bool,
    pub violations: Vec<ViolationView>,
}

impl From<&TargetPosture> for FailingTarget {
    fn from(p: &TargetPosture) -> Self {
        Self {
            kind: p.target.kind(),
            target_id: p.target.id(),
            name: p.name.clone(),
            observed: p.observed(),
            violations: p
                .verdict
                .violations
                .iter()
                .map(ViolationView::from)
                .collect(),
        }
    }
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

impl RecentScan {
    #[must_use]
    pub fn of(scan: &ScanRecord, names: &Names) -> Self {
        let target = ScanTarget::of_columns(scan.repo_id, scan.container_id);
        let name = target.map_or_else(
            || crate::scorecard::card::DELETED.to_owned(),
            |t| names.of(t),
        );
        let target_name = if scan.container_id.is_none() && !java_strip(&scan.branch).is_empty() {
            format!("{name} — {}", scan.branch)
        } else {
            name
        };
        Self {
            id: scan.id,
            repo_id: scan.repo_id,
            container_id: scan.container_id,
            target_kind: if scan.container_id.is_some() {
                TargetKind::Container
            } else {
                TargetKind::Repository
            },
            target_name,
            status: scan.status.clone(),
            findings_count: scan.findings_count,
            error: scan.error.clone(),
            created_at: scan.created_at,
        }
    }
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

/// What the page is made of, already read and narrowed to the caller.
#[derive(Debug, Clone)]
pub struct DashboardReads<'a> {
    pub postures: &'a [TargetPosture],
    pub overdue: i64,
    pub backlog_by_severity: BTreeMap<String, i64>,
    pub quality_total: i64,
    pub recent: &'a [ScanRecord],
    pub names: &'a Names,
}

impl From<DashboardReads<'_>> for DashboardOverview {
    fn from(reads: DashboardReads<'_>) -> Self {
        Self {
            posture: Posture {
                counts: OverviewCounts::of(reads.postures),
                overdue_count: reads.overdue,
            },
            backlog_by_severity: reads
                .backlog_by_severity
                .into_iter()
                .filter(|(_, count)| *count > 0)
                .collect(),
            quality_total: reads.quality_total,
            failing: reads
                .postures
                .iter()
                .filter(|p| !p.passed)
                .map(FailingTarget::from)
                .collect(),
            recent_scans: reads
                .recent
                .iter()
                .map(|scan| RecentScan::of(scan, reads.names))
                .collect(),
        }
    }
}
