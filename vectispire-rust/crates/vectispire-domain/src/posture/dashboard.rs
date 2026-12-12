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

/// How many of a failing target's violations the home page carries — the first ones, in the gate's order.
/// The rest are counted (`violationCount`) and listed on the target's own security card.
///
/// It carried every one: the 2.0 load test's monorepo fails its policy on 18,000 open issues, and the
/// dashboard — every account's first screen — answered 2.6 MB in 274 ms at the median (1.3 s at worst)
/// and drew a list item per violation. The page is there to say *what to act on first*, not to be the
/// backlog; the security screen and the issues list are, and are paged.
pub const DASHBOARD_VIOLATIONS: usize = 10;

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
                .take(DASHBOARD_VIOLATIONS)
                .map(ViolationView::from)
                .collect(),
            violation_count: p.verdict.violations.len(),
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

#[cfg(test)]
mod tests {
    use super::{DASHBOARD_VIOLATIONS, FailingTarget};
    use crate::compliance::summary::TargetPosture;
    use crate::gate::{self, GateRule, GateVerdict, RequestedPolicy, ResolveFor, Violation};
    use crate::issue::Severity;
    use crate::scan::ScanStatus;
    use crate::target::ScanTarget;
    use std::collections::BTreeMap;
    use vectispire_kernel::ids::RepositoryId;

    fn failing(violations: usize) -> TargetPosture {
        let verdict = GateVerdict {
            passed: false,
            violations: (0..violations)
                .map(|n| Violation {
                    rule: GateRule::Severity,
                    issue_id: Some(i64::try_from(n).unwrap_or(i64::MAX)),
                    identifier: Some(format!("CVE-2026-{n:05}")),
                    severity: Some(Severity::High),
                    package_name: None,
                    fix_versions: None,
                    reason: "severity high >= threshold high".to_owned(),
                })
                .collect(),
            evaluated: violations,
            counts_by_severity: BTreeMap::new(),
        };
        TargetPosture {
            target: ScanTarget::Repository(RepositoryId(1)),
            name: "monorepo".to_owned(),
            observation: gate::Observation::of(Some(ScanStatus::Completed)),
            last_scan: None,
            passed: false,
            verdict,
            policy: gate::resolve(None, None, &RequestedPolicy::default(), ResolveFor::Target),
        }
    }

    /// The home page carries the first violations and the count — the load test's monorepo, failing on
    /// 18,000 issues, made it a 2.6 MB answer drawing a list item per violation.
    #[test]
    fn a_failing_target_carries_its_first_violations_and_counts_them_all() {
        let row = FailingTarget::from(&failing(18_000));
        assert_eq!(row.violations.len(), DASHBOARD_VIOLATIONS);
        assert_eq!(row.violation_count, 18_000);
        assert_eq!(
            row.violations[0].issue_id,
            Some(0),
            "the gate's order, from its first"
        );
        assert_eq!(row.violations[DASHBOARD_VIOLATIONS - 1].issue_id, Some(9));

        let few = FailingTarget::from(&failing(3));
        assert_eq!(
            (few.violations.len(), few.violation_count),
            (3, 3),
            "under the bound: all of them"
        );
    }
}
