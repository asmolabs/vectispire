//! Where each target stands, in one picture — Java's `GET /api/v1/security/overview`
//! (`SecurityOverviewView`) and the counts the dashboard's banner shares with it.
//!
//! **No verdict of its own**: every target's is the gate's (`compliance::summary::overview`, over
//! `gate::resolve` and `gate::evaluate`), the one `POST /gate` answers a pipeline.

use crate::api::ViolationView;
use crate::compliance::summary::TargetPosture;
use crate::gate::{GateRule, Observation};

pub use vectispire_contracts::posture::security::{
    ObservationView, OverviewCounts, PolicyView, SecurityOverview, TargetView,
};

pub use vectispire_contracts::posture::security::VerdictView;

/// What [`SecurityOverview`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait SecurityOverviewExt: Sized {
    #[must_use]
    fn of(postures: &[TargetPosture]) -> Self;
}

impl SecurityOverviewExt for SecurityOverview {
    fn of(postures: &[TargetPosture]) -> Self {
        Self {
            targets: postures.iter().map(TargetView::from).collect(),
            counts: OverviewCounts::of(postures),
        }
    }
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

/// What [`OverviewCounts`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait OverviewCountsExt: Sized {
    #[must_use]
    fn of(postures: &[TargetPosture]) -> Self;
}

impl OverviewCountsExt for OverviewCounts {
    fn of(postures: &[TargetPosture]) -> Self {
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
