//! Figures of risk — Java's `posture` module: the dashboard, the security and quality overviews, the
//! backlog's trends and the maturity ranking, the remediation views. The scorecards are
//! [`crate::scorecard`]'s; this module reads their grades, it never grades.
//!
//! **Every figure is narrowed to what the caller sees before it is computed**: the reads are the
//! storage's, each written with the caller's visibility in the statement, and nothing here widens them.
//! These are screen routes: their shapes are the interface's (`ARCHITECTURE.md`, "Differences with Java").

pub mod analytics;
pub mod dashboard;
pub mod quality;
pub mod release;
pub mod remediation;
pub mod security;
pub mod trends;

use crate::license_policy::{self, ComponentRow, LicenceFinding, LicensePolicy, ScanSbom};
use crate::target::ScanTarget;
use std::collections::HashMap;

/// The disallowed licence entries of an inventory — Java's `LicenseGovernanceService.Violations`: each
/// target's, and the whole read's, the scans attached to no target included (which only a reader of the
/// whole estate is handed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Violations {
    pub by_target: HashMap<ScanTarget, u64>,
    pub total: u64,
}

impl Violations {
    /// Each entry of the inventory these rows make, judged by the policy and counted under the target its
    /// scan is attributed to — the repository, else the image. Every entry belongs to one target, so a
    /// scope summing its targets counts each entry once.
    #[must_use]
    pub fn of(
        scans: &[ScanSbom],
        components: &[ComponentRow],
        findings: &[LicenceFinding],
        policy: &LicensePolicy,
    ) -> Self {
        let (entries, _unreadable) = license_policy::entries(scans, components, findings);
        let mut judged: HashMap<String, bool> = HashMap::new();
        let mut violations = Self::default();
        for entry in entries {
            let compliant = *judged
                .entry(entry.license.clone())
                .or_insert_with(|| policy.is_compliant(&entry.license));
            if compliant {
                continue;
            }
            violations.total += 1;
            if let Some(target) = ScanTarget::of_columns(entry.repo_id, entry.container_id) {
                *violations.by_target.entry(target).or_default() += 1;
            }
        }
        violations
    }
}
