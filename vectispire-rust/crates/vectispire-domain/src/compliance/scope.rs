//! The certified scope — what the management system's certification covers, and how much of it carries
//! current evidence (vectispire-core's `CertifiedScopeService`, vectispire-common's `ScopeCoverage`).
//!
//! **A tool measuring its own coverage always reports full coverage**: the operator's own count of the
//! assets in scope (`isms_scope_assets`) is set beside the targets marked in scope, so an asset nobody
//! registered shows as unaccounted for rather than vanishing.
//!
//! The screen's routes: camelCase, the state of the scope answered after a change.

use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use vectispire_kernel::instant::{Duration, Instant};

/// `isms_scope_statement`, empty by default.
pub const STATEMENT: &str = "isms_scope_statement";
/// `isms_scope_assets`, zero (undeclared) by default.
pub const ASSETS: &str = "isms_scope_assets";
/// The freshness window when `compliance_freshness_days` is zero or less — unlike the summary, where
/// zero disables the cap, a scope's evidence is always dated.
const DEFAULT_FRESHNESS_DAYS: i64 = 30;

/// How many in-scope targets carry current evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScopeCoverage {
    /// The operator's count of assets in scope; zero when not declared.
    pub declared_assets: i64,
    pub in_scope: usize,
    pub scanned_recently: usize,
    pub stale: usize,
    pub never_scanned: usize,
    /// Declared assets no in-scope target accounts for.
    pub unaccounted_for: i64,
}

/// A target of the scope, as the screen names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScopeTarget {
    /// `REPOSITORY` or `CONTAINER`.
    pub kind: String,
    pub id: i64,
}

impl From<ScanTarget> for ScopeTarget {
    fn from(target: ScanTarget) -> Self {
        let kind = match target {
            ScanTarget::Repository(_) => "REPOSITORY",
            ScanTarget::Container(_) => "CONTAINER",
        };
        Self {
            kind: kind.to_owned(),
            id: target.id(),
        }
    }
}

/// The scope and its coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScopeView {
    pub statement: String,
    pub coverage: ScopeCoverage,
    pub targets: Vec<ScopeTarget>,
}

/// A membership to set — the screen's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopeMembership {
    pub in_scope: bool,
}

/// The outcome of a membership change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeChange {
    Changed,
    Unchanged,
    Absent,
}

impl ScopeView {
    /// The view of `in_scope` targets (already narrowed to the caller), dated against each target's
    /// newest scan, whatever its status.
    #[must_use]
    pub fn of(
        statement: String,
        declared_assets: i64,
        in_scope: &[ScanTarget],
        last_scans: &HashMap<ScanTarget, Instant>,
        freshness_days: i64,
        now: Instant,
    ) -> Self {
        let window = if freshness_days > 0 {
            freshness_days
        } else {
            DEFAULT_FRESHNESS_DAYS
        };
        let cutoff = now - Duration::days(window);
        let mut coverage = ScopeCoverage {
            declared_assets: declared_assets.max(0),
            in_scope: in_scope.len(),
            ..ScopeCoverage::default()
        };
        for target in in_scope {
            match last_scans.get(target) {
                None => coverage.never_scanned += 1,
                Some(last) if *last < cutoff => coverage.stale += 1,
                Some(_) => coverage.scanned_recently += 1,
            }
        }
        let counted = i64::try_from(coverage.in_scope).unwrap_or(i64::MAX);
        coverage.unaccounted_for = if coverage.declared_assets <= 0 {
            0
        } else {
            (coverage.declared_assets - counted).max(0)
        };
        Self {
            statement,
            coverage,
            targets: in_scope.iter().copied().map(ScopeTarget::from).collect(),
        }
    }
}

/// The audit sentence of a change that changed something.
#[must_use]
pub fn describe(target: ScanTarget, in_scope: bool) -> String {
    let what = match target {
        ScanTarget::Repository(id) => format!("Repository {}", id.0),
        ScanTarget::Container(id) => format!("Image {}", id.0),
    };
    if in_scope {
        format!("{what} put in the certified scope")
    } else {
        format!("{what} taken out of the certified scope")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};

    #[test]
    fn each_target_is_dated_by_its_newest_scan_and_undeclared_assets_are_counted() {
        let now = Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant");
        let (fresh, stale, never) = (
            ScanTarget::Repository(RepositoryId(1)),
            ScanTarget::Repository(RepositoryId(2)),
            ScanTarget::Container(ContainerId(3)),
        );
        let scans = HashMap::from([
            (fresh, now - Duration::days(29)),
            (stale, now - Duration::days(31)),
        ]);
        let view = ScopeView::of(String::new(), 5, &[fresh, stale, never], &scans, 0, now);
        assert_eq!(
            view.coverage,
            ScopeCoverage {
                declared_assets: 5,
                in_scope: 3,
                scanned_recently: 1,
                stale: 1,
                never_scanned: 1,
                unaccounted_for: 2,
            }
        );
        assert_eq!(
            view.targets[2],
            ScopeTarget {
                kind: "CONTAINER".into(),
                id: 3
            }
        );
        assert_eq!(
            ScopeView::of(String::new(), -4, &[], &scans, 7, now)
                .coverage
                .unaccounted_for,
            0
        );
        assert_eq!(
            describe(never, false),
            "Image 3 taken out of the certified scope"
        );
    }
}
