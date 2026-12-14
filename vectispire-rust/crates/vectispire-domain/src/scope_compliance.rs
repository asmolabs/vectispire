//! A project's or a solution's compliance and score together — above both, and above [`crate::scope`],
//! which they are computed over.

use crate::compliance::ComplianceSummary;
use crate::scope::Scope;
use crate::scorecard::SecurityScorecard;

pub use vectispire_contracts::scope_compliance::ScopeCompliance;

/// What [`ScopeCompliance`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait ScopeComplianceExt: Sized {
    #[must_use]
    fn of(scope: &Scope, compliance: ComplianceSummary, scorecard: SecurityScorecard) -> Self;
}

impl ScopeComplianceExt for ScopeCompliance {
    fn of(scope: &Scope, compliance: ComplianceSummary, scorecard: SecurityScorecard) -> Self {
        Self {
            kind: scope.kind,
            id: scope.id,
            name: scope.name.clone(),
            partial: scope.partial,
            target_count: scope.targets.len(),
            compliance,
            scorecard,
        }
    }
}
