//! A project's or a solution's compliance and score together — above both, and above [`crate::scope`],
//! which they are computed over.

use crate::compliance::ComplianceSummary;
use crate::scope::{Scope, ScopeKind};
use crate::scorecard::SecurityScorecard;
use serde::{Deserialize, Serialize};

/// A project's or a solution's compliance and score — Java's `ScopeCompliance`, the answer of
/// `GET /api/v1/projects/{id}/compliance` and `GET /api/v1/solutions/{id}/compliance` (CI/CD contracts).
/// Both halves are computed over the scope's visible targets and nothing else.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScopeCompliance {
    pub kind: ScopeKind,
    pub id: i64,
    pub name: String,
    pub partial: bool,
    /// The visible targets both figures were computed over.
    pub target_count: usize,
    /// The estate summary's shape, narrowed to those targets.
    pub compliance: ComplianceSummary,
    /// Graded by the scope's weakest observed target (decision 0036).
    pub scorecard: SecurityScorecard,
}

impl ScopeCompliance {
    #[must_use]
    pub fn of(scope: &Scope, compliance: ComplianceSummary, scorecard: SecurityScorecard) -> Self {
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
