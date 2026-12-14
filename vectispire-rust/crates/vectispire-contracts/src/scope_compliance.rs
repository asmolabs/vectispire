//! The wire side of the domain's `scope_compliance`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scope_compliance`.

use crate::compliance::ComplianceSummary;
use crate::scope::ScopeKind;
use crate::scorecard::SecurityScorecard;
use serde::Deserialize;
use serde::Serialize;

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
