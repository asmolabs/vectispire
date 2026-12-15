//! The wire side of the domain's `compliance::scope`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::scope`.

use crate::target::ScanTarget;
use serde::Deserialize;
use serde::Serialize;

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
