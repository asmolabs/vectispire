//! The wire side of the domain's `vex_ingest`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::vex_ingest`.

use serde::Deserialize;
use serde::Serialize;

/// What an import did.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IngestionResult {
    pub statements_processed: usize,
    /// The visible issues carrying a cleared identifier.
    pub matched_issues: usize,
    /// Those decided — settled, or queued for approval.
    pub triaged_issues: usize,
    pub applied_cves: Vec<String>,
    /// Whether the decisions wait for a second person.
    pub pending_approval: bool,
}
