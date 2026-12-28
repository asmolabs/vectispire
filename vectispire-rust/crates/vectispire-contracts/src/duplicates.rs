//! The wire side of the domain's `duplicates`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::duplicates`.

use crate::target_view::RepositorySummary;
use serde::Deserialize;
use serde::Serialize;

/// One target filed more than once, and each of its filings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DuplicateTarget {
    /// `host/path`, the identity the URLs share — no scheme, no user part, no port.
    pub repository: String,
    pub branch: String,
    /// Empty for the root.
    pub sub_path: String,
    /// Its filings, oldest first: the oldest is the one new filings are compared with.
    pub targets: Vec<RepositorySummary>,
}
