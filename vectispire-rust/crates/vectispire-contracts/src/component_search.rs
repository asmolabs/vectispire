//! The wire side of the domain's `component_search`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::component_search`.

use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// A component row as the store reads it, with its scan's labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRow {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub kind: Option<String>,
    pub direct: Option<bool>,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub scan_id: i64,
    pub scanned_at: Option<Instant>,
    pub origin: Option<String>,
    pub scanned_version: Option<String>,
    pub branch: Option<String>,
    pub project_version: Option<String>,
}

wire_enum! {
    /// Who listed a component on a scan (decision 0039).
    pub enum ListedBy {
        Scanner => "scanner",
        Build => "build",
        Both => "both",
    }
}

/// One place a component was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Occurrence {
    pub component: String,
    /// The library's version.
    pub component_version: Option<String>,
    pub purl: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub direct: Option<bool>,
    pub target: NamedTarget,
    pub branch: Option<String>,
    /// The **project's** version, from its manifest — `None` for a scan that read none.
    pub project_version: Option<String>,
    pub scan_id: i64,
    pub scanned_at: Option<Instant>,
    pub source: ListedBy,
    /// For a row both listed, what the scanner wrote — `UNKNOWN` where a parent BOM managed it; `None`
    /// otherwise.
    pub scanner_version: Option<String>,
}

/// The answer: at most [`MAX_ROWS`] occurrences, and whether there were more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SearchResults {
    pub occurrences: Vec<Occurrence>,
    pub total: usize,
    pub truncated: bool,
}

/// The target a row belongs to, named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NamedTarget {
    pub kind: TargetKind,
    pub id: i64,
    pub name: String,
}
