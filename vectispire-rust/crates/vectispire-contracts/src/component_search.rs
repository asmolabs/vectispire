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

/// The inventory at a glance, off the newest completed scan of each target the caller sees — what the
/// screen shows before anything is searched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct InventorySummary {
    /// Distinct components, a name in one version counted once however many targets carry it.
    pub components: usize,
    /// Of those, the ones with an open vulnerability on a target that carries them.
    pub vulnerable: usize,
    /// Names found in more than one version across the estate — the drift a consolidation removes.
    pub several_versions: usize,
    /// The targets the caller sees, and those whose newest completed scan listed any component.
    pub targets: usize,
    pub targets_with_inventory: usize,
    /// The components carried by the most targets, widest first, at most [`WIDEST`].
    pub widest: Vec<WidestComponent>,
}

/// How many components the summary names as the most widespread.
pub const WIDEST: usize = 10;

/// A component by name, across its versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WidestComponent {
    pub name: String,
    pub versions: usize,
    pub targets: usize,
    /// Its versions with an open vulnerability on a target carrying them.
    pub vulnerable_versions: usize,
}
