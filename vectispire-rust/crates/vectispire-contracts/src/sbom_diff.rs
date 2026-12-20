//! The wire side of the domain's `sbom_diff`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::sbom_diff`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::lenient::Lenient;

use vectispire_kernel::wire_enum;

/// One side of the comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSide {
    pub id: i64,
    /// The project version the scan read; `scan-<id>` stands for it when it read none.
    pub version: Option<String>,
    pub sbom: Option<String>,
    /// In id order: a name listed twice keeps the later row, as Java's map did.
    pub components: Vec<ComponentRow>,
    /// In id order: a vulnerability listed twice keeps the first.
    pub findings: Vec<FindingRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SbomDiff {
    pub from_scan_id: i64,
    pub to_scan_id: i64,
    pub from_version: String,
    pub to_version: String,
    pub added_count: usize,
    pub removed_count: usize,
    pub version_changed_count: usize,
    pub license_changed_count: usize,
    pub introduced_cve_count: usize,
    pub resolved_cve_count: usize,
    pub component_deltas: Vec<ComponentDelta>,
    pub cve_deltas: Vec<CveDelta>,
}

/// A `t_component` row of a scan, as the diff reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRow {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub kind: Option<String>,
    pub direct: Option<bool>,
    /// The version the scanner listed it under, where a build SBOM changed it (decision 0039).
    pub scanned_version: Option<String>,
    pub declared_license: Option<String>,
}

/// A finding of a scan, as the diff reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRow {
    pub kind: Lenient<crate::issue::FindingType>,
    pub identifier: Option<String>,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub file_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ComponentDelta {
    pub name: String,
    pub purl: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub direct: Option<bool>,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub old_license: Option<String>,
    pub new_license: Option<String>,
    pub change_type: ChangeType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CveDelta {
    pub cve_id: String,
    pub severity: Option<Lenient<crate::issue::Severity>>,
    /// The package, or the file for a finding that names none.
    pub package_name: Option<String>,
    pub version: Option<String>,
    pub status: CveStatus,
}

wire_enum! {
    pub enum ChangeType {
        Added => "ADDED",
        Removed => "REMOVED",
        VersionChanged => "VERSION_CHANGED",
        LicenseChanged => "LICENSE_CHANGED",
    }
}

wire_enum! {
    pub enum CveStatus {
        Introduced => "INTRODUCED",
        Resolved => "RESOLVED",
        Persistent => "PERSISTENT",
    }
}
