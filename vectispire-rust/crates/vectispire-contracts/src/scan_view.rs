//! The wire side of the domain's `scan_view`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scan_view`.

use crate::issue::FindingType;
use crate::issue::Severity;
use crate::scan::ScanStatus;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub id: i64,
    pub status: Lenient<ScanStatus>,
    pub branch: String,
    pub created_at: Instant,
    pub duration_ms: Option<i64>,
    pub findings_count: i32,
    pub new_issues_count: i32,
    pub resolved_issues_count: i32,
    pub error: Option<String>,
    pub claimed_by: Option<String>,
    pub attempts: i32,
    pub not_before: Option<Instant>,
    pub target_kind: String,
    pub target_id: Option<i64>,
    pub target_name: String,
}

/// A repository's latest SBOM, as `GET /api/v1/repositories/{id}/sbom/latest` answers it: the scan the
/// documents come from, or why there is none. The documents themselves stay on the scan's own routes
/// (`/api/v1/scans/{id}/sbom`, `/api/v1/cyclonedx/scans/{id}/cyclonedx-vex.json`), so one scan saves under
/// one name whichever way it was reached.
///
/// Three answers, told apart without a status word: `scan` names the source; with no `scan`,
/// `completedExamined` is 0 when the repository has no completed scan in the window, and the number of
/// completed scans that carried none otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LatestSbom {
    /// The newest completed scan that carries an SBOM.
    pub scan: Option<ScanSummary>,
    /// The newest completed scan, when it is newer than `scan` and carries no SBOM: the documents then
    /// come from an older scan, and the screen says so rather than handing them over as the latest.
    pub newer_without_sbom: Option<ScanSummary>,
    /// How many completed scans the window held.
    pub completed_examined: i64,
}

/// One finding a scan recorded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FindingView {
    pub id: i64,
    /// `t_finding`'s columns as stored: a spelling no variant has is kept as written.
    #[serde(rename = "type")]
    pub kind: Lenient<FindingType>,
    pub severity: Option<Lenient<Severity>>,
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub fix_versions: Option<String>,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub description: Option<String>,
    pub link: Option<String>,
    pub tool: Option<String>,
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
}

/// What became of one plugin in a scan, as `t_scan.plugin_steps` holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PluginOutcome {
    #[serde(default)]
    pub plugin_id: Option<String>,
    #[serde(default)]
    pub manifest_digest: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub findings: Option<i32>,
    #[serde(default)]
    pub languages: Option<Vec<String>>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub refusal: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

impl PluginOutcome {
    /// `PluginOutcome.read`: nothing for an absent or blank column, and nothing for one that does not
    /// read — a broken column is not a reason to refuse the scan's detail. Unknown members are ignored.
    #[must_use]
    pub fn read(column: Option<&str>) -> Vec<Self> {
        column
            .filter(|c| vectispire_kernel::text::non_blank(Some(c)).is_some())
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScanDetail {
    pub scan: ScanSummary,
    pub sub_path: Option<String>,
    pub project_type: Option<String>,
    pub project_version: Option<String>,
    pub has_sbom: bool,
    pub findings: Vec<FindingView>,
    pub findings_total: i64,
    /// Said explicitly, or a scan of a thousand findings would show five hundred in silence.
    pub findings_truncated: bool,
    pub plugins: Vec<PluginOutcome>,
    pub examined_types: Option<Vec<String>>,
}

/// A scan just queued: what the scan triggers answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct QueuedScan {
    pub id: i64,
    /// Computed, not read: a trigger queues, and says `pending`.
    pub status: ScanStatus,
}
