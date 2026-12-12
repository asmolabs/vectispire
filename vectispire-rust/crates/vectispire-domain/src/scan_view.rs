//! Scans as `GET /api/v1/scans`, `GET /api/v1/scans/{id}` and the scan triggers answer them — Java's
//! `ScanSummary`, `ScanDetail`, `FindingView`, `PluginOutcome` and `QueuedScan`. **An external contract**:
//! the names, the order of a history (newest first) and the `null`s are Java's.

use crate::issue::{FindingType, Severity};
use crate::scan::ScanStatus;
use crate::target_names::TargetNames;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// A scan's row, as the routes read it — `ScanView`'s fields the answers use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRecord {
    pub id: i64,
    /// `t_scan.status`: a spelling no variant has (Java's `cancelled`, a hand's edit) is kept as written.
    pub status: Lenient<ScanStatus>,
    pub branch: String,
    pub sub_path: Option<String>,
    pub created_at: Instant,
    pub duration_ms: Option<i64>,
    pub findings_count: i32,
    pub new_issues_count: i32,
    pub resolved_issues_count: i32,
    pub error: Option<String>,
    pub claimed_by: Option<String>,
    pub attempts: i32,
    pub not_before: Option<Instant>,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    pub version: Option<String>,
    pub project_type: Option<String>,
    pub has_sbom: bool,
    pub plugin_steps: Option<String>,
    pub examined_types: Option<String>,
}

impl ScanRecord {
    /// The scan's target — the repository when it names one — or `None` for a row naming neither,
    /// which only an unrestricted reader sees (`RowVisibility.requireVisibleScan`).
    #[must_use]
    pub fn target(&self) -> Option<crate::target::ScanTarget> {
        crate::target::ScanTarget::of_columns(self.repo_id, self.container_id)
    }
}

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

impl ScanSummary {
    #[must_use]
    pub fn of(scan: &ScanRecord, names: &TargetNames) -> Self {
        let on_repository = scan.repo_id.is_some();
        Self {
            id: scan.id,
            status: scan.status.clone(),
            branch: scan.branch.clone(),
            created_at: scan.created_at,
            duration_ms: scan.duration_ms,
            findings_count: scan.findings_count,
            new_issues_count: scan.new_issues_count,
            resolved_issues_count: scan.resolved_issues_count,
            error: scan.error.clone(),
            claimed_by: scan.claimed_by.clone(),
            attempts: scan.attempts,
            not_before: scan.not_before,
            target_kind: if on_repository {
                "repository"
            } else {
                "container"
            }
            .to_owned(),
            target_id: scan.repo_id.or(scan.container_id),
            target_name: names.of(scan.repo_id, scan.container_id),
        }
    }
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

/// `ExaminedTypes.read`, typed: `None` when the scan never recorded it — unknown, never "examined
/// nothing", which is the empty set. A name this version does not know is left out.
#[must_use]
pub fn examined_set(column: Option<&str>) -> Option<BTreeSet<FindingType>> {
    column.map(|column| {
        column
            .split(',')
            .map(vectispire_kernel::text::java_trim)
            .filter_map(FindingType::from_wire)
            .collect()
    })
}

/// [`examined_set`] as the scan's detail answers it: wire names, sorted by wire name.
#[must_use]
pub fn examined_types(column: Option<&str>) -> Option<Vec<String>> {
    examined_set(column).map(|set| {
        let mut types: Vec<&'static str> = set.into_iter().map(FindingType::wire_name).collect();
        types.sort_unstable();
        types.into_iter().map(str::to_owned).collect()
    })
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

impl ScanDetail {
    #[must_use]
    pub fn of(
        scan: &ScanRecord,
        names: &TargetNames,
        findings: Vec<FindingView>,
        findings_total: i64,
    ) -> Self {
        let shown = i64::try_from(findings.len()).unwrap_or(i64::MAX);
        Self {
            scan: ScanSummary::of(scan, names),
            sub_path: scan.sub_path.clone(),
            project_type: scan.project_type.clone(),
            project_version: scan.version.clone(),
            has_sbom: scan.has_sbom,
            findings_truncated: findings_total > shown,
            findings,
            findings_total,
            plugins: PluginOutcome::read(scan.plugin_steps.as_deref()),
            examined_types: examined_types(scan.examined_types.as_deref()),
        }
    }
}

/// A scan just queued: what the scan triggers answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct QueuedScan {
    pub id: i64,
    /// Computed, not read: a trigger queues, and says `pending`.
    pub status: ScanStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_steps_read_leniently_and_write_every_member() {
        let read = PluginOutcome::read(Some(
            r#"[{"pluginId":"p","manifestDigest":"sha256:a","state":"produced","findings":2,"languages":[],"reason":null,"refusal":null,"signature":"verified","extra":1}]"#,
        ));
        assert_eq!(read.len(), 1);
        assert_eq!(
            serde_json::to_string(&read[0]).expect("json"),
            r#"{"pluginId":"p","manifestDigest":"sha256:a","state":"produced","findings":2,"languages":[],"reason":null,"refusal":null,"signature":"verified"}"#
        );
        assert!(PluginOutcome::read(Some("not json")).is_empty());
        assert!(PluginOutcome::read(Some("  ")).is_empty());
        assert!(PluginOutcome::read(None).is_empty());
    }

    #[test]
    fn examined_types_are_unknown_or_sorted() {
        assert_eq!(examined_types(None), None);
        assert_eq!(examined_types(Some("")), Some(vec![]));
        assert_eq!(
            examined_types(Some("vulnerability, sast,nonsense,eol")),
            Some(vec![
                "eol".to_owned(),
                "sast".to_owned(),
                "vulnerability".to_owned()
            ])
        );
    }
}
