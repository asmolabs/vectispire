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

/// How many of a repository's newest scans `GET /api/v1/repositories/{id}/sbom/latest` reads — the window of
/// the CLI's `sbom --repo-id` (`GET /api/v1/scans?repo_id=…&limit=50`), so the screen and the CLI look at
/// the same scans.
pub const LATEST_SBOM_WINDOW: i64 = 50;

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

impl LatestSbom {
    /// The answer for `history`, a repository's newest scans, newest first. Only a completed scan counts:
    /// a pending or running one has no SBOM yet and a failed one never will — the CLI's rule. Every
    /// completed scan of the window is looked at, not only the newest: the server reads the window in one
    /// query, where the Angular screen paid one request per scan and stopped at five.
    #[must_use]
    pub fn of(history: &[ScanRecord], names: &TargetNames) -> Self {
        let completed: Vec<&ScanRecord> = history
            .iter()
            .filter(|scan| scan.status == Lenient::Known(ScanStatus::Completed))
            .collect();
        let source = completed.iter().find(|scan| scan.has_sbom);
        let newer_without_sbom = match (completed.first(), source) {
            (Some(newest), Some(found)) if newest.id != found.id => {
                Some(ScanSummary::of(newest, names))
            }
            _ => None,
        };
        Self {
            scan: source.map(|scan| ScanSummary::of(scan, names)),
            newer_without_sbom,
            completed_examined: i64::try_from(completed.len()).unwrap_or(i64::MAX),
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

    fn record(id: i64, status: &str, has_sbom: bool) -> ScanRecord {
        ScanRecord {
            id,
            status: Lenient::read(status),
            branch: "main".to_owned(),
            sub_path: None,
            created_at: Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant"),
            duration_ms: None,
            findings_count: 0,
            new_issues_count: 0,
            resolved_issues_count: 0,
            error: None,
            claimed_by: None,
            attempts: 0,
            not_before: None,
            repo_id: Some(1),
            container_id: None,
            version: None,
            project_type: None,
            has_sbom,
            plugin_steps: None,
            examined_types: None,
        }
    }

    fn latest(history: &[ScanRecord]) -> (Option<i64>, Option<i64>, i64) {
        let answer = LatestSbom::of(history, &TargetNames::default());
        (
            answer.scan.map(|s| s.id),
            answer.newer_without_sbom.map(|s| s.id),
            answer.completed_examined,
        )
    }

    #[test]
    fn the_newest_completed_scan_with_an_sbom_is_the_source() {
        // A running scan newer than the source is not "a newer scan without an SBOM": it has none yet.
        let history = [
            record(9, "running", false),
            record(8, "completed", true),
            record(7, "completed", true),
        ];
        assert_eq!(latest(&history), (Some(8), None, 2));
    }

    #[test]
    fn a_newer_completed_scan_without_one_is_named() {
        let history = [
            record(9, "failed", true),
            record(8, "completed", false),
            record(7, "completed", false),
            record(6, "completed", true),
        ];
        assert_eq!(latest(&history), (Some(6), Some(8), 3));
    }

    #[test]
    fn no_completed_scan_and_no_sbom_are_told_apart() {
        assert_eq!(
            latest(&[record(3, "pending", false), record(2, "failed", true)]),
            (None, None, 0)
        );
        assert_eq!(
            latest(&[record(3, "completed", false), record(2, "completed", false)]),
            (None, None, 2)
        );
        assert_eq!(latest(&[]), (None, None, 0));
    }

    #[test]
    fn the_answer_names_its_members_as_the_contract_does() {
        let answer = LatestSbom::of(&[record(4, "completed", true)], &TargetNames::default());
        let json = serde_json::to_value(&answer).expect("json");
        let mut keys: Vec<&str> = json
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["completedExamined", "newerWithoutSbom", "scan"]);
    }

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
