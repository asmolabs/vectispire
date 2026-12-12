//! The records the import routes answer — Java's `SarifImportView`, `CoverageImportView`,
//! `TestReportImportView` and `BuildSbomView`, field for field (**CI/CD contracts**): `camelCase` as
//! the records name them, an absent value written `null`.

use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;

/// An accepted SARIF import: what was declared, by which source and key, and what it did to the
/// repository's backlog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SarifImportView {
    pub id: i64,
    pub source_id: i64,
    pub source_slug: String,
    pub repo_id: i64,
    /// One `name version` per run, in the report's order — split from the stored text, which the
    /// import clips at 1,000 characters.
    pub tools: Vec<String>,
    /// The tool keys whose runs were accepted, sorted; `null` — never an empty list — for an import
    /// accepted before they were recorded (V53).
    pub tool_keys: Option<Vec<String>>,
    pub document_sha256: String,
    pub results_count: i32,
    pub created_count: i32,
    pub resolved_count: i32,
    pub reopened_count: i32,
    pub imported_at: Instant,
    pub imported_by: String,
    pub api_key_id: String,
}

/// A row of `t_sarif_import`, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifImportRecord {
    pub id: i64,
    pub source_id: i64,
    pub source_slug: String,
    pub repo_id: i64,
    pub tools: String,
    pub tool_keys: Option<String>,
    pub document_sha256: String,
    pub results_count: i32,
    pub created_count: i32,
    pub resolved_count: i32,
    pub reopened_count: i32,
    pub imported_at: Instant,
    pub imported_by: String,
    pub api_key_id: String,
}

/// The stored text split back into its entries: a comma always separates (a declared tool name holds
/// none, a version's commas were written as semicolons), each stripped, the empty ones dropped.
fn split(stored: &str) -> Vec<String> {
    stored
        .split(',')
        .map(vectispire_kernel::text::java_strip)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

impl From<SarifImportRecord> for SarifImportView {
    fn from(row: SarifImportRecord) -> Self {
        Self {
            id: row.id,
            source_id: row.source_id,
            source_slug: row.source_slug,
            repo_id: row.repo_id,
            tools: split(&row.tools),
            tool_keys: row.tool_keys.as_deref().map(split),
            document_sha256: row.document_sha256,
            results_count: row.results_count,
            created_count: row.created_count,
            resolved_count: row.resolved_count,
            reopened_count: row.reopened_count,
            imported_at: row.imported_at,
            imported_by: row.imported_by,
            api_key_id: row.api_key_id,
        }
    }
}

/// An accepted coverage report: its figures, never the document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CoverageImportView {
    pub id: i64,
    pub source_id: i64,
    pub source_slug: String,
    pub repo_id: i64,
    pub format: String,
    pub tool_version: Option<String>,
    pub lines_covered: i64,
    pub lines_total: i64,
    pub branches_covered: Option<i64>,
    pub branches_total: Option<i64>,
    pub commit: Option<String>,
    pub branch: Option<String>,
    pub document_sha256: String,
    pub imported_at: Instant,
    pub imported_by: String,
    pub api_key_id: String,
    /// `kept`, `too_many`, `path_refused`, `inconsistent`; `null` for an import from before V71.
    pub packages_state: Option<String>,
}

/// An accepted test report: its totals; its suites are kept beside it, not answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TestReportImportView {
    pub id: i64,
    pub source_id: i64,
    pub source_slug: String,
    pub repo_id: i64,
    pub format: String,
    pub documents_count: i32,
    pub suites_count: i32,
    pub tests_count: i32,
    pub failures_count: i32,
    pub errors_count: i32,
    pub skipped_count: i32,
    pub commit: Option<String>,
    pub branch: Option<String>,
    pub document_sha256: String,
    pub imported_at: Instant,
    pub imported_by: String,
    pub api_key_id: String,
}

/// An accepted build SBOM, without its components, with the newest scan it completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BuildSbomView {
    pub id: i64,
    pub source_id: i64,
    pub source_slug: String,
    pub repo_id: i64,
    pub spec_version: String,
    pub tool: Option<String>,
    pub components_count: i32,
    pub commit: Option<String>,
    pub branch: Option<String>,
    pub document_sha256: String,
    pub imported_at: Instant,
    pub imported_by: String,
    pub api_key_id: String,
    /// The newest scan whose inventory it completed: `null` when there is no completed scan holding an
    /// inventory yet, a branch no scan is of, or a newer SBOM took its place.
    pub completed_scan_id: Option<i64>,
}

/// `, commit …, branch …`: the pipeline's word, as the audit entries add it.
fn stated(commit: Option<&str>, branch: Option<&str>) -> String {
    let commit = commit.map_or_else(String::new, |c| format!(", commit {c}"));
    let branch = branch.map_or_else(String::new, |b| format!(", branch {b}"));
    format!("{commit}{branch}")
}

fn abbreviated(sha256: &str) -> &str {
    &sha256[..sha256.len().min(12)]
}

impl CoverageImportView {
    /// The audit entry (`COVERAGE_IMPORTED`); `packages` is
    /// [`super::coverage::packages_described`]'s.
    #[must_use]
    pub fn described(&self, packages: &str) -> String {
        // Java prints the pair whenever a total was counted; the two are written together.
        let branches = match (self.branches_covered, self.branches_total) {
            (Some(covered), Some(total)) => format!(", branches {covered}/{total}"),
            _ => String::new(),
        };
        format!(
            "Coverage from source \"{}\" ({}) recorded for repository {}: lines {}/{}{branches}{packages}{}, sha256 {}.",
            self.source_slug,
            self.format,
            self.repo_id,
            self.lines_covered,
            self.lines_total,
            stated(self.commit.as_deref(), self.branch.as_deref()),
            abbreviated(&self.document_sha256)
        )
    }
}

impl TestReportImportView {
    /// The audit entry (`TEST_REPORT_IMPORTED`).
    #[must_use]
    pub fn described(&self) -> String {
        format!(
            "Test report from source \"{}\" ({}, {} document(s)) recorded for repository {}: {} suite(s), {} test(s), {} failed, {} in error, {} skipped{}, sha256 {}.",
            self.source_slug,
            self.format,
            self.documents_count,
            self.repo_id,
            self.suites_count,
            self.tests_count,
            self.failures_count,
            self.errors_count,
            self.skipped_count,
            stated(self.commit.as_deref(), self.branch.as_deref()),
            abbreviated(&self.document_sha256)
        )
    }
}

impl BuildSbomView {
    /// The audit entry (`BUILD_SBOM_IMPORTED`).
    #[must_use]
    pub fn described(&self) -> String {
        let tool = self
            .tool
            .as_deref()
            .map_or_else(String::new, |tool| format!(", {tool}"));
        let completed = self.completed_scan_id.map_or_else(
            || ", no scan completed yet".to_owned(),
            |scan| format!(", scan {scan} completed"),
        );
        format!(
            "Build SBOM from source \"{}\" (CycloneDX {}{tool}) recorded for repository {}: {} component(s){completed}{}, sha256 {}.",
            self.source_slug,
            self.spec_version,
            self.repo_id,
            self.components_count,
            stated(self.commit.as_deref(), self.branch.as_deref()),
            abbreviated(&self.document_sha256)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(tools: &str, tool_keys: Option<&str>) -> SarifImportRecord {
        SarifImportRecord {
            id: 1,
            source_id: 2,
            source_slug: "team-ci".to_owned(),
            repo_id: 3,
            tools: tools.to_owned(),
            tool_keys: tool_keys.map(str::to_owned),
            document_sha256: "a".repeat(64),
            results_count: 0,
            created_count: 0,
            resolved_count: 0,
            reopened_count: 0,
            imported_at: Instant::EPOCH,
            imported_by: "pipeline".to_owned(),
            api_key_id: "00000000-0000-0000-0000-000000000001".to_owned(),
        }
    }

    #[test]
    fn the_stored_text_reads_back_as_the_lists_it_was_joined_from() {
        let view = SarifImportView::from(record(
            "Semgrep OSS 1.90.0; build 7, SonarQube 10.4",
            Some("import:team-ci/semgrep oss,import:team-ci/sonarqube"),
        ));
        assert_eq!(
            view.tools,
            ["Semgrep OSS 1.90.0; build 7", "SonarQube 10.4"]
        );
        assert_eq!(
            view.tool_keys.as_deref(),
            Some(
                &[
                    "import:team-ci/semgrep oss".to_owned(),
                    "import:team-ci/sonarqube".to_owned()
                ][..]
            )
        );
    }

    #[test]
    fn keys_not_recorded_are_null_never_an_empty_list() {
        let view = SarifImportView::from(record("Semgrep OSS 1.89.0", None));
        assert_eq!(view.tool_keys, None);
        let json = serde_json::to_value(&view).expect("json");
        assert!(json["toolKeys"].is_null());
        assert_eq!(json["documentSha256"], "a".repeat(64));
        assert!(json.get("apiKeyId").is_some());
    }
}
