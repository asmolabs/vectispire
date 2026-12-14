//! The wire side of the domain's `imports::views`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::imports::views`.

use serde::Deserialize;
use serde::Serialize;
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
