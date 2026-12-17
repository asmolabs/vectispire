//! What one scan observed, as the backlog folds it — Java's `ObservedFinding`, `ScanIngestor.Observation`
//! and `ScanIngestor.Reconciliation`. The contract between building findings from a result
//! (`vectispire_domain::ingest`) and folding them into a target's issues (`vectispire_storage::backlog`).
//!
//! **The fingerprint is computed from these values**, before anything is clipped to a column: a value
//! cut here would move the issue's identity and recreate it, its triage lost.

use crate::issue::{FindingType, Severity};
use crate::target::ScanTarget;
use std::collections::{BTreeMap, BTreeSet};

/// One finding, whole. Optional where Java's record holds a `null`.
#[derive(Debug, Clone, PartialEq)]
pub struct ObservedFinding {
    pub kind: FindingType,
    /// The tool that produced it: `grype`, `gitleaks`, `checkov`, `semgrep`, a plugin's id…
    pub source: String,
    /// The rule, the CVE, the check: what the finding is an instance of. `None` stays `NULL` on the
    /// issue; the fingerprint reads it as `""`, as Java's does.
    pub identifier: Option<String>,
    pub severity: Severity,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    /// Declared by the manifest (`true`), dragged in (`false`), or not known.
    pub direct_dependency: Option<bool>,
    pub owasp_category: Option<String>,
    /// Canonical comma-separated CWE list (`CWE-22,CWE-89`); never in the fingerprint.
    pub cwes: Option<String>,
    /// Canonical comma-separated ASVS requirement IDs (`V1.2.4,V5.3.2`); never in the fingerprint.
    pub asvs_refs: Option<String>,
    pub epss_score: Option<f64>,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub fix_state: Option<String>,
    pub fix_versions: Option<String>,
    pub link: Option<String>,
    /// In CISA's catalogue of vulnerabilities exploited in the wild.
    pub kev: bool,
    pub description: Option<String>,
    /// A plugin's or an import's tool key (`plugin:<id>`); `None` for the built-in scanners.
    pub tool: Option<String>,
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
    /// The suppression its author wrote over it in the scanned source, reported rather than obeyed:
    /// a person decides, not the commit. **Not in the fingerprint**, which is the finding's without it.
    pub suppressed_in_source: Option<String>,
}

/// A scan's findings and **what it examined**: a type or a tool it examined and did not see again
/// resolves its issues; one it did not examine leaves them alone (decision 0007).
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub scan_id: i64,
    pub target: ScanTarget,
    pub findings: Vec<ObservedFinding>,
    pub scanned_types: BTreeSet<FindingType>,
    pub scanned_tools: BTreeSet<String>,
    /// A description per identifier, for the issues it creates.
    pub descriptions: BTreeMap<String, String>,
}

/// What folding an observation did to the target's issues.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reconciliation {
    pub created: i32,
    pub resolved: i32,
    pub reopened: i32,
    pub still_open: i32,
    /// The issue each finding is an occurrence of, in the order of [`Observation::findings`].
    pub issue_ids: Vec<i64>,
}
