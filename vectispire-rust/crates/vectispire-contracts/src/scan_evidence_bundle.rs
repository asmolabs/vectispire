//! The wire side of the domain's `scan_evidence_bundle`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scan_evidence_bundle`.

use serde::Deserialize;
use serde::Serialize;
use serde_json::Map;
use serde_json::Value;
use vectispire_kernel::instant::Instant;

/// The bundle's file name, written once: the server's `Content-Disposition` and the interface's save name, so
/// one scan's proof saves under one name whichever way it was taken.
#[must_use]
pub fn file_name(scan: i64) -> String {
    format!("vectispire-scan-{scan}-evidence.zip")
}

/// How one scan was made, as its executor recorded it — the provenance alone: digests, versions, times,
/// nothing of any output, no signature. What `GET /api/v1/scans/{id}/provenance` answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScanProvenance {
    pub scan_id: i64,
    /// `repository` or `container`.
    pub target_kind: String,
    pub target_id: Option<i64>,
    /// The target's name, or `deleted target` for one gone since.
    pub target_name: String,
    pub branch: String,
    /// The commit the clone checked out; `null` for an image, or when the executor did not say.
    pub scanned_commit: Option<String>,
    /// The registry digest the pull resolved an image target to; `null` for a repository, or when the
    /// runtime did not say.
    pub image_digest: Option<String>,
    /// Whether the executor reported any evidence. False for a scan from before the record and for one an
    /// older agent ran: `tools` is then empty because nothing was recorded, which says nothing of whether
    /// the scanners ran — never read it as "no scanner ran".
    pub reported: bool,
    /// Each scanner run, in the order they ran; a scanner that did not run has no entry.
    pub tools: Vec<ToolProvenance>,
}

/// One scanner run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ToolProvenance {
    /// `syft`, `grype`, `gitleaks`, `semgrep` or `checkov`.
    pub tool: String,
    /// The image the executor was configured to start, as named.
    pub image_ref: String,
    /// The registry digest the runtime started; `null` when it did not say.
    pub image_digest: Option<String>,
    /// The tool's own word for its version, or its image's label; `null` when neither says.
    pub tool_version: Option<String>,
    pub started_at: Instant,
    pub ended_at: Instant,
    /// `null` when the run was stopped before it exited — a timeout, a kill.
    pub exit_code: Option<i32>,
    /// What else the run depended on: `database` and `databaseGeneration` for Grype, `rulesHash`,
    /// `ruleTreeSha256` and `ruleTreeFiles` for Semgrep, `configSha256` for Gitleaks, `redactedFields`
    /// wherever a redaction removed something.
    #[cfg_attr(feature = "schema", schemars(with = "Map<String, Value>"))]
    pub details: Map<String, Value>,
    /// Whether the output is kept, and so in the evidence bundle.
    pub raw_kept: bool,
    /// SHA-256 of the output as kept — redacted, uncompressed — hexadecimal; `null` when none was read.
    pub raw_sha256: Option<String>,
    /// Its size, uncompressed.
    pub raw_bytes: Option<i64>,
    /// Why the output is not kept, when it is not.
    pub raw_absent_reason: Option<String>,
}
