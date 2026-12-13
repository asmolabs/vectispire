//! How a scan was made, served (decision 0049 §4) — Java's `ScanProvenance` and `ScanEvidenceService`:
//! the provenance to whoever sees the scan, and the signed evidence bundle to the roles that take a
//! project's export.
//!
//! **A module of its own, above `scan_evidence` and the zip writer** (`checklists::document_zip`): the record
//! is read by `scan_artifacts`, which the checklists reach, and the bundle inside it would close that loop.
//!
//! **What the bundle states.** `evidence.json` lists the scan, its target, what it examined, each scanner's
//! record and the SHA-256 of every other file in the zip; `evidence.json.sig` is its detached signature by
//! the platform's key, as the project export signs — one signature covering every file, the way a release's
//! checksums file is signed. A scan whose executor reported no evidence says so in words, never with an
//! empty list of records. An output removed by retention, or never kept, is absent from the zip and its
//! record says why; nothing is cut short.
//!
//! **No output is inflated into memory.** Each is stored as one gzip member, and a zip entry is a deflate
//! stream with a CRC-32 and a size: the member's stream goes into the archive as it is, after one bounded
//! pass that checks it against the digest the signed manifest states (Java wrote the zip into a temporary
//! file, inflating every output into it — ARCHITECTURE.md, "Differences with Java").

use crate::checklists::document_zip::{Deflated, Entry, write};
use crate::scan_evidence::gzip::{self, NotGzip};
use crate::scan_evidence::{EvidenceTool, MAX_INFLATED_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vectispire_kernel::instant::Instant;

/// The bundle's manifest, and its detached signature as cosign writes one.
pub const MANIFEST: &str = "evidence.json";
pub const SIGNATURE: &str = "evidence.json.sig";
pub const VERIFY: &str = "VERIFY.txt";
const RAW: &str = "raw/";

/// The manifest's name and version: what a reader checks before reading the rest.
pub const SCHEMA: &str = "vectispire-scan-evidence";
pub const SCHEMA_VERSION: &str = "1.0";

/// The bundle's file name, written once: the server's `Content-Disposition` and the interface's save name, so
/// one scan's proof saves under one name whichever way it was taken.
#[must_use]
pub fn file_name(scan: i64) -> String {
    format!("vectispire-scan-{scan}-evidence.zip")
}

/// What a manifest says for a scan whose executor reported nothing (decision 0049 §4).
pub const NOT_REPORTED: &str = "The executor that ran this scan reported no evidence — a scan from before Vectispire recorded it, or one run by an agent older than that. No scanner's run is recorded, which says nothing of whether the scanners ran.";

/// One scan's evidence record as stored — `t_scan_evidence`'s row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecord {
    pub id: i64,
    pub tool: String,
    pub image_ref: String,
    pub image_digest: Option<String>,
    pub tool_version: Option<String>,
    pub started_at: Instant,
    pub ended_at: Instant,
    pub exit_code: Option<i32>,
    /// A JSON object as text; anything else reads as no detail.
    pub details: Option<String>,
    /// The gzip member, when the row is read with its output.
    pub raw: Option<Vec<u8>>,
    pub raw_sha256: Option<String>,
    pub raw_bytes: Option<i64>,
    pub raw_absent_reason: Option<String>,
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

impl ToolProvenance {
    #[must_use]
    pub fn of(record: &StoredRecord) -> Self {
        Self {
            tool: record.tool.clone(),
            image_ref: record.image_ref.clone(),
            image_digest: record.image_digest.clone(),
            tool_version: record.tool_version.clone(),
            started_at: record.started_at,
            ended_at: record.ended_at,
            exit_code: record.exit_code,
            details: record
                .details
                .as_deref()
                .and_then(|text| serde_json::from_str::<Value>(text).ok())
                .and_then(|value| match value {
                    Value::Object(details) => Some(details),
                    _ => None,
                })
                .unwrap_or_default(),
            raw_kept: record.raw_absent_reason.is_none(),
            raw_sha256: record.raw_sha256.clone(),
            raw_bytes: record.raw_bytes,
            raw_absent_reason: record.raw_absent_reason.clone(),
        }
    }
}

/// What the bundle states of the scan beside its provenance.
#[derive(Debug, Clone, Copy)]
pub struct ScanFacts<'a> {
    pub status: &'a str,
    pub created_at: Instant,
    pub sub_path: Option<&'a str>,
}

/// A file of the bundle besides its manifest: the SBOM, or a scanner's kept output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub source: String,
    /// The record it belongs to, `None` for the SBOM.
    pub record: Option<i64>,
    content: Content,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    Plain(Vec<u8>),
    Deflated(Vec<u8>, Deflated),
}

/// A stored output no longer matches the digest and size its record states: the bundle is not served,
/// since the signature would vouch for a file it does not describe.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The stored output {path} no longer matches its recorded SHA-256 or size ({reason}); the bundle is not served."
)]
pub struct Tampered {
    pub path: String,
    pub reason: String,
}

/// The bundle's files besides its manifest: the SBOM first, then each kept output in record order — two
/// runs of one tool each their own file, never one over the other. Every output is checked here, inflated
/// once through a digest and dropped as it comes.
///
/// # Errors
/// [`Tampered`]: an output that does not inflate to its record's digest and size.
pub fn parts(sbom: Option<&str>, records: &[StoredRecord]) -> Result<Vec<Part>, Tampered> {
    let mut parts = Vec::new();
    if let Some(sbom) = sbom {
        let bytes = sbom.as_bytes().to_vec();
        parts.push(Part {
            path: format!("{RAW}{}", EvidenceTool::Syft.file_name()),
            sha256: vectispire_kernel::digest::sha256_hex(&bytes),
            bytes: bytes.len() as u64,
            source: "the scan's SBOM, as the cataloguer produced it".to_owned(),
            record: None,
            content: Content::Plain(bytes),
        });
    }
    for record in records {
        let (Some(tool), Some(raw), Some(sha256), Some(size)) = (
            EvidenceTool::from_wire(&record.tool),
            record.raw.as_ref(),
            record.raw_sha256.as_ref(),
            record.raw_bytes.and_then(|b| u64::try_from(b).ok()),
        ) else {
            continue;
        };
        if !tool.keeps_raw() {
            continue;
        }
        let name = tool.file_name();
        let mut path = format!("{RAW}{name}");
        let mut second = 2;
        while parts.iter().any(|part| part.path == path) {
            let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
            path = format!("{RAW}{stem}-{second}.{extension}");
            second += 1;
        }
        let tampered = |reason: String| Tampered {
            path: path.clone(),
            reason,
        };
        let inflated = gzip::inflate(raw, size.min(MAX_INFLATED_BYTES), |_| {})
            .map_err(|e: NotGzip| tampered(e.to_string()))?;
        if inflated.sha256 != *sha256 || inflated.bytes != size {
            return Err(tampered("its digest differs".to_owned()));
        }
        let deflate = raw[inflated.deflate.clone()].to_vec();
        parts.push(Part {
            path,
            sha256: sha256.clone(),
            bytes: size,
            source: format!("{}'s output", tool.wire_name()),
            record: Some(record.id),
            content: Content::Deflated(
                deflate,
                Deflated {
                    crc32: inflated.crc32,
                    size: u32::try_from(size).unwrap_or(u32::MAX),
                },
            ),
        });
    }
    Ok(parts)
}

/// `evidence.json`, pretty-printed as Jackson's default printer writes it.
///
/// # Errors
/// What serialization refuses.
pub fn manifest(
    provenance: &ScanProvenance,
    facts: ScanFacts<'_>,
    records: &[StoredRecord],
    parts: &[Part],
    generated_at: Instant,
    product_version: &str,
    signing_key_id: &str,
) -> serde_json::Result<Vec<u8>> {
    let tools: Vec<Value> = provenance
        .tools
        .iter()
        .zip(records)
        .map(|(tool, record)| {
            json!({
                "tool": tool.tool,
                "image_ref": tool.image_ref,
                "image_digest": tool.image_digest,
                "tool_version": tool.tool_version,
                "started_at": tool.started_at.java_string(),
                "ended_at": tool.ended_at.java_string(),
                "exit_code": tool.exit_code,
                "details": tool.details,
                "raw_file": parts.iter().find(|p| p.record == Some(record.id)).map(|p| p.path.clone()),
                "raw_sha256": tool.raw_sha256,
                "raw_bytes": tool.raw_bytes,
                "raw_absent_reason": tool.raw_absent_reason,
            })
        })
        .collect();
    let files: Vec<Value> = parts
        .iter()
        .map(|part| {
            json!({
                "path": part.path,
                "sha256": part.sha256,
                "bytes": part.bytes,
                "source": part.source,
            })
        })
        .collect();
    let document = json!({
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at.java_string(),
        "generator": { "product": "Vectispire", "version": product_version },
        "signing_key_id": signing_key_id,
        "scan": {
            "id": provenance.scan_id,
            "status": facts.status,
            "created_at": facts.created_at.java_string(),
            "branch": provenance.branch,
            "sub_path": facts.sub_path,
            "target": {
                "kind": provenance.target_kind,
                "id": provenance.target_id,
                "name": provenance.target_name,
            },
        },
        "scanned_commit": provenance.scanned_commit,
        "image_digest": provenance.image_digest,
        "executor_reported": provenance.reported,
        "statement": if provenance.reported { None } else { Some(NOT_REPORTED) },
        "tools": tools,
        "files": files,
    });
    vectispire_kernel::jackson_json::to_jackson_pretty_vec(&document)
}

/// The archive: the manifest, its signature, every part, then the two commands an auditor runs.
#[must_use]
pub fn zip(manifest: &[u8], signature: &str, parts: Vec<Part>) -> Vec<u8> {
    let verify = verify(&parts);
    let mut entries = vec![
        Entry::of(MANIFEST, manifest.to_vec()),
        Entry::of(SIGNATURE, signature.as_bytes().to_vec()),
    ];
    for part in parts {
        entries.push(match part.content {
            Content::Plain(bytes) => Entry::of(part.path, bytes),
            Content::Deflated(deflate, inflated) => Entry::deflated(part.path, deflate, inflated),
        });
    }
    entries.push(Entry::of(VERIFY, verify.into_bytes()));
    write(&entries)
}

/// The two commands an auditor runs, offline, in the directory the zip was extracted into.
#[must_use]
pub fn verify(parts: &[Part]) -> String {
    let mut text = String::from(
        "This bundle is one scan's evidence, signed by the Vectispire installation that ran it.

1. Check the manifest's signature with the installation's public key, downloaded from
   /api/v1/crypto/public-key.pub:

   cosign verify-blob --key public-key.pub --signature evidence.json.sig evidence.json

2. Check every other file against the SHA-256 the signed manifest lists for it (\"files\"):

",
    );
    if parts.is_empty() {
        text.push_str("   (no raw file in this bundle: evidence.json says why for each scanner)\n");
    } else {
        text.push_str("   sha256sum --check <<'EOF'\n");
        for part in parts {
            text.push_str(&format!("   {}  {}\n", part.sha256, part.path));
        }
        text.push_str("   EOF\n");
    }
    text.push_str(
        "
The digests above are copied from evidence.json for convenience; only those in the signed
manifest are vouched for. Gitleaks' report is reduced, on the executor, to the fields that
locate a finding, and Semgrep's loses the source it quotes: evidence.json lists what was removed.
",
    );
    text
}
