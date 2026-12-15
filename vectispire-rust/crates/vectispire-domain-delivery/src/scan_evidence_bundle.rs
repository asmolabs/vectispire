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
use serde_json::{Value, json};
use vectispire_kernel::instant::Instant;

/// The bundle's manifest, and its detached signature as cosign writes one.
pub const MANIFEST: &str = "evidence.json";
pub const SIGNATURE: &str = "evidence.json.sig";
pub const VERIFY: &str = "VERIFY.txt";
const RAW: &str = "raw/";

/// The manifest's name and version: what a reader checks before reading the rest.
pub const SCHEMA: &str = "vectispire-scan-evidence";
pub const SCHEMA_VERSION: &str = "1.0";

pub use vectispire_contracts::scan_evidence_bundle::{ScanProvenance, ToolProvenance, file_name};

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

struct VerifiedRecord {
    tool: EvidenceTool,
    sha256: String,
    bytes: u64,
    deflated: Deflated,
    range: std::ops::Range<usize>,
}

/// Checks `record`'s compressed output against its recorded SHA-256 and size, streaming inflated bytes
/// into `sink`. Returns `Ok(None)` when the record carries no kept output.
fn verify_record(
    path: &str,
    record: &StoredRecord,
    sink: impl FnMut(&[u8]),
) -> Result<Option<VerifiedRecord>, Tampered> {
    let (Some(tool), Some(raw), Some(sha256), Some(size)) = (
        EvidenceTool::from_wire(&record.tool),
        record.raw.as_ref(),
        record.raw_sha256.as_ref(),
        record.raw_bytes.and_then(|b| u64::try_from(b).ok()),
    ) else {
        return Ok(None);
    };
    if !tool.keeps_raw() {
        return Ok(None);
    }
    let tampered = |reason: String| Tampered {
        path: path.to_owned(),
        reason,
    };
    let inflated = gzip::inflate(raw, size.min(MAX_INFLATED_BYTES), sink)
        .map_err(|e: NotGzip| tampered(e.to_string()))?;
    if inflated.sha256 != *sha256 || inflated.bytes != size {
        return Err(tampered("its digest differs".to_owned()));
    }
    Ok(Some(VerifiedRecord {
        tool,
        sha256: sha256.clone(),
        bytes: size,
        deflated: Deflated {
            crc32: inflated.crc32,
            size: u32::try_from(size).unwrap_or(u32::MAX),
        },
        range: inflated.deflate,
    }))
}

/// Inflates and verifies one scanner's kept raw output against its recorded SHA-256 and byte count.
///
/// Returns `Ok(None)` when the record carries no output (removed by retention, over the cap, or Syft's
/// SBOM which lives on `t_scan.sbom`).
///
/// # Errors
/// [`Tampered`]: the compressed stream does not inflate to the record's digest and size.
pub fn inflate_record(record: &StoredRecord) -> Result<Option<Vec<u8>>, Tampered> {
    let Some(tool) = EvidenceTool::from_wire(&record.tool) else {
        return Ok(None);
    };
    let path = format!("{RAW}{}", tool.file_name());
    let mut bytes = Vec::new();
    let Some(_) = verify_record(&path, record, |chunk| bytes.extend_from_slice(chunk))? else {
        return Ok(None);
    };
    Ok(Some(bytes))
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
        let Some(tool) = EvidenceTool::from_wire(&record.tool) else {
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
        let Some(verified) = verify_record(&path, record, |_| {})? else {
            continue;
        };
        let Some(raw) = record.raw.as_ref() else {
            continue;
        };
        let deflate = raw[verified.range].to_vec();
        parts.push(Part {
            path,
            sha256: verified.sha256,
            bytes: verified.bytes,
            source: format!("{}'s output", verified.tool.wire_name()),
            record: Some(record.id),
            content: Content::Deflated(deflate, verified.deflated),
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

/// What [`ToolProvenance`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait ToolProvenanceExt: Sized {
    #[must_use]
    fn of(record: &StoredRecord) -> Self;
}

impl ToolProvenanceExt for ToolProvenance {
    fn of(record: &StoredRecord) -> Self {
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

#[cfg(test)]
mod tests;
