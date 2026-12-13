//! The `evidence` member of an agent's result — the form Java's agent wrote (`ScanArtifacts.evidence`,
//! decision 0049), Rust's contract from 2.0.0:
//!
//! ```json
//! "evidence": {
//!   "scannedCommit": "…40 or 64 hex…" | null,
//!   "imageDigest": "sha256:…" | null,
//!   "tools": [{
//!     "tool": "grype", "imageRef": "anchore/grype@sha256:…", "imageDigest": "sha256:…" | null,
//!     "toolVersion": "0.87.0" | null, "startedAt": "2026-12-01T10:00:00.123456Z", "endedAt": "…",
//!     "exitCode": 0 | null, "details": { … }, "raw": "<base64 of a gzip member>" | null,
//!     "rawSha256": "…64 hex…" | null, "rawBytes": 42 | null, "rawAbsentReason": "…" | null
//!   }]
//! }
//! ```
//!
//! **Optional**: an agent that sends none — absent or `null` — is served all the same, and its scan says
//! no evidence was reported (decision 0043 §2). An optional member an older agent omits is not a break, so
//! the contract number does not move. **Read strictly where it is present**: a member of the wrong type is
//! an agent's defect, refused like any other in the body; what is well-formed but not believable — a tool
//! this control plane does not know, a time past year 9999, an output that does not match its digest — is
//! the store's to drop, record by record, never the result's.

use super::{ScanEvidence, ToolRun};
use base64::Engine as _;
use serde_json::{Map, Value, json};
use vectispire_kernel::instant::Instant;

/// The `evidence` member is not of the form above.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UnreadableEvidence(pub &'static str);

type Read<T> = Result<T, UnreadableEvidence>;

/// The member as an agent sent it: `None` for none.
///
/// # Errors
/// A member of the wrong type, a time that is not ISO-8601, an output that is not base64.
pub fn read(value: Option<&Value>) -> Read<Option<ScanEvidence>> {
    let object = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(object)) => object,
        Some(_) => return Err(UnreadableEvidence("evidence: not an object")),
    };
    let tools = match object.get("tools") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(runs)) => runs
            .iter()
            .map(|run| match run {
                Value::Object(run) => run_of(run),
                _ => Err(UnreadableEvidence(
                    "evidence.tools: an element that is not an object",
                )),
            })
            .collect::<Read<_>>()?,
        Some(_) => return Err(UnreadableEvidence("evidence.tools: not an array")),
    };
    Ok(Some(ScanEvidence {
        scanned_commit: non_blank(text(object, "scannedCommit")?),
        image_digest: non_blank(text(object, "imageDigest")?),
        tools,
    }))
}

fn run_of(run: &Map<String, Value>) -> Read<ToolRun> {
    Ok(ToolRun {
        tool: text(run, "tool")?.ok_or(UnreadableEvidence("evidence.tools.tool: missing"))?,
        image_ref: text(run, "imageRef")?.unwrap_or_default(),
        image_digest: non_blank(text(run, "imageDigest")?),
        tool_version: non_blank(text(run, "toolVersion")?),
        started_at: instant(run, "startedAt")?,
        ended_at: instant(run, "endedAt")?,
        exit_code: match run.get("exitCode") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => Some(
                n.as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or(UnreadableEvidence("evidence.tools.exitCode: not an int"))?,
            ),
            Some(_) => return Err(UnreadableEvidence("evidence.tools.exitCode: not a number")),
        },
        details: match run.get("details") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(details)) => details.clone(),
            Some(_) => return Err(UnreadableEvidence("evidence.tools.details: not an object")),
        },
        raw: text(run, "raw")?
            .map(|encoded| {
                base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| UnreadableEvidence("evidence.tools.raw: not base64"))
            })
            .transpose()?,
        raw_sha256: text(run, "rawSha256")?,
        raw_bytes: match run.get("rawBytes") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => Some(
                n.as_u64()
                    .ok_or(UnreadableEvidence("evidence.tools.rawBytes: not a size"))?,
            ),
            Some(_) => return Err(UnreadableEvidence("evidence.tools.rawBytes: not a number")),
        },
        raw_absent_reason: text(run, "rawAbsentReason")?,
    })
}

fn text(object: &Map<String, Value>, name: &'static str) -> Read<Option<String>> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(UnreadableEvidence(
            "evidence: a text member that is not text",
        )),
    }
}

fn non_blank(value: Option<String>) -> Option<String> {
    value.filter(|v| !vectispire_kernel::text::java_strip(v).is_empty())
}

fn instant(object: &Map<String, Value>, name: &'static str) -> Read<Instant> {
    let text = text(object, name)?.ok_or(UnreadableEvidence(
        "evidence.tools: a run without its times",
    ))?;
    Instant::parse(&text)
        .map_err(|_| UnreadableEvidence("evidence.tools: a time that is not ISO-8601"))
}

/// The member as an agent writes it.
#[must_use]
pub fn write(evidence: &ScanEvidence) -> Value {
    json!({
        "scannedCommit": evidence.scanned_commit,
        "imageDigest": evidence.image_digest,
        "tools": evidence.tools.iter().map(|run| json!({
            "tool": run.tool,
            "imageRef": run.image_ref,
            "imageDigest": run.image_digest,
            "toolVersion": run.tool_version,
            "startedAt": run.started_at.java_string(),
            "endedAt": run.ended_at.java_string(),
            "exitCode": run.exit_code,
            "details": run.details,
            "raw": run.raw.as_ref().map(|raw| base64::engine::general_purpose::STANDARD.encode(raw)),
            "rawSha256": run.raw_sha256,
            "rawBytes": run.raw_bytes,
            "rawAbsentReason": run.raw_absent_reason,
        })).collect::<Vec<_>>(),
    })
}
