//! How a scan was made — Java's `ScanEvidence`, `EvidenceTool` and `EvidenceRaw` (decision 0049): what the
//! executor examined, and for each scanner it started, what ran, when, how it ended and what it printed.
//!
//! **Recorded where the scanners run, never on the control plane.** The control plane knows what it
//! configured; only the executor knows what an override or a re-tagged mirror resolved to on its host, which
//! is the difference an auditor asks about.
//!
//! **A scanner that did not run has no record** — not an empty one, which would say it ran with no image and
//! no version (decision 0007). And a scan whose executor reported no evidence at all — an agent older than the
//! record — carries `None` on [`crate::scan_artifacts::ScanArtifacts::evidence`], never an evidence with no
//! tool, which would say every scanner ran unrecorded.
//!
//! **An output is never cut short**: it is kept whole, gzip-compressed, or not at all, with its reason; its
//! SHA-256 and size are kept whenever it was read, so that a document stored elsewhere can still be matched
//! against it. Half a JSON document is not evidence of anything, and reads as if it were.

pub mod gzip;
pub mod redaction;
mod wire;

#[cfg(test)]
mod tests;

use serde_json::{Map, Value};
use std::collections::BTreeSet;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

pub use wire::{UnreadableEvidence, read, write};

/// The most a tool's output may weigh once compressed and still be kept, by default: 16 MiB, Java's
/// `EvidenceRaw.CAP_BYTES`. `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` sets it — on the agent, for what it sends,
/// and on the control plane, for what it stores.
pub const DEFAULT_RAW_CAP_BYTES: u64 = 16 * 1024 * 1024;

/// The highest the setting may go: four outputs at this size, base64 on the wire, stay well inside the
/// 256 MiB a result body may weigh (`scan_artifacts::MAX_RESULT_BYTES`), and one row inside MySQL's default
/// `max_allowed_packet` (64 MiB).
pub const MAX_RAW_CAP_BYTES: u64 = 48 * 1024 * 1024;

/// The name of the setting, on the agent and on the control plane.
pub const RAW_CAP_VARIABLE: &str = "VECTISPIRE_EVIDENCE_RAW_MAX_BYTES";

/// `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES` read: a number of bytes, or of KiB or MiB with that suffix; unset or
/// blank is [`DEFAULT_RAW_CAP_BYTES`]. Between one byte and [`MAX_RAW_CAP_BYTES`].
///
/// # Errors
/// The sentence that stops the start: anything else.
pub fn raw_cap(text: Option<&str>) -> Result<u64, String> {
    let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(DEFAULT_RAW_CAP_BYTES);
    };
    let (number, unit) = text.split_at(
        text.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
    );
    let multiplier: u64 = match unit.trim() {
        "" => 1,
        "KiB" => 1024,
        "MiB" => 1024 * 1024,
        _ => 0,
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|bytes| (1..=MAX_RAW_CAP_BYTES).contains(bytes))
        .ok_or_else(|| {
            format!(
                "\"{text}\": a size from 1 byte to {} MiB, in bytes or with KiB or MiB after it — the compressed size past which a scanner's output is not kept in a scan's evidence",
                MAX_RAW_CAP_BYTES / (1024 * 1024)
            )
        })
}

/// How many records one scan keeps. Five scanners run once each — the cataloguer and the matcher twice
/// at most; a result naming more is an executor's error or its abuse, and the rest is dropped rather than
/// letting one result fill the table.
pub const MAX_RECORDS: usize = 32;

/// How large an output may inflate to and still be kept: past it, the executor's declared size was false
/// or the output is a compression bomb. Far above the scanner output ceiling (256 MiB by default), which
/// bounds what an honest executor reads in the first place.
pub const MAX_INFLATED_BYTES: u64 = 1024 * 1024 * 1024;

/// How much of a record's details is kept; past it, a sentence saying so stands in for them.
pub const MAX_DETAILS_CHARACTERS: usize = 64 * 1024;

wire_enum! {
    /// The scanners whose runs a scan keeps evidence of (decision 0049 §1), and how each one's output is
    /// kept. The plugins, the signature check and the matcher's database download run through the same
    /// executor and are not among them: the decision covers the five built-in scanners.
    pub enum EvidenceTool {
        Syft => "syft",
        Grype => "grype",
        Gitleaks => "gitleaks",
        Semgrep => "semgrep",
        Checkov => "checkov",
    }
}

impl EvidenceTool {
    /// The file its output is under in an evidence bundle's `raw/` directory.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Syft => "syft.json",
            Self::Grype => "grype.json",
            Self::Gitleaks => "gitleaks.redacted.json",
            Self::Semgrep => "semgrep.json",
            Self::Checkov => "checkov.json",
        }
    }

    /// Whether its output is kept with its record — every tool's but the cataloguer's, which is the scan's
    /// SBOM, kept on the scan already (decision 0016) and never stored twice.
    #[must_use]
    pub const fn keeps_raw(self) -> bool {
        !matches!(self, Self::Syft)
    }
}

/// What the executor recorded of one scan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanEvidence {
    /// The commit the clone checked out; `None` for an image, or when the clone could not say.
    pub scanned_commit: Option<String>,
    /// The registry digest the pull resolved an image target to; `None` for a repository, or when the
    /// runtime did not say.
    pub image_digest: Option<String>,
    /// Each scanner run, in the order they ran.
    pub tools: Vec<ToolRun>,
}

/// One scanner's run.
///
/// **A failed run keeps its record**: its provenance, its exit code — `None` when the runtime stopped it
/// before it exited, a timeout or an out-of-memory kill — and its output if it wrote any. Exactly one of
/// [`Self::raw`] and [`Self::raw_absent_reason`] is set on what an honest executor sends; the control plane
/// checks it rather than believing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRun {
    /// The tool's wire name ([`EvidenceTool`]), as text: a newer executor naming a tool this control plane
    /// does not know fails that record, not the whole result.
    pub tool: String,
    /// The image the executor was configured to start, as named — a digest pin, or an override.
    pub image_ref: String,
    /// The registry digest the runtime started; `None` when it did not say.
    pub image_digest: Option<String>,
    /// The tool's own word for its version, or its image's `org.opencontainers.image.version` label —
    /// `None` when neither says; never guessed.
    pub tool_version: Option<String>,
    pub started_at: Instant,
    pub ended_at: Instant,
    pub exit_code: Option<i32>,
    /// What else the run depended on: the matcher's database, the rule set, the configuration, what the
    /// redaction removed. An empty object when there is nothing to add.
    pub details: Map<String, Value>,
    /// The output, redacted where it has to be ([`redaction`]), gzip-compressed — base64 on the wire.
    pub raw: Option<Vec<u8>>,
    /// SHA-256 of the output as kept — redacted, before compression — lowercase hexadecimal.
    pub raw_sha256: Option<String>,
    /// Its size as kept, before compression.
    pub raw_bytes: Option<u64>,
    pub raw_absent_reason: Option<String>,
}

/// What a record keeps of one output — Java's `EvidenceRaw.Kept`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// The output as kept, gzip-compressed — present exactly when `absent_reason` is not.
    pub gzip: Option<Vec<u8>>,
    /// SHA-256 of the output as kept (redacted, uncompressed), hexadecimal; `None` when nothing was read.
    pub sha256: Option<String>,
    /// Its size as kept, uncompressed.
    pub bytes: Option<u64>,
    pub absent_reason: Option<String>,
    /// What the redaction took out, for the record's details.
    pub removed: BTreeSet<String>,
}

impl Kept {
    #[must_use]
    pub fn absent(reason: impl Into<String>) -> Self {
        Self {
            absent_reason: Some(reason.into()),
            ..Self::default()
        }
    }
}

/// What `tool` printed, as its record keeps it.
///
/// The matcher's report is kept as printed: it describes packages and advisories, nothing of the tree's
/// text. The others are parsed, redacted ([`redaction`]) and written again — no longer byte for byte what
/// the tool printed, which the record's details say by listing what was removed — and an output the
/// redaction cannot read is not kept at all, since what cannot be redacted cannot leave the executor.
///
/// `cap` is the compressed size past which nothing is kept but the digest and the size.
#[must_use]
pub fn keep(tool: EvidenceTool, output: &str, cap: u64) -> Kept {
    if !tool.keeps_raw() {
        return Kept::absent("Kept as the scan's SBOM, not stored twice.");
    }
    if vectispire_kernel::text::java_strip(output).is_empty() {
        return Kept::absent("The tool wrote no output.");
    }
    let mut removed = BTreeSet::new();
    let kept: Vec<u8> = if tool == EvidenceTool::Grype {
        output.as_bytes().to_vec()
    } else {
        // Strict: one JSON value and nothing after it — a document with a second one appended would pass
        // its tail through unread.
        let redacted = serde_json::from_str::<Value>(output)
            .ok()
            .and_then(|document| match tool {
                EvidenceTool::Gitleaks => redaction::gitleaks(&document),
                EvidenceTool::Semgrep => redaction::semgrep(&document),
                EvidenceTool::Checkov => redaction::checkov(&document),
                EvidenceTool::Syft | EvidenceTool::Grype => None,
            });
        let Some(redacted) = redacted else {
            return Kept::absent(
                "The output is not a report the redaction can read; it is not kept, since what cannot be redacted does not leave the executor.",
            );
        };
        removed = redacted.removed;
        match serde_json::to_vec(&redacted.document) {
            Ok(bytes) => bytes,
            Err(_) => return Kept::absent("The redacted output could not be written."),
        }
    };
    let sha256 = vectispire_kernel::digest::sha256_hex(&kept);
    let compressed = gzip::compress(&kept);
    let size = kept.len() as u64;
    if compressed.len() as u64 > cap {
        return Kept {
            gzip: None,
            sha256: Some(sha256),
            bytes: Some(size),
            absent_reason: Some(format!(
                "Compressed to {} bytes, over the {cap} a tool's output is kept to; not stored, never cut short. Its SHA-256 and size are those of the whole output.",
                compressed.len()
            )),
            removed,
        };
    }
    Kept {
        gzip: Some(compressed),
        sha256: Some(sha256),
        bytes: Some(size),
        absent_reason: None,
        removed,
    }
}

/// A git object id: SHA-1, or SHA-256 for a repository in that format.
#[must_use]
pub fn is_commit(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64)
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A registry digest — `algorithm:hex`, the algorithm's components separated by `.`, `+`, `_` or `-` —
/// that fits its 128-character column.
#[must_use]
pub fn is_registry_digest(value: &str) -> bool {
    let Some((algorithm, hex)) = value.split_once(':') else {
        return false;
    };
    let component = |c: &str| {
        !c.is_empty()
            && c.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    value.len() <= 128
        && algorithm.split(['.', '+', '_', '-']).all(component)
        && hex.len() >= 32
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A SHA-256 as the records write it: 64 lowercase hexadecimal digits.
#[must_use]
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The digest among `repo_digests` that belongs to `reference`'s repository; failing that, the one digest
/// every entry agrees on; failing that, `None` — Java's `ResolvedImage.digestOf`.
///
/// **Never the first of several that disagree.** An image tagged into two repositories carries one entry
/// per repository, the same manifest under two names as a rule — but a guess that happens to be right is not
/// evidence, and absent is an honest answer.
#[must_use]
pub fn digest_of(reference: &str, repo_digests: &[String]) -> Option<String> {
    let repository = repository_of(reference);
    let mut digests: Vec<&str> = Vec::new();
    for entry in repo_digests {
        let Some(at) = entry.rfind('@').filter(|&at| at > 0) else {
            continue;
        };
        let digest = &entry[at + 1..];
        if repository_of(&entry[..at]) == repository {
            return Some(digest.to_owned());
        }
        digests.push(digest);
    }
    let first = *digests.first()?;
    digests
        .iter()
        .all(|digest| *digest == first)
        .then(|| first.to_owned())
}

/// The digest in a runtime's image identifier — `docker.io/anchore/syft@sha256:…`, or
/// `docker-pullable://…@sha256:…` on an older kubelet — or `None` when it names no registry digest: a bare
/// `sha256:…` there is the image's local configuration id, which no registry serves.
#[must_use]
pub fn digest_of_image_id(image_id: &str) -> Option<String> {
    let at = image_id.rfind('@')?;
    Some(image_id[at + 1..].to_owned()).filter(|digest| digest.contains(':'))
}

/// The repository a reference names, without its tag or digest and without Docker Hub's implied prefixes.
fn repository_of(reference: &str) -> String {
    let mut name = vectispire_kernel::text::java_strip(reference);
    if let Some(at) = name.find('@') {
        name = &name[..at];
    }
    let slash = name.rfind('/');
    if let Some(colon) = name.rfind(':')
        && slash.is_none_or(|slash| colon > slash)
    {
        name = &name[..colon];
    }
    for implied in ["docker.io/", "index.docker.io/", "registry-1.docker.io/"] {
        if let Some(rest) = name.strip_prefix(implied) {
            name = rest;
        }
    }
    name.strip_prefix("library/").unwrap_or(name).to_owned()
}

/// One run as the control plane stores it — Java's `ScanEvidenceStore.row`, every value checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    pub tool: EvidenceTool,
    pub image_ref: String,
    pub image_digest: Option<String>,
    pub tool_version: Option<String>,
    pub started_at: Instant,
    pub ended_at: Instant,
    pub exit_code: Option<i32>,
    /// The details as JSON text, bounded by [`MAX_DETAILS_CHARACTERS`].
    pub details: String,
    pub raw: Option<Vec<u8>>,
    pub raw_sha256: Option<String>,
    pub raw_bytes: Option<i64>,
    /// Set exactly when `raw` is not.
    pub raw_absent_reason: Option<String>,
}

/// What a scan keeps of what its executor reported.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Admission {
    pub scanned_commit: Option<String>,
    pub image_digest: Option<String>,
    pub records: Vec<Admitted>,
    /// Runs not recorded: a tool this control plane does not know, a time it cannot store, or past
    /// [`MAX_RECORDS`]. For the log.
    pub dropped: usize,
}

/// What a scan keeps of `reported` — Java's `ScanEvidenceStore.record`.
///
/// **An executor is not trusted to have told the truth about its output.** Each is inflated — bounded — and
/// digested here, and kept only when it matches the digest and size the executor declared: the bundle
/// states those digests under the platform's key, and a digest nobody checked would be a signature over a
/// claim. A value that does not fit its column, or is not of its kind — a commit that is not hexadecimal, a
/// time past year 9999 — is left absent rather than cut, never written as something it was not.
///
/// `cap` is this control plane's own `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`: an output compressed past it is
/// not stored, whatever the executor's was.
#[must_use]
pub fn admit(reported: &ScanEvidence, cap: u64) -> Admission {
    let mut records = Vec::new();
    let mut dropped = reported.tools.len().saturating_sub(MAX_RECORDS);
    for run in reported.tools.iter().take(MAX_RECORDS) {
        match admit_run(run, cap) {
            Some(record) => records.push(record),
            None => dropped += 1,
        }
    }
    Admission {
        scanned_commit: reported.scanned_commit.clone().filter(|c| is_commit(c)),
        image_digest: reported
            .image_digest
            .clone()
            .filter(|d| is_registry_digest(d)),
        records,
        dropped,
    }
}

/// The first instant a `datetime(6)` cannot hold, and the epoch: a time outside is no time this run had.
fn storable(at: Instant) -> bool {
    Instant::utc(1970, 1, 1, 0, 0, 0).is_some_and(|epoch| at > epoch)
        && Instant::utc(9999, 12, 31, 23, 59, 59).is_some_and(|last| at < last)
}

fn admit_run(run: &ToolRun, cap: u64) -> Option<Admitted> {
    let tool = EvidenceTool::from_wire(&run.tool)?;
    if !storable(run.started_at) || !storable(run.ended_at) {
        return None;
    }
    let declared_sha256 = run.raw_sha256.clone().filter(|s| is_sha256_hex(s));
    let declared_bytes = run.raw_bytes.and_then(|b| i64::try_from(b).ok());
    let (raw, absent) = output(tool, run, declared_sha256.as_deref(), declared_bytes, cap);
    Some(Admitted {
        tool,
        image_ref: {
            let image = vectispire_kernel::text::java_strip(&run.image_ref);
            if image.is_empty() {
                "(not reported)".to_owned()
            } else if image.chars().count() > 512 {
                "(not kept: the reference ran past 512 characters)".to_owned()
            } else {
                image.to_owned()
            }
        },
        image_digest: run.image_digest.clone().filter(|d| is_registry_digest(d)),
        tool_version: run
            .tool_version
            .clone()
            .filter(|v| !v.trim().is_empty() && v.chars().count() <= 128),
        started_at: run.started_at,
        ended_at: run.ended_at,
        exit_code: run.exit_code,
        details: details(&run.details),
        raw,
        raw_sha256: declared_sha256,
        raw_bytes: declared_bytes,
        raw_absent_reason: absent,
    })
}

/// The output, kept only when it is what the executor said it was; otherwise its declared digest and size
/// stay, with why the bytes are not here. Exactly one of the two is set.
fn output(
    tool: EvidenceTool,
    run: &ToolRun,
    declared_sha256: Option<&str>,
    declared_bytes: Option<i64>,
    cap: u64,
) -> (Option<Vec<u8>>, Option<String>) {
    let Some(member) = run.raw.as_ref().filter(|_| tool.keeps_raw()) else {
        let said = run.raw_absent_reason.clone().unwrap_or_else(|| {
            if tool.keeps_raw() {
                "The executor kept no output.".to_owned()
            } else {
                "Kept as the scan's SBOM, not stored twice.".to_owned()
            }
        });
        return (None, Some(reason(&said)));
    };
    if member.len() as u64 > cap {
        return (
            None,
            Some(format!(
                "The executor sent {} compressed bytes, over the {cap} a tool's output is kept to; not stored, never cut short.",
                member.len()
            )),
        );
    }
    let Ok(inflated) = gzip::inflate(member, MAX_INFLATED_BYTES, |_| {}) else {
        return (
            None,
            Some(format!(
                "The output the executor sent could not be decompressed within {MAX_INFLATED_BYTES} bytes; not kept."
            )),
        );
    };
    let matches = declared_sha256 == Some(inflated.sha256.as_str())
        && declared_bytes.and_then(|b| u64::try_from(b).ok()) == Some(inflated.bytes);
    if !matches {
        return (
            None,
            Some("The output the executor sent does not match the SHA-256 or size it declared; not kept, and the declared values are its executor's.".to_owned()),
        );
    }
    (Some(member.clone()), None)
}

/// A reason as the column keeps it: stripped, at most 512 characters, never blank.
fn reason(said: &str) -> String {
    let stripped = vectispire_kernel::text::java_strip(said);
    if stripped.is_empty() {
        return "The executor kept no output, and did not say why.".to_owned();
    }
    if stripped.chars().count() <= 512 {
        return stripped.to_owned();
    }
    let cut: String = stripped.chars().take(509).collect();
    format!("{cut}...")
}

/// The details as stored; past [`MAX_DETAILS_CHARACTERS`], a sentence saying so stands in for them.
fn details(details: &Map<String, Value>) -> String {
    let written = Value::Object(details.clone()).to_string();
    if written.chars().count() <= MAX_DETAILS_CHARACTERS {
        return written;
    }
    serde_json::json!({
        "notKept": format!(
            "The executor's details ran to {} characters, over the {MAX_DETAILS_CHARACTERS} kept.",
            written.chars().count()
        )
    })
    .to_string()
}
