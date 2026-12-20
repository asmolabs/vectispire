//! Each document's checks: the signature over its manifest, every file against the digest the manifest
//! states, nothing in the archive the manifest does not vouch for, and the audit log where there is one.

use crate::zip::{self, Entry, Failure};
use crate::{Inputs, Kind, Report, Verdict, log};
use serde::Deserialize;
use std::collections::BTreeMap;
use vectispire_crypto::cosign::PublicKey;
use vectispire_domain::{audit_anchor, evidence_bundle, project_export, scan_evidence_bundle};

/// Verifies `bytes`, read from `file`, with what the auditor brought.
#[must_use]
pub fn verify(file: &str, bytes: &[u8], inputs: &Inputs) -> Report {
    let report = Report::new(file);
    let key = match inputs.public_key.as_deref().map(PublicKey::parse) {
        Some(Ok(key)) => Some(key),
        Some(Err(_)) => {
            return report.unreadable(
                "the public key given is not a P-256 public key (PEM, as /api/v1/crypto/public-key.pub serves it)",
            );
        }
        None => None,
    };
    match zip::entries(bytes) {
        Err(Failure::NotAnArchive) => bare_log(report, bytes, inputs),
        Err(Failure::Damaged(what)) => damaged(
            report,
            inputs,
            format!("the archive was altered or is damaged: {what}"),
        ),
        Err(Failure::Duplicate(name)) => damaged(
            report,
            inputs,
            format!("the archive holds two entries named {name}: one of them was added"),
        ),
        Err(Failure::Directory(what)) => damaged(
            report,
            inputs,
            format!(
                "the archive was altered: {what}. What another tool extracts from it is not what was verified"
            ),
        ),
        Ok(entries) => archive(report, &entries, key.as_ref(), inputs),
    }
}

fn damaged(mut report: Report, inputs: &Inputs, detail: String) -> Report {
    report.kind = inputs.expected.unwrap_or(Kind::Unknown);
    report.check("archive", false, detail);
    report
}

fn bare_log(mut report: Report, bytes: &[u8], inputs: &Inputs) -> Report {
    let entries = match log::read(bytes) {
        Ok(entries) => entries,
        Err(reason) => {
            return report.unreadable(format!(
                "not a Vectispire document: neither a zip nor an audit log — {reason}"
            ));
        }
    };
    report.kind = Kind::AuditLog;
    if let Some(expected) = inputs.expected.filter(|k| *k != Kind::AuditLog) {
        return report.unreadable(format!("this is an audit log, not a {}", expected.name()));
    }
    report.check(
        "signature",
        true,
        "none: a log on its own proves only that it is consistent with itself — verify the evidence bundle it came from, or its anchors",
    );
    log::verify_into(
        &mut report,
        &entries,
        inputs.anchors.as_deref(),
        &inputs.tsa_certificates,
    );
    report
}

fn archive(
    mut report: Report,
    entries: &[Entry],
    key: Option<&PublicKey>,
    inputs: &Inputs,
) -> Report {
    let has = |name: &str| entries.iter().any(|e| e.name == name);
    report.kind = if has(scan_evidence_bundle::MANIFEST) {
        Kind::ScanEvidence
    } else if has(EXPORT) {
        Kind::ProjectExport
    } else if has(BUNDLE_MANIFEST) {
        Kind::EvidenceBundle
    } else {
        return report.unreadable(
            "a zip, but no Vectispire document: it holds no evidence.json, export.json or manifest.json",
        );
    };
    if let Some(expected) = inputs.expected.filter(|k| *k != report.kind) {
        let kind = report.kind.name();
        return report.unreadable(format!("this is a {kind}, not a {}", expected.name()));
    }
    let Some(key) = key else {
        return report.unreadable(
            "a signed document is verified with the installation's public key: give it with --key",
        );
    };
    let by_name: BTreeMap<&str, &Entry> = entries.iter().map(|e| (e.name.as_str(), e)).collect();
    match report.kind {
        Kind::ScanEvidence => scan_evidence(&mut report, &by_name, key),
        Kind::ProjectExport => project(&mut report, &by_name, key),
        _ => bundle(&mut report, &by_name, key, inputs),
    }
    report
}

const EXPORT: &str = "export.json";
const EXPORT_SIGNATURE: &str = "export.json.sig";
const BUNDLE_MANIFEST: &str = "manifest.json";
const BUNDLE_SIGNATURE: &str = "manifest.json.sig";

/// The document's content, or a check saying why it is not there.
fn content<'a>(
    report: &mut Report,
    entries: &BTreeMap<&str, &'a Entry>,
    name: &str,
) -> Option<&'a [u8]> {
    match entries.get(name).map(|e| e.content.as_deref()) {
        Some(Some(bytes)) => Some(bytes),
        Some(None) => {
            report.check(name, false, "too large to be a Vectispire manifest");
            None
        }
        None => {
            report.check(name, false, "missing from the archive");
            None
        }
    }
}

/// The detached signature of `document`, verified with the pinned key. `true` when it holds.
fn signature(
    report: &mut Report,
    entries: &BTreeMap<&str, &Entry>,
    document: &str,
    signature: &str,
    key: &PublicKey,
    stated_key: Option<&str>,
) -> bool {
    let (Some(signed), Some(sig)) = (
        content(report, entries, document),
        content(report, entries, signature),
    ) else {
        return false;
    };
    let holds = key.verify(signed, &String::from_utf8_lossy(sig));
    let detail = match (holds, stated_key) {
        (true, _) => format!("{document} is signed by the pinned key {}", key.key_id()),
        (false, Some(stated)) if stated != key.key_id() => format!(
            "{document}'s signature does not verify with the pinned key {}; the document names key {stated} — if the installation rotated its key, pin that one (GET /api/v1/crypto/public-keys)",
            key.key_id()
        ),
        (false, _) => format!(
            "{document}'s signature does not verify with the pinned key {}: the document was altered, or another key signed it",
            key.key_id()
        ),
    };
    report.check(&format!("signature of {document}"), holds, detail);
    holds
}

/// Each listed file present with the size and SHA-256 stated, and nothing in the archive the manifest does not
/// list but `unlisted_allowed`.
fn files(
    report: &mut Report,
    entries: &BTreeMap<&str, &Entry>,
    listed: &[(String, String, Option<u64>)],
    unlisted_allowed: &[&str],
) {
    for (path, sha256, size) in listed {
        match entries.get(path.as_str()) {
            None => report.check(
                path,
                false,
                "listed in the signed manifest and missing from the archive",
            ),
            Some(entry) if !entry.sha256.eq_ignore_ascii_case(sha256) => report.check(
                path,
                false,
                format!(
                    "its SHA-256 is {}, the signed manifest states {sha256}: the file was altered",
                    entry.sha256
                ),
            ),
            Some(entry) if size.is_some_and(|s| s != entry.size) => report.check(
                path,
                false,
                format!(
                    "{} bytes, the signed manifest states {}",
                    entry.size,
                    size.unwrap_or_default()
                ),
            ),
            Some(entry) => report.check(path, true, format!("SHA-256 {}", entry.sha256)),
        }
    }
    for name in entries.keys() {
        if !listed.iter().any(|(path, _, _)| path == name) && !unlisted_allowed.contains(name) {
            report.check(
                name,
                false,
                "in the archive and not in the signed manifest: nothing vouches for it",
            );
        }
    }
}

fn parse<T: for<'de> Deserialize<'de>>(report: &mut Report, name: &str, bytes: &[u8]) -> Option<T> {
    match serde_json::from_slice(bytes) {
        Ok(value) => Some(value),
        Err(e) => {
            report.check(
                name,
                false,
                format!("signed, and not the document expected ({e})"),
            );
            None
        }
    }
}

#[derive(Deserialize)]
struct ScanManifest {
    schema: String,
    signing_key_id: Option<String>,
    files: Vec<ScanFile>,
}

#[derive(Deserialize)]
struct ScanFile {
    path: String,
    sha256: String,
    bytes: u64,
}

fn scan_evidence(report: &mut Report, entries: &BTreeMap<&str, &Entry>, key: &PublicKey) {
    let Some(manifest_bytes) = content(report, entries, scan_evidence_bundle::MANIFEST) else {
        return;
    };
    let Some(manifest) =
        parse::<ScanManifest>(report, scan_evidence_bundle::MANIFEST, manifest_bytes)
    else {
        return;
    };
    let signed = signature(
        report,
        entries,
        scan_evidence_bundle::MANIFEST,
        scan_evidence_bundle::SIGNATURE,
        key,
        manifest.signing_key_id.as_deref(),
    );
    report.check(
        "schema",
        manifest.schema == scan_evidence_bundle::SCHEMA,
        format!(
            "{} (expected {})",
            manifest.schema,
            scan_evidence_bundle::SCHEMA
        ),
    );
    if !signed {
        return;
    }
    let listed: Vec<_> = manifest
        .files
        .into_iter()
        .map(|f| (f.path, f.sha256, Some(f.bytes)))
        .collect();
    files(
        report,
        entries,
        &listed,
        &[
            scan_evidence_bundle::MANIFEST,
            scan_evidence_bundle::SIGNATURE,
            // The commands an auditor runs: a convenience, and said to be one — nothing in it is relied on.
            scan_evidence_bundle::VERIFY,
        ],
    );
}

#[derive(Deserialize)]
struct ExportHead {
    schema: String,
}

fn project(report: &mut Report, entries: &BTreeMap<&str, &Entry>, key: &PublicKey) {
    let signed = signature(report, entries, EXPORT, EXPORT_SIGNATURE, key, None);
    if let Some(bytes) = content(report, entries, EXPORT)
        && let Some(head) = parse::<ExportHead>(report, EXPORT, bytes)
    {
        report.check(
            "schema",
            head.schema == project_export::NAME,
            format!("{} (expected {})", head.schema, project_export::NAME),
        );
    }
    if signed {
        files(report, entries, &[], &[EXPORT, EXPORT_SIGNATURE]);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleManifest {
    audit_chain_status: Option<String>,
    files: Vec<evidence_bundle::EvidenceFileEntry>,
    #[serde(default)]
    withheld: Vec<evidence_bundle::WithheldSection>,
}

fn bundle(report: &mut Report, entries: &BTreeMap<&str, &Entry>, key: &PublicKey, inputs: &Inputs) {
    let Some(manifest_bytes) = content(report, entries, BUNDLE_MANIFEST) else {
        return;
    };
    let Some(manifest) = parse::<BundleManifest>(report, BUNDLE_MANIFEST, manifest_bytes) else {
        return;
    };
    if !signature(
        report,
        entries,
        BUNDLE_MANIFEST,
        BUNDLE_SIGNATURE,
        key,
        None,
    ) {
        return;
    }
    let listed: Vec<_> = manifest
        .files
        .iter()
        .map(|f| (f.path.clone(), f.sha256.clone(), Some(f.size_bytes)))
        .collect();
    files(
        report,
        entries,
        &listed,
        &[BUNDLE_MANIFEST, BUNDLE_SIGNATURE],
    );
    // The VEX documents and the SBOM carry their own detached signatures, by the same key.
    for file in &manifest.files {
        if let Some(document) = file.path.strip_suffix(".sig")
            && entries.contains_key(document)
        {
            signature(report, entries, document, &file.path, key, None);
        }
    }
    for withheld in &manifest.withheld {
        report.check(
            &withheld.path,
            true,
            format!("withheld by the installation: {}", withheld.reason),
        );
    }
    let Some(log_bytes) = entries
        .get(evidence_bundle::AUDIT_LOG)
        .and_then(|e| e.content.as_deref())
    else {
        return;
    };
    match log::read(log_bytes) {
        Ok(log) => {
            let anchors = inputs.anchors.as_deref().or_else(|| {
                entries
                    .get(audit_anchor::SECTION)
                    .and_then(|e| e.content.as_deref())
            });
            log::verify_into(report, &log, anchors, &inputs.tsa_certificates);
            if let Some(status) = manifest.audit_chain_status {
                report.check(
                    "installation's own verdict",
                    true,
                    format!(
                        "the manifest states {status}; the verdict above is this verifier's own"
                    ),
                );
            }
        }
        Err(reason) => report.check(evidence_bundle::AUDIT_LOG, false, reason),
    }
}

impl Report {
    /// Whether anything failed — for a caller that only wants the answer.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.verdict == Verdict::Valid
    }
}
