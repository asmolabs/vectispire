//! Each document's checks: the signature over its manifest, every file against the digest the manifest
//! states, nothing in the archive the manifest does not vouch for, and the audit log where there is one.

use crate::zip::{self, Entry, Failure};
use crate::{Inputs, Kind, Report, Verdict, log};
use serde::Deserialize;
use std::collections::BTreeMap;
use vectispire_crypto::cosign::PublicKey;
use vectispire_domain::{
    audit_anchor, audit_dossier, checklists::document as checklist_doc, evidence_bundle,
    project_export, scan_evidence_bundle, transparency_dossier,
};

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
        match manifest_kind(entries) {
            Ok(kind) => kind,
            Err(reason) => return report.unreadable(reason),
        }
    } else if has(DOSSIER) {
        // Both dossiers name their manifest `dossier.json`: the schema it states tells them apart. Read
        // before the signature is checked, and only to choose which document to expect — a schema edited to
        // name the other dossier is a manifest edited, which the signature then refuses.
        match dossier_kind(entries) {
            Ok(kind) => kind,
            Err(reason) => return report.unreadable(reason),
        }
    } else if has(checklist_doc::WORKBOOK)
        && has(checklist_doc::STATEMENT)
        && has(checklist_doc::WORKBOOK_SIGNATURE)
        && has(checklist_doc::STATEMENT_SIGNATURE)
    {
        Kind::ChecklistDocument
    } else {
        return report.unreadable(
            "a zip, but no Vectispire document: it holds no evidence.json, export.json, manifest.json, dossier.json or signed checklist package",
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
        Kind::TransparencyDossier => dossier(
            &mut report,
            &by_name,
            key,
            transparency_dossier::SCHEMA,
            transparency_dossier::VERIFY,
        ),
        Kind::AuditDossier => {
            dossier(
                &mut report,
                &by_name,
                key,
                audit_dossier::SCHEMA,
                audit_dossier::VERIFY,
            );
            audit_dossier_verdict(&mut report, &by_name);
        }
        Kind::ChecklistBundle => {
            checklist_manifest(&mut report, &by_name, key, checklist_doc::BUNDLE_SCHEMA);
        }
        Kind::ChecklistSuggestions => {
            checklist_manifest(
                &mut report,
                &by_name,
                key,
                checklist_doc::SUGGESTIONS_SCHEMA,
            );
        }
        Kind::ChecklistDocument => checklist_document(&mut report, &by_name, key),
        _ => bundle(&mut report, &by_name, key, inputs),
    }
    report
}

const EXPORT: &str = "export.json";
const EXPORT_SIGNATURE: &str = "export.json.sig";
const BUNDLE_MANIFEST: &str = "manifest.json";
const BUNDLE_SIGNATURE: &str = "manifest.json.sig";
/// The manifest of both dossiers, and its signature: the two modules name them alike, and a test holds them
/// equal so that one renamed is seen here.
const DOSSIER: &str = transparency_dossier::MANIFEST;
const DOSSIER_SIGNATURE: &str = transparency_dossier::SIGNATURE;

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
struct DossierManifest {
    schema: String,
    signing_key_id: Option<String>,
    files: Vec<ScanFile>,
}

#[derive(Deserialize)]
struct OptionalSchema {
    schema: Option<String>,
}

/// Which archive carrying `manifest.json` this is: the compliance evidence bundle carries no `schema`
/// field; the two checklist archives name theirs.
fn manifest_kind(entries: &[Entry]) -> Result<Kind, String> {
    let manifest = entries
        .iter()
        .find(|entry| entry.name == BUNDLE_MANIFEST)
        .and_then(|entry| entry.content.as_deref())
        .ok_or("manifest.json is too large to be a Vectispire manifest")?;
    let head: OptionalSchema = serde_json::from_slice(manifest)
        .map_err(|e| format!("manifest.json is not a valid manifest ({e})"))?;
    match head.schema.as_deref() {
        None => Ok(Kind::EvidenceBundle),
        Some(checklist_doc::BUNDLE_SCHEMA) => Ok(Kind::ChecklistBundle),
        Some(checklist_doc::SUGGESTIONS_SCHEMA) => Ok(Kind::ChecklistSuggestions),
        Some(other) => Err(format!(
            "manifest.json names the schema {other:?}, which this verifier does not know"
        )),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChecklistManifest {
    schema: String,
    signing_key_id: Option<String>,
    files: Vec<ChecklistFile>,
}

#[derive(Deserialize)]
struct ChecklistFile {
    path: String,
    size: u64,
    sha256: String,
}

fn checklist_manifest(
    report: &mut Report,
    entries: &BTreeMap<&str, &Entry>,
    key: &PublicKey,
    schema: &str,
) {
    let Some(manifest_bytes) = content(report, entries, BUNDLE_MANIFEST) else {
        return;
    };
    let Some(manifest) = parse::<ChecklistManifest>(report, BUNDLE_MANIFEST, manifest_bytes) else {
        return;
    };
    let signed = signature(
        report,
        entries,
        BUNDLE_MANIFEST,
        BUNDLE_SIGNATURE,
        key,
        manifest.signing_key_id.as_deref(),
    );
    report.check(
        "schema",
        manifest.schema == schema,
        format!("{} (expected {schema})", manifest.schema),
    );
    if !signed {
        return;
    }
    let listed: Vec<_> = manifest
        .files
        .into_iter()
        .map(|f| (f.path, f.sha256, Some(f.size)))
        .collect();
    files(
        report,
        entries,
        &listed,
        &[BUNDLE_MANIFEST, BUNDLE_SIGNATURE],
    );
}

fn checklist_document(report: &mut Report, entries: &BTreeMap<&str, &Entry>, key: &PublicKey) {
    let workbook = signature(
        report,
        entries,
        checklist_doc::WORKBOOK,
        checklist_doc::WORKBOOK_SIGNATURE,
        key,
        None,
    );
    let statement = signature(
        report,
        entries,
        checklist_doc::STATEMENT,
        checklist_doc::STATEMENT_SIGNATURE,
        key,
        None,
    );
    if workbook && statement {
        files(
            report,
            entries,
            &[],
            &[
                checklist_doc::WORKBOOK,
                checklist_doc::STATEMENT,
                checklist_doc::WORKBOOK_SIGNATURE,
                checklist_doc::STATEMENT_SIGNATURE,
            ],
        );
    }
}

/// Which dossier `dossier.json` says it is.
fn dossier_kind(entries: &[Entry]) -> Result<Kind, String> {
    let manifest = entries
        .iter()
        .find(|entry| entry.name == DOSSIER)
        .and_then(|entry| entry.content.as_deref())
        .ok_or("dossier.json is too large to be a Vectispire manifest")?;
    let head: ExportHead = serde_json::from_slice(manifest)
        .map_err(|e| format!("dossier.json is not a dossier's manifest ({e})"))?;
    match head.schema.as_str() {
        transparency_dossier::SCHEMA => Ok(Kind::TransparencyDossier),
        audit_dossier::SCHEMA => Ok(Kind::AuditDossier),
        other => Err(format!(
            "dossier.json names the schema {other:?}, which this verifier does not know: neither {} nor {}",
            transparency_dossier::SCHEMA,
            audit_dossier::SCHEMA
        )),
    }
}

/// A dossier: the signature over `dossier.json`, then every file it lists against the digest and size it
/// states, and nothing else in the archive but the commands an auditor runs.
fn dossier(
    report: &mut Report,
    entries: &BTreeMap<&str, &Entry>,
    key: &PublicKey,
    schema: &str,
    commands: &str,
) {
    let Some(manifest_bytes) = content(report, entries, DOSSIER) else {
        return;
    };
    let Some(manifest) = parse::<DossierManifest>(report, DOSSIER, manifest_bytes) else {
        return;
    };
    let signed = signature(
        report,
        entries,
        DOSSIER,
        DOSSIER_SIGNATURE,
        key,
        manifest.signing_key_id.as_deref(),
    );
    report.check(
        "schema",
        manifest.schema == schema,
        format!("{} (expected {schema})", manifest.schema),
    );
    if !signed {
        return;
    }
    let listed: Vec<_> = manifest
        .files
        .into_iter()
        .map(|f| (f.path, f.sha256, Some(f.bytes)))
        .collect();
    // `VERIFY.txt` copies the digests for convenience and is vouched for by nothing: it is allowed, never
    // relied on.
    files(
        report,
        entries,
        &listed,
        &[DOSSIER, DOSSIER_SIGNATURE, commands],
    );
}

#[derive(Deserialize)]
struct AuditDossierHead {
    audit_chain: serde_json::Value,
}

/// What the audit dossier says of the audit trail, reported as the installation's word and not as this
/// verifier's: the dossier carries the period's entries only, whose first link is to an entry outside it, so
/// the chain cannot be rechecked from the dossier alone — the evidence bundle, or the exported log with its
/// anchors, is the document for that. Saying "valid" without this line would let the dossier's `audit_chain`
/// pass for a chain verified here.
fn audit_dossier_verdict(report: &mut Report, entries: &BTreeMap<&str, &Entry>) {
    if !report.holds() {
        return;
    }
    let Some(head) = entries
        .get(DOSSIER)
        .and_then(|entry| entry.content.as_deref())
        .and_then(|bytes| serde_json::from_slice::<AuditDossierHead>(bytes).ok())
    else {
        return;
    };
    report.check(
        "installation's own verdict",
        true,
        format!(
            "the signed manifest states audit_chain {}; the chain itself is not rechecked here — the dossier holds the period's entries only: verify the evidence bundle, or the exported log with its anchors",
            head.audit_chain
        ),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// One reading serves both dossiers: it holds only while they name their manifest alike.
    #[test]
    fn the_two_dossiers_name_their_manifest_alike() {
        assert_eq!(transparency_dossier::MANIFEST, audit_dossier::MANIFEST);
        assert_eq!(transparency_dossier::SIGNATURE, audit_dossier::SIGNATURE);
        assert_ne!(transparency_dossier::SCHEMA, audit_dossier::SCHEMA);
    }
}
