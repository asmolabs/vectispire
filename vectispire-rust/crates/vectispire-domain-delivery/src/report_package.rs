//! A produced report as it is stored and handed out (decision 0035 §3) — Java's `ReportPackage` and
//! `ReportProvenance`: one zip holding the plugin's file byte for byte and `provenance.json`, the DSSE envelope
//! of an in-toto statement (v1) whose subject is the file's SHA-256, for `cosign verify-blob-attestation --key
//! --type` [`PREDICATE_TYPE`].
//!
//! **The file itself is never signed.** The key is the one VEX, CSAF and the project export are signed with,
//! raw; a detached signature over a plugin's bytes made the platform sign whatever an image chose to write. So
//! the only thing handed to the key here is [`Provenance::statement`], a typed statement the platform wrote —
//! which no raw-signed document can be mistaken for.
//!
//! **A contract on the wire**: the statement's bytes are Jackson's (`writeValueAsBytes`, the control plane's
//! mapper: nulls written, instants as `Instant.toString`) and the envelope is written by its pretty printer —
//! a recipient's tooling reads both, and a package Java produced is served beside one Rust produced. Proven
//! against the JVM running Java's own classes (`parity/ReportPackages.java`, `tests/java_parity_report.rs`).
//! The zip around them is this build's `DocumentZip` (ARCHITECTURE.md, "Differences with Java").

use crate::checklists::document_zip::{self, Entry};
use serde::Serialize;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::signing::DsseEnvelope;

pub const STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://vectispire.dev/report-provenance/v1";
/// `DsseEnvelope.IN_TOTO_PAYLOAD_TYPE`.
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// The envelope's name in the package.
pub const PROVENANCE: &str = "provenance.json";

/// The sentence the statement carries about itself — what the signature means, and what it does not.
pub const CLAIM: &str = "This installation gave this export, of this project, at this instant, to this image, verified as built by this signer, at the request of this account, and these are the bytes the image wrote. It does not claim the document is a true rendering of the export: the export is kept, and rendering it again with the same image checks that.";

/// The statement, its subject the output. Every field is one the run recorded; none is filled with a
/// plausible default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Provenance {
    #[serde(rename = "_type")]
    kind: &'static str,
    subject: [Subject; 1],
    #[serde(rename = "predicateType")]
    predicate_type: &'static str,
    predicate: Predicate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Subject {
    pub name: String,
    pub digest: Sha256,
}

/// `Map.of("sha256", …)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Sha256 {
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Predicate {
    pub run: Run,
    pub project: Project,
    pub requester: Requester,
    pub plugin: Plugin,
    pub export: Export,
    pub output: Output,
    pub producer: Producer,
    pub claim: &'static str,
}

/// The run and the instants §3 names: requested, started (claimed), exported, finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub id: i64,
    pub requested_at: Instant,
    pub started_at: Option<Instant>,
    pub exported_at: Option<Instant>,
    pub finished_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Project {
    pub id: i64,
    pub name: String,
}

/// The account that asked, as the export names it — by display name, never an e-mail address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Requester {
    pub account_id: i64,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Plugin {
    pub id: String,
    pub manifest_digest: String,
    pub image: String,
    /// The digest the image was pulled by, `sha256:<hex>`.
    pub image_digest: String,
    pub signer: Signer,
}

/// Keyless: identity and issuer; by key: the SHA-256 of the key as the manifest holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Signer {
    pub identity: Option<String>,
    pub issuer: Option<String>,
    pub public_key_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Export {
    pub schema: String,
    pub schema_version: String,
    pub id: String,
    pub sha256: String,
    pub size: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Output {
    pub name: String,
    pub media_type: String,
    pub sha256: String,
    pub size: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Producer {
    /// The Vectispire version that ran it; `None` when the build states none.
    pub product_version: Option<String>,
    /// The SHA-256 of the platform's public key, as every Vectispire signature names it.
    pub signing_key_id: String,
}

impl Provenance {
    /// `ReportProvenance.of`: the statement, its subject the output.
    #[must_use]
    pub fn of(predicate: Predicate) -> Self {
        Self {
            kind: STATEMENT_V1,
            subject: [Subject {
                name: predicate.output.name.clone(),
                digest: Sha256 {
                    sha256: predicate.output.sha256.clone(),
                },
            }],
            predicate_type: PREDICATE_TYPE,
            predicate,
        }
    }

    /// The statement's bytes — the only thing the platform's key signs for a report, inside DSSE.
    ///
    /// # Errors
    /// Never for these types; `serde_json`'s signature.
    pub fn statement(&self) -> serde_json::Result<Vec<u8>> {
        vectispire_kernel::jackson_json::to_jackson_vec(self)
    }

    /// The SHA-256 the statement names its subject by.
    #[must_use]
    pub fn subject_sha256(&self) -> &str {
        &self.subject[0].digest.sha256
    }
}

/// The package and its SHA-256 — the digest the run records and the download's audit entry names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    pub content: Vec<u8>,
    pub sha256: String,
}

/// Why a package is not written.
#[derive(Debug, thiserror::Error)]
pub enum PackageError {
    /// A package whose provenance names something else would be a signed false claim.
    #[error("A report's provenance names another file than the one packaged.")]
    AnotherFile,
    #[error("A report's provenance could not be written: {0}")]
    Unwritable(#[from] serde_json::Error),
}

/// `ReportPackage.sign`, once the statement is signed: `output_name` (the manifest's `output`) and the
/// envelope of `provenance`'s statement, in that order.
///
/// # Errors
/// [`PackageError::AnotherFile`] for a statement about another file — or an envelope whose payload is not
/// this statement.
pub fn package(
    output_name: &str,
    output: &[u8],
    provenance: &Provenance,
    envelope: &DsseEnvelope,
) -> Result<Packed, PackageError> {
    use base64::Engine as _;
    if sha256_hex(output) != provenance.subject_sha256()
        || envelope.payload
            != base64::engine::general_purpose::STANDARD.encode(provenance.statement()?)
    {
        return Err(PackageError::AnotherFile);
    }
    let content = document_zip::write(&[
        Entry::of(output_name, output.to_vec()),
        Entry::of(
            PROVENANCE,
            vectispire_kernel::jackson_json::to_jackson_pretty_vec(envelope)?,
        ),
    ]);
    let sha256 = sha256_hex(&content);
    Ok(Packed { content, sha256 })
}
