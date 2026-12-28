//! The offline verifier — what an auditor runs on what an installation handed them, with nothing of the
//! installation but its public key: no server to ask, no database to read.
//!
//! **Six documents**, told apart by what they contain:
//!
//! - a scan's evidence package (`evidence.json`, its signature, the raw outputs it lists);
//! - a project export (`export.json` and its signature);
//! - the compliance evidence bundle (`manifest.json`, its signature, every section it lists — among them the
//!   audit log, section 02, and the chain's anchors, section 16);
//! - the transparency dossier and the audit dossier (`dossier.json`, its signature, every file it lists),
//!   told from one another by the schema the manifest names;
//! - an audit log on its own, as section 02 writes it, with its anchors document beside it (`--anchors`).
//!
//! **Three verdicts and three exit codes** ([`Verdict`]): *valid* (0), *invalid* (1) — a signature, a digest, a
//! link or an anchor does not hold, or the archive was altered — and *unreadable* (2): the input is not one
//! of these documents, or a key or certificate given does not read. A usage error is 64.
//!
//! **A crate of its own, below the server**, so that the binary an auditor is handed links no database driver,
//! no HTTP stack and no runtime — `tests/footprint.rs` reads its graph — and the control plane's
//! `vectispire verify` runs this same code (ARCHITECTURE.md, "The offline verifier").

pub mod cli;
mod documents;
mod log;
mod zip;

pub use documents::verify;
use serde::Serialize;

/// What the verification concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Valid,
    Invalid,
    Unreadable,
}

impl Verdict {
    /// The process's exit code.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Valid => 0,
            Self::Invalid => 1,
            Self::Unreadable => 2,
        }
    }
}

/// Which document it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    ScanEvidence,
    ProjectExport,
    EvidenceBundle,
    TransparencyDossier,
    AuditDossier,
    ChecklistBundle,
    ChecklistSuggestions,
    ChecklistDocument,
    AuditLog,
    Unknown,
}

impl Kind {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ScanEvidence => "scan-evidence",
            Self::ProjectExport => "project-export",
            Self::EvidenceBundle => "evidence-bundle",
            Self::TransparencyDossier => "transparency-dossier",
            Self::AuditDossier => "audit-dossier",
            Self::ChecklistBundle => "checklist-bundle",
            Self::ChecklistSuggestions => "checklist-suggestions",
            Self::ChecklistDocument => "checklist-document",
            Self::AuditLog => "audit-log",
            Self::Unknown => "unknown",
        }
    }

    /// The name `--kind` takes.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::ScanEvidence,
            Self::ProjectExport,
            Self::EvidenceBundle,
            Self::TransparencyDossier,
            Self::AuditDossier,
            Self::ChecklistBundle,
            Self::ChecklistSuggestions,
            Self::ChecklistDocument,
            Self::AuditLog,
        ]
        .into_iter()
        .find(|kind| kind.name() == name)
    }
}

/// One thing checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// The first link of the audit chain that does not hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokenLink {
    /// Its position in the file, from 1.
    pub position: usize,
    pub entry: String,
    pub reason: String,
}

/// What the audit log held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSummary {
    pub entries: usize,
    /// Hashed and their content proven.
    pub verified: usize,
    /// Pseudonymised by an erasure the chain records: linked, their content no longer provable.
    pub erased: usize,
    /// Written before the chain existed.
    pub unverifiable: usize,
    pub heads: Vec<String>,
}

/// What became of an anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AnchorStatus {
    /// Held against the log, and its token verified against a pinned TSA certificate.
    Verified,
    /// Held against the log; its token was not verified, no TSA certificate being pinned.
    Unchecked,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnchorResult {
    pub id: i64,
    pub gen_time: String,
    pub status: AnchorStatus,
    pub detail: String,
}

/// The whole answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub file: String,
    pub kind: Kind,
    pub verdict: Verdict,
    pub checks: Vec<Check>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_log: Option<AuditSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_broken_link: Option<BrokenLink>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<AnchorResult>,
}

impl Report {
    fn new(file: &str) -> Self {
        Self {
            file: file.to_owned(),
            kind: Kind::Unknown,
            verdict: Verdict::Valid,
            checks: Vec::new(),
            audit_log: None,
            first_broken_link: None,
            anchors: Vec::new(),
        }
    }

    /// A check passed or failed; a failure makes the document invalid.
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        if !ok && self.verdict == Verdict::Valid {
            self.verdict = Verdict::Invalid;
        }
        self.checks.push(Check {
            name: name.to_owned(),
            ok,
            detail: detail.into(),
        });
    }

    /// The input could not be read as what it should be: nothing about its integrity can be said.
    fn unreadable(mut self, detail: impl Into<String>) -> Self {
        self.checks.push(Check {
            name: "input".to_owned(),
            ok: false,
            detail: detail.into(),
        });
        self.verdict = Verdict::Unreadable;
        self
    }
}

/// What the auditor brings besides the file.
#[derive(Debug, Clone, Default)]
pub struct Inputs {
    /// The installation's document signing key, PEM — pinned by the auditor, never read from the document.
    pub public_key: Option<String>,
    /// The TSA's certificate or its CA's, DER, each one pinned.
    pub tsa_certificates: Vec<Vec<u8>>,
    /// An anchors document beside a bare audit log.
    pub anchors: Option<Vec<u8>>,
    /// The kind the auditor expects; another is unreadable.
    pub expected: Option<Kind>,
}
