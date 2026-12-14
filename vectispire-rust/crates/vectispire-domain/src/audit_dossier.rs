//! The audit dossier of a period (lot I §4, audit of 11/12/2026): what an auditor testing the exception
//! control asks for, in one signed archive, for the dates they name.
//!
//! **What it holds**, one file each: the exceptions standing when it is taken (each with its author, its
//! approver — never the same person — or `legacy`, its dates), the standing triage rules alive in the period,
//! every triage decision of the period, the audit trail of the period with the verification of the **whole**
//! chain (a period's entries cannot be checked apart from the entries before them), the coverage of the targets,
//! and the scanner versions the period's scans ran.
//!
//! **How it is verified**, as a scan's evidence bundle is (`scan_evidence_bundle`): `dossier.json` lists every
//! other file with its SHA-256 and size, and `dossier.json.sig` is its detached signature by the platform's
//! document key — one signature over a manifest that pins every file, checked with `cosign verify-blob` and
//! `sha256sum`, the two commands `VERIFY.txt` spells out. No file is cut short: a part is complete or the
//! archive is not produced.
//!
//! **The whole estate.** The dossier is the audit trail's companion, read by the governance readers and the
//! audit reader (`Role::can_read_audit_log`); like the trail it belongs to no target, and a partial dossier
//! would read as complete to whoever tests the control. Decided with lot I §4, recorded in ARCHITECTURE.md.

use crate::checklists::document_zip::{Entry, write};
use crate::day::Day;
use serde::Serialize;
use serde_json::{Value, json};
use vectispire_kernel::instant::{Duration, Instant};

pub const MANIFEST: &str = "dossier.json";
pub const SIGNATURE: &str = "dossier.json.sig";
pub const VERIFY: &str = "VERIFY.txt";
pub const SCHEMA: &str = "vectispire-audit-dossier";
pub const SCHEMA_VERSION: &str = "1.0";

/// The longest period one dossier covers: five years, past any audit cycle (ISO 27001's is three).
pub const MAX_DAYS: i64 = 1830;

/// Where the coverage section comes from while the coverage report (lot I §2) is not in this build: each
/// target's last scan and last completed scan. **The hook**: once the report exists, its rows replace these and
/// this value names it — the manifest says which one an auditor reads.
pub const COVERAGE_LAST_SCAN: &str = "last-scan-per-target";
pub const COVERAGE_NOTE: &str = "Each target's last scan and last completed scan, whatever ran in it. Which scanners ran in a scan, and with which versions, is in scanner_versions.json and in each scan's evidence bundle (GET /api/v1/scans/{id}/evidence). A target with no completed scan was never examined: nothing it holds was looked at, which an empty list of findings would not say.";

/// The dossier's file name: one period, one name, whichever way it was taken.
#[must_use]
pub fn file_name(period: &Period) -> String {
    format!("vectispire-audit-dossier-{}-{}.zip", period.from, period.to)
}

/// The dates asked for, both included, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    pub from: Day,
    pub to: Day,
}

/// A period refused, in the words the 400 carries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPeriod {
    #[error("An audit dossier covers a period: give \"from\" and \"to\" as YYYY-MM-DD.")]
    Missing,
    #[error("\"{0}\" is not a date: write it YYYY-MM-DD.")]
    NotADate(String),
    #[error("The period ends before it starts: \"to\" is before \"from\".")]
    Reversed,
    #[error("A dossier covers at most {MAX_DAYS} days; take one per period.")]
    TooLong,
}

impl Period {
    /// # Errors
    /// [`InvalidPeriod`].
    pub fn parse(from: Option<&str>, to: Option<&str>) -> Result<Self, InvalidPeriod> {
        let day = |text: Option<&str>| -> Result<Day, InvalidPeriod> {
            let text = text
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or(InvalidPeriod::Missing)?;
            // Exactly ten characters: `2026-1-1` or a time appended is a different question than asked.
            if text.len() != 10 {
                return Err(InvalidPeriod::NotADate(text.chars().take(32).collect()));
            }
            Instant::parse(&format!("{text}T00:00:00Z"))
                .map(Day::of)
                .map_err(|_| InvalidPeriod::NotADate(text.chars().take(32).collect()))
        };
        let (from, to) = (day(from)?, day(to)?);
        if to < from {
            return Err(InvalidPeriod::Reversed);
        }
        if to.start() - from.start() >= Duration::days(MAX_DAYS) {
            return Err(InvalidPeriod::TooLong);
        }
        Ok(Self { from, to })
    }

    /// The first instant of the period.
    #[must_use]
    pub fn start(&self) -> Instant {
        self.from.start()
    }

    /// The first instant **after** the period: `to` is included whole.
    #[must_use]
    pub fn until(&self) -> Instant {
        self.to.next().start()
    }

    #[must_use]
    pub fn contains(&self, at: Instant) -> bool {
        at >= self.start() && at < self.until()
    }
}

/// One triage decision of the period, as the issue's history recorded it — a person's, an approval, an
/// expiry, a review, a reopening, a standing rule's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub issue_id: i64,
    pub identifier: Option<String>,
    pub severity: Option<String>,
    pub target_kind: Option<String>,
    pub target_id: Option<i64>,
    pub target_name: Option<String>,
    pub from_status: Option<String>,
    pub to_status: String,
    /// `manual`, `approval`, `expiry`, `review`, `reopen` or `rule`.
    pub origin: Option<String>,
    /// `null` for an expiry, a reopening and a rule's decision: nobody decided.
    pub actor: Option<String>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub requested_status: Option<String>,
    pub expires_at: Option<Instant>,
    pub occurred_at: Instant,
    pub rule_id: Option<i64>,
}

/// One scanner as the period's scans ran it: its version and image digest, how many runs, the first and last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerRuns {
    pub tool: String,
    pub tool_version: Option<String>,
    pub image_digest: Option<String>,
    pub runs: i64,
    pub first_run_at: Instant,
    pub last_run_at: Instant,
}

/// A tool as the findings seen in the period name it — plugins and imports included, whose runs keep no
/// evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingTool {
    pub tool: Option<String>,
    pub tool_version: Option<String>,
    pub issues: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerVersions {
    /// From each scan's evidence record (decision 0049): what the executors reported running.
    pub scanners: Vec<ScannerRuns>,
    /// From the findings seen in the period: the tool and version each one names.
    pub finding_tools: Vec<FindingTool>,
    /// Scans of the period whose executor reported no evidence — before Vectispire recorded it, or by an
    /// older agent: their scanners ran, with versions this dossier cannot name.
    pub scans_without_evidence: i64,
}

/// A scan as the coverage names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanMark {
    pub id: i64,
    pub status: String,
    pub created_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetCoverage {
    /// `repository` or `container`.
    pub target_kind: String,
    pub target_id: i64,
    pub target_name: String,
    pub last_scan: Option<ScanMark>,
    pub last_completed_scan: Option<ScanMark>,
    pub scans_in_period: i64,
    pub completed_in_period: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    /// [`COVERAGE_LAST_SCAN`] until the coverage report replaces it.
    pub source: String,
    pub note: String,
    pub targets: Vec<TargetCoverage>,
    /// Targets no scan ever completed on.
    pub never_examined: usize,
    /// Targets no scan completed on in the period.
    pub not_examined_in_period: usize,
}

impl Coverage {
    #[must_use]
    pub fn of_last_scans(targets: Vec<TargetCoverage>) -> Self {
        Self {
            source: COVERAGE_LAST_SCAN.to_owned(),
            note: COVERAGE_NOTE.to_owned(),
            never_examined: targets
                .iter()
                .filter(|t| t.last_completed_scan.is_none())
                .count(),
            not_examined_in_period: targets
                .iter()
                .filter(|t| t.completed_in_period == 0)
                .count(),
            targets,
        }
    }
}

/// A file of the dossier, its bytes and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub path: &'static str,
    pub description: &'static str,
    pub bytes: Vec<u8>,
}

impl Part {
    /// `value`, pretty-printed as every other export of the platform writes JSON.
    ///
    /// # Errors
    /// What serialization refuses.
    pub fn json<T: Serialize>(
        path: &'static str,
        description: &'static str,
        value: &T,
    ) -> serde_json::Result<Self> {
        Ok(Self {
            path,
            description,
            bytes: vectispire_kernel::jackson_json::to_jackson_pretty_vec(value)?,
        })
    }

    fn sha256(&self) -> String {
        vectispire_kernel::digest::sha256_hex(&self.bytes)
    }
}

/// What the manifest states beside the files: who took it, the chain's verdict, the figures.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts<'a> {
    pub period: Period,
    pub generated_at: Instant,
    pub generated_by: &'a str,
    pub product_version: &'a str,
    pub signing_key_id: &'a str,
    /// The audit trail's verification, as `GET /api/v1/audit-log/verify` answers it.
    pub audit_chain: Value,
    pub counts: Value,
    pub coverage_source: &'a str,
}

/// `dossier.json`.
///
/// # Errors
/// What serialization refuses.
pub fn manifest(facts: &Facts<'_>, parts: &[Part]) -> serde_json::Result<Vec<u8>> {
    let files: Vec<Value> = parts
        .iter()
        .map(|part| {
            json!({
                "path": part.path,
                "sha256": part.sha256(),
                "bytes": part.bytes.len(),
                "description": part.description,
            })
        })
        .collect();
    let document = json!({
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated_at": facts.generated_at.java_string(),
        "generated_by": facts.generated_by,
        "generator": { "product": "Vectispire", "version": facts.product_version },
        "signing_key_id": facts.signing_key_id,
        "period": {
            "from": facts.period.from.to_string(),
            "to": facts.period.to.to_string(),
            "start": facts.period.start().java_string(),
            "until_exclusive": facts.period.until().java_string(),
        },
        "scope": "the whole estate",
        "audit_chain": facts.audit_chain,
        "coverage_source": facts.coverage_source,
        "counts": facts.counts,
        "files": files,
    });
    vectispire_kernel::jackson_json::to_jackson_pretty_vec(&document)
}

/// The archive: the manifest, its signature, every part, then the commands an auditor runs.
#[must_use]
pub fn zip(manifest: &[u8], signature: &str, parts: &[Part]) -> Vec<u8> {
    let mut entries = vec![
        Entry::of(MANIFEST, manifest.to_vec()),
        Entry::of(SIGNATURE, signature.as_bytes().to_vec()),
    ];
    for part in parts {
        entries.push(Entry::of(part.path, part.bytes.clone()));
    }
    entries.push(Entry::of(VERIFY, verify(parts).into_bytes()));
    write(&entries)
}

/// The two commands an auditor runs, offline, where the zip was extracted.
#[must_use]
pub fn verify(parts: &[Part]) -> String {
    let mut text = String::from(
        "This archive is an audit dossier for one period, signed by the Vectispire installation that produced it.

1. Check the manifest's signature with the installation's public key, obtained out of band
   (GET /api/v1/crypto/public-key.pub, or a copy pinned beforehand):

   cosign verify-blob --key public-key.pub --signature dossier.json.sig dossier.json

2. Check every other file against the SHA-256 the signed manifest lists for it (\"files\"):

   sha256sum --check <<'EOF'
",
    );
    for part in parts {
        text.push_str(&format!("   {}  {}\n", part.sha256(), part.path));
    }
    text.push_str(
        "   EOF

The digests above are copied from dossier.json for convenience; only those in the signed manifest
are vouched for. audit_chain in dossier.json is the verification of the whole audit trail when the
dossier was taken; audit_log.json holds the period's entries, each with its hash and its predecessor's.
",
    );
    text
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::*;

    #[test]
    fn a_period_is_two_dates_in_order_and_bounded() {
        let period = Period::parse(Some("2026-01-01"), Some(" 2026-12-31 ")).expect("period");
        assert_eq!(
            period.start(),
            Instant::utc(2026, 1, 1, 0, 0, 0).expect("start")
        );
        assert_eq!(
            period.until(),
            Instant::utc(2027, 1, 1, 0, 0, 0).expect("until")
        );
        assert!(period.contains(Instant::utc(2026, 12, 31, 23, 59, 59).expect("last")));
        assert!(!period.contains(period.until()));
        assert_eq!(
            Period::parse(None, Some("2026-01-01")),
            Err(InvalidPeriod::Missing)
        );
        assert!(matches!(
            Period::parse(Some("2026-1-1"), Some("2026-01-02")),
            Err(InvalidPeriod::NotADate(_))
        ));
        assert!(matches!(
            Period::parse(Some("2026-02-30"), Some("2026-03-02")),
            Err(InvalidPeriod::NotADate(_))
        ));
        assert_eq!(
            Period::parse(Some("2026-02-02"), Some("2026-02-01")),
            Err(InvalidPeriod::Reversed)
        );
        // One day is a period.
        assert!(Period::parse(Some("2026-02-01"), Some("2026-02-01")).is_ok());
        assert_eq!(
            Period::parse(Some("2020-01-01"), Some("2026-01-01")),
            Err(InvalidPeriod::TooLong)
        );
        assert_eq!(
            file_name(&period),
            "vectispire-audit-dossier-2026-01-01-2026-12-31.zip"
        );
    }

    #[test]
    fn the_manifest_pins_every_file_and_verify_repeats_the_digests() {
        let parts = vec![
            Part::json("exceptions.json", "the exceptions", &json!({"a": 1})).expect("part"),
            Part {
                path: "audit_log.json",
                description: "the trail",
                bytes: b"[]".to_vec(),
            },
        ];
        let period = Period::parse(Some("2026-01-01"), Some("2026-01-31")).expect("period");
        let facts = Facts {
            period,
            generated_at: Instant::utc(2026, 2, 1, 8, 0, 0).expect("at"),
            generated_by: "auditor",
            product_version: "2.1.0",
            signing_key_id: "key-1",
            audit_chain: json!({"intact": true}),
            counts: json!({"decisions": 0}),
            coverage_source: COVERAGE_LAST_SCAN,
        };
        let manifest: Value =
            serde_json::from_slice(&manifest(&facts, &parts).expect("manifest")).expect("json");
        assert_eq!(manifest["schema"], SCHEMA);
        assert_eq!(
            manifest["period"]["until_exclusive"],
            "2026-02-01T00:00:00Z"
        );
        assert_eq!(
            manifest["files"][1]["sha256"],
            vectispire_kernel::digest::sha256_hex(b"[]")
        );
        assert_eq!(manifest["files"][1]["bytes"], 2);
        assert!(verify(&parts).contains(&format!(
            "{}  audit_log.json",
            vectispire_kernel::digest::sha256_hex(b"[]")
        )));
    }

    #[test]
    fn coverage_counts_what_was_never_examined() {
        let mark = |id| ScanMark {
            id,
            status: "completed".to_owned(),
            created_at: Instant::EPOCH,
        };
        let target = |id, completed: Option<ScanMark>, in_period| TargetCoverage {
            target_kind: "repository".to_owned(),
            target_id: id,
            target_name: format!("r{id}"),
            last_scan: completed.clone(),
            last_completed_scan: completed,
            scans_in_period: in_period,
            completed_in_period: in_period,
        };
        let coverage = Coverage::of_last_scans(vec![
            target(1, Some(mark(1)), 1),
            target(2, Some(mark(2)), 0),
            target(3, None, 0),
        ]);
        assert_eq!(coverage.source, COVERAGE_LAST_SCAN);
        assert_eq!(
            (coverage.never_examined, coverage.not_examined_in_period),
            (1, 2)
        );
    }
}
