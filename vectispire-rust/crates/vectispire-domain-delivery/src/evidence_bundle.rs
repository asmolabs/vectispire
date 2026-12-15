//! The certified evidence bundle — Java's `EvidenceVaultService` and `EvidenceBundleManifest`
//! (`GET /api/v1/compliance/evidence-bundle.zip`, a CI/CD contract: an export key archives it on a
//! schedule).
//!
//! **What a client verifies is the manifest**: every entry's path, size and SHA-256, the audit chain's
//! status, the sections withheld and why — and the manifest's own detached signature. The manifest is
//! written as Java's bundle mapper writes it (Jackson's default pretty printer, `" : "`, two spaces,
//! arrays inline), proven by the JVM (`parity/EvidenceBundle.java`); so is the audit trail's JSON-lines
//! section. The archive around the entries is a container (`checklists::document_zip`): the JVM's zlib and
//! `miniz_oxide` compress the same bytes differently, so a zip is never compared across the two.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vectispire_kernel::instant::Instant;

/// The manifest's generation: 1.1 added sections 09–12, 1.2 section 13, 1.3 section 14, 1.4 the withheld
/// sections, 1.5 section 15, 1.6 section 16 (the audit chain's anchors, Rust 2.1). An archive opened in two years
/// says which generation produced it.
pub const MANIFEST_VERSION: &str = "1.6";

/// Who generated the bundle when no account is named — Java's fallback.
pub const ANONYMOUS_GENERATOR: &str = "ciso@vectispire.internal";

pub const AUDIT_LOG: &str = "02_immutable_audit_log.jsonl";
pub const PROGRESSION: &str = "14_compliance_progression.json";
pub const OWASP_GRID: &str = "15_owasp_top10_coverage.json";

/// How many attestations the bundle carries: the twenty newest completed scans the caller may see.
pub const ATTESTATIONS: usize = 20;

/// The gate register's read cap and the refusals listed in full — Java's `ProcessEvidenceService`.
pub const VERDICT_READ_CAP: i64 = 10_000;
pub const REFUSAL_LIST_CAP: usize = 2_000;

/// One bundled file, as the manifest lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EvidenceFileEntry {
    pub path: String,
    pub description: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// A section the archive leaves out, and the reason a reader of the manifest is given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WithheldSection {
    pub path: String,
    pub reason: String,
}

/// Java's `EvidenceBundleManifest`, field for field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EvidenceBundleManifest {
    pub version: String,
    pub generated_at: Instant,
    pub generated_by: String,
    /// `VERIFIED_INTACT` or `CHAIN_INTEGRITY_COMPROMISED`.
    pub audit_chain_status: String,
    /// How many entries section 02 carries; `null` when it was withheld — not zero.
    pub total_audit_log_entries: Option<u64>,
    pub files: Vec<EvidenceFileEntry>,
    pub withheld: Vec<WithheldSection>,
}

/// The archive being assembled: its entries in order, each listed in the manifest with its digest.
#[derive(Debug, Default)]
pub struct Bundle {
    entries: Vec<(String, Vec<u8>)>,
    files: Vec<EvidenceFileEntry>,
    withheld: Vec<WithheldSection>,
}

impl Bundle {
    /// `addZipEntry`: the file, and its line in the manifest.
    pub fn add(&mut self, path: impl Into<String>, description: impl Into<String>, bytes: Vec<u8>) {
        let path = path.into();
        self.files.push(EvidenceFileEntry {
            path: path.clone(),
            description: description.into(),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            sha256: hex::encode(Sha256::digest(&bytes)),
        });
        self.entries.push((path, bytes));
    }

    /// A section left out, said so in the manifest.
    pub fn withhold(&mut self, path: impl Into<String>, reason: impl Into<String>) {
        self.withheld.push(WithheldSection {
            path: path.into(),
            reason: reason.into(),
        });
    }

    /// The manifest of what was added, as Java's bundle mapper writes it.
    #[must_use]
    pub fn manifest(
        &self,
        generated_at: Instant,
        generated_by: Option<&str>,
        chain_intact: bool,
        audit_entries: Option<u64>,
    ) -> EvidenceBundleManifest {
        EvidenceBundleManifest {
            version: MANIFEST_VERSION.to_owned(),
            generated_at,
            generated_by: generated_by.unwrap_or(ANONYMOUS_GENERATOR).to_owned(),
            audit_chain_status: if chain_intact {
                "VERIFIED_INTACT"
            } else {
                "CHAIN_INTEGRITY_COMPROMISED"
            }
            .to_owned(),
            total_audit_log_entries: audit_entries,
            files: self.files.clone(),
            withheld: self.withheld.clone(),
        }
    }

    /// The archive: every entry in order, then `manifest.json` and its detached signature
    /// `manifest.json.sig` — neither listed in the manifest, as in Java.
    #[must_use]
    pub fn zip(self, manifest: &[u8], manifest_signature: &str) -> Vec<u8> {
        use crate::checklists::document_zip::{Entry, write};
        let mut entries: Vec<Entry> = self
            .entries
            .into_iter()
            .map(|(path, bytes)| Entry::of(path, bytes))
            .collect();
        entries.push(Entry::of("manifest.json", manifest.to_vec()));
        entries.push(Entry::of(
            "manifest.json.sig",
            manifest_signature.as_bytes().to_vec(),
        ));
        write(&entries)
    }
}

/// One audit entry as section 02 writes it — Java serializes the `AuditLogEntity` row itself, its fields in
/// declaration order, with the bundle's mapper: one pretty-printed document per entry, each followed by a
/// line feed. The same trail produces the same bytes it did under Java (JVM-proven).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AuditLine {
    pub id: uuid::Uuid,
    pub description: String,
    pub operation_type: String,
    pub resource_id: String,
    pub timestamp: Instant,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub previous_hash: Option<String>,
    pub entry_hash: Option<String>,
    /// The erasure that pseudonymised the entry (`t_audit_log.erased_by`), **written only when there is one**:
    /// an offline verifier needs it to accept an erased entry, and a log with no erasure keeps the bytes Java
    /// wrote. Rust's own addition (2.1), read as absent by a reader that does not know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erased_by: Option<String>,
}

/// `AuditLogQueryService.asJsonLines`: every entry, oldest first, each written and followed by `\n`.
///
/// # Errors
/// What serialization refuses.
pub fn audit_lines(entries: &[AuditLine]) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    for entry in entries {
        out.extend(vectispire_kernel::jackson_json::to_jackson_pretty_vec(
            entry,
        )?);
        out.push(b'\n');
    }
    Ok(out)
}

// ------------------------------------------------------------------- the process evidence (09–12)

/// What a section covers, said beside it — `ProcessEvidenceService.Coverage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SectionCoverage {
    /// Narrowed to a restricted reader's targets.
    pub scoped: bool,
    /// The read reached its cap.
    pub truncated: bool,
    pub note: String,
}

impl SectionCoverage {
    #[must_use]
    pub fn of(whole_estate: bool, truncated: bool, retention_note: &str) -> Self {
        let mut note = if whole_estate {
            "Covers the whole estate.".to_owned()
        } else {
            "Narrowed to the estate the generating account may see; this is not the whole estate."
                .to_owned()
        };
        if truncated {
            note.push_str(&format!(
                " The read reached its cap of {VERDICT_READ_CAP} verdicts, so the period below starts at the oldest row read and not at the start of retention."
            ));
        }
        note.push_str(retention_note);
        Self {
            scoped: !whole_estate,
            truncated,
            note,
        }
    }
}

/// `retentionNote`: said when the evidence window is shorter than an assessment period.
#[must_use]
pub fn retention_note(days: i64) -> String {
    if days <= 0 {
        " Evidence is kept indefinitely on this instance.".to_owned()
    } else if days < 365 {
        format!(
            " Evidence is kept for {days} days on this instance, which is less than an annual assessment period: verdicts older than that were purged and are not missing from the record because the control lapsed."
        )
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MonthlyActivity {
    pub month: String,
    pub total: u64,
    pub refused: u64,
}

/// A refusal's counts, in a fixed order — Java's `Map.of` keeps none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SeverityCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Refusal {
    pub id: String,
    pub target_kind: Option<String>,
    pub target_id: Option<i64>,
    pub evaluated: i32,
    pub violations: i32,
    pub counts_by_severity: SeverityCounts,
    pub fail_on_severity: Option<String>,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: bool,
    pub decided_at: Instant,
    pub requested_by: Option<String>,
}

/// Section 09: every answer the gate returned — monthly continuity, totals, each refusal in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GateEvidence {
    pub coverage: SectionCoverage,
    pub retention_days: i64,
    pub period_start: Option<Instant>,
    pub period_end: Option<Instant>,
    pub total: u64,
    pub passed: u64,
    pub refused: u64,
    pub monthly_activity: Vec<MonthlyActivity>,
    pub refusals_listed: usize,
    pub refusals: Vec<Refusal>,
}

/// `ProcessEvidenceService.gate`: over the newest verdicts read (`read`, newest first, at most the cap),
/// those `permits` keeps. `read` is already narrowed to what the reader sees — the cap counts the reader's
/// verdicts, so `truncated` is about them, not the estate's; `permits` stays as a second line.
#[must_use]
pub fn gate_evidence(
    read: &[crate::gate_register::VerdictRow],
    permits: impl Fn(Option<crate::target::ScanTarget>) -> bool,
    whole_estate: bool,
    retention_days: i64,
) -> GateEvidence {
    let truncated = i64::try_from(read.len()).unwrap_or(i64::MAX) >= VERDICT_READ_CAP;
    let visible: Vec<&crate::gate_register::VerdictRow> =
        read.iter().filter(|row| permits(row.target())).collect();
    let mut months: std::collections::BTreeMap<String, (u64, u64)> =
        std::collections::BTreeMap::new();
    for row in &visible {
        let tally = months
            .entry(crate::day::Day::of(row.decided_at).year_month())
            .or_default();
        tally.0 += 1;
        if !row.passed {
            tally.1 += 1;
        }
    }
    let refusals: Vec<&&crate::gate_register::VerdictRow> =
        visible.iter().filter(|row| !row.passed).collect();
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    GateEvidence {
        coverage: SectionCoverage::of(whole_estate, truncated, &retention_note(retention_days)),
        retention_days,
        period_start: visible.iter().map(|r| r.decided_at).min(),
        period_end: visible.iter().map(|r| r.decided_at).max(),
        total: count(visible.len()),
        passed: count(visible.len() - refusals.len()),
        refused: count(refusals.len()),
        monthly_activity: months
            .into_iter()
            .map(|(month, (total, refused))| MonthlyActivity {
                month,
                total,
                refused,
            })
            .collect(),
        refusals_listed: refusals.len().min(REFUSAL_LIST_CAP),
        refusals: refusals
            .iter()
            .take(REFUSAL_LIST_CAP)
            .map(|row| {
                let repository = row.repo_id.is_some();
                let container = !repository && row.container_id.is_some();
                Refusal {
                    id: row.id.clone(),
                    target_kind: if repository {
                        Some("REPOSITORY".to_owned())
                    } else if container {
                        Some("CONTAINER".to_owned())
                    } else {
                        None
                    },
                    target_id: if repository {
                        row.repo_id
                    } else {
                        row.container_id
                    },
                    evaluated: row.evaluated,
                    violations: row.violations,
                    counts_by_severity: SeverityCounts {
                        critical: row.counts[0],
                        high: row.counts[1],
                        medium: row.counts[2],
                        low: row.counts[3],
                    },
                    fail_on_severity: row.fail_on_severity.clone(),
                    policy_source: row.policy_source.clone(),
                    policy_version: row.policy_version,
                    relaxations_ignored: row.relaxations_ignored,
                    decided_at: row.decided_at,
                    requested_by: row.decided_by.clone(),
                }
            })
            .collect(),
    }
}

/// Section 11: remediation timeliness over the longest window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TimelinessEvidence {
    pub coverage: SectionCoverage,
    pub window_days: u32,
    pub distribution: crate::posture::remediation::RemediationDistribution,
}

/// Section 12: what the analysis was able to find.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoverageEvidence {
    pub freshness_days: i32,
    pub rule_coverage: crate::rule_set::Coverage,
    pub scope_statement: String,
    pub scope_coverage: crate::compliance::scope::ScopeCoverage,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_is_listed_with_its_digest_and_a_withheld_section_with_its_reason() {
        let mut bundle = Bundle::default();
        bundle.add("01.json", "one", b"{}".to_vec());
        bundle.withhold(AUDIT_LOG, "restricted");
        let manifest = bundle.manifest(Instant::EPOCH, None, true, None);
        assert_eq!(manifest.generated_by, ANONYMOUS_GENERATOR);
        assert_eq!(manifest.files[0].size_bytes, 2);
        assert_eq!(
            manifest.files[0].sha256,
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        assert_eq!(manifest.withheld[0].path, AUDIT_LOG);
        let archive = bundle.zip(b"{ }", "c2ln");
        assert_eq!(
            crate::checklists::document_zip::read_entry(&archive, "01.json"),
            Some(b"{}".to_vec())
        );
        assert_eq!(
            crate::checklists::document_zip::read_entry(&archive, "manifest.json.sig"),
            Some(b"c2ln".to_vec())
        );
    }
}
