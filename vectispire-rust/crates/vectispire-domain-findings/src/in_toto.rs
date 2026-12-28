//! The in-toto statement about one completed scan — Java's `InTotoAttestation` and `AttestationService`,
//! `GET /api/v1/attestations/scans/{scanId}`: what it found, and what the gate said about it.
//!
//! **Every field is a claim a third party may act on**, so none is filled with a plausible default: the
//! subject is the scan's SBOM by its own digest (the only artefact the scan stores), the gate's verdict is
//! the one recorded between this scan and the target's next completed one — or none —, the commit is
//! `null` because no scan records it. Refused rather than approximated: a scan that did not complete, is
//! attached to no target or left no SBOM is not attestable (409 `not-attestable`).

use crate::scan::ScanStatus;
use serde::Serialize;
use std::collections::BTreeMap;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

pub const IN_TOTO_STATEMENT_V01: &str = "https://in-toto.io/Statement/v0.1";
/// Every count of [`FindingsSummary`] in findings (decision 0043 §6).
pub const VECTISPIRE_PREDICATE_V2: &str = "https://vectispire.dev/attestation/v2";
const BUILDER_ID: &str = "https://github.com/asmolabs/vectispire";

/// The statement, as Jackson writes Java's record: `_type` first, `null`s written.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub kind: String,
    pub subject: Vec<Subject>,
    pub predicate_type: String,
    pub predicate: Predicate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Subject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// `policy`: `None` when no verdict was recorded in the scan's window — the gate was not asked.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Predicate {
    pub builder: Builder,
    pub invocation: Invocation,
    pub policy: Option<PolicyAssessment>,
    pub findings: FindingsSummary,
    pub sbom_digest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Builder {
    pub id: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Invocation {
    pub scan_id: Option<i64>,
    pub target_kind: String,
    pub target_name: String,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub timestamp: Instant,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PolicyAssessment {
    pub gate_passed: bool,
    pub violations: Vec<String>,
    pub enforced_policy: String,
    pub policy_version: Option<i64>,
    pub decided_at: Instant,
}

/// Counted in findings: `total` is every finding of the scan, never less than any category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FindingsSummary {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub kev: i64,
    pub secrets: i64,
    pub total: i64,
}

/// Why a scan is not attested — Java's `NotAttestableException`, its sentences.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotAttestable {
    #[error("Scan #{0} did not complete; there is no result to attest.")]
    NotCompleted(i64),
    #[error("Scan #{0} is attached to no target; there is nothing to name.")]
    NoTarget(i64),
    #[error("Scan #{0} recorded no SBOM; there is no artefact to name by digest.")]
    NoSbom(i64),
}

/// The verdict the gate recorded after the scan, as the register holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedVerdict {
    pub passed: bool,
    pub evaluated: i32,
    pub violations: i32,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub decided_at: Instant,
}

impl From<&RecordedVerdict> for PolicyAssessment {
    fn from(verdict: &RecordedVerdict) -> Self {
        Self {
            gate_passed: verdict.passed,
            violations: if verdict.violations > 0 {
                vec![format!(
                    "{} issue(s) over the policy out of {} evaluated",
                    verdict.violations, verdict.evaluated
                )]
            } else {
                Vec::new()
            },
            enforced_policy: verdict.policy_source.clone(),
            policy_version: verdict.policy_version,
            decided_at: verdict.decided_at,
        }
    }
}

/// What the statement is built from.
#[derive(Debug, Clone)]
pub struct AttestedScan<'a> {
    pub id: i64,
    pub status: Lenient<ScanStatus>,
    /// `repository` or `container`; `None` for a scan attached to no target.
    pub target_kind: Option<&'static str>,
    pub target_name: String,
    pub branch: &'a str,
    pub created_at: Instant,
    pub sbom: Option<&'a str>,
}

impl InTotoStatement {
    /// The statement, or the reason it is refused — in Java's order.
    pub fn of(
        scan: &AttestedScan<'_>,
        builder_version: Option<&str>,
        verdict: Option<&RecordedVerdict>,
        findings: FindingsSummary,
    ) -> Result<Self, NotAttestable> {
        if !scan.status.is(ScanStatus::Completed) {
            return Err(NotAttestable::NotCompleted(scan.id));
        }
        let kind = scan.target_kind.ok_or(NotAttestable::NoTarget(scan.id))?;
        // `isBlank`: Java's whitespace.
        let sbom = scan
            .sbom
            .filter(|s| !s.chars().all(vectispire_kernel::text::is_java_whitespace))
            .ok_or(NotAttestable::NoSbom(scan.id))?;
        let digest = sha256_hex(sbom.as_bytes());
        Ok(Self {
            kind: IN_TOTO_STATEMENT_V01.to_owned(),
            subject: vec![Subject {
                name: format!("{}/sbom-scan-{}.json", scan.target_name, scan.id),
                digest: BTreeMap::from([("sha256".to_owned(), digest.clone())]),
            }],
            predicate_type: VECTISPIRE_PREDICATE_V2.to_owned(),
            predicate: Predicate {
                builder: Builder {
                    id: BUILDER_ID.to_owned(),
                    version: builder_version.map(str::to_owned),
                },
                invocation: Invocation {
                    scan_id: Some(scan.id),
                    target_kind: kind.to_owned(),
                    target_name: scan.target_name.clone(),
                    branch: scan.branch.to_owned(),
                    commit_sha: None,
                    timestamp: scan.created_at,
                },
                policy: verdict.map(PolicyAssessment::from),
                findings,
                sbom_digest_sha256: digest,
            },
        })
    }
}

/// A container named as every screen names it — `image:tag`, or the image alone.
#[must_use]
pub fn image_name(image: &str, tag: Option<&str>) -> String {
    tag.map_or_else(|| image.to_owned(), |tag| format!("{image}:{tag}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(status: &str, sbom: Option<&'static str>) -> AttestedScan<'static> {
        AttestedScan {
            id: 7,
            status: Lenient::read(status),
            target_kind: Some("repository"),
            target_name: "corp/payments".to_owned(),
            branch: "main",
            created_at: Instant::EPOCH,
            sbom,
        }
    }

    #[test]
    fn refused_in_javas_order_and_words() {
        let none = FindingsSummary::default();
        assert_eq!(
            InTotoStatement::of(&scan("failed", None), None, None, none).err(),
            Some(NotAttestable::NotCompleted(7))
        );
        let mut orphan = scan("completed", Some("{}"));
        orphan.target_kind = None;
        assert_eq!(
            InTotoStatement::of(&orphan, None, None, none)
                .map_err(|e| e.to_string())
                .err()
                .as_deref(),
            Some("Scan #7 is attached to no target; there is nothing to name.")
        );
        assert_eq!(
            InTotoStatement::of(&scan("completed", Some(" \n")), None, None, none).err(),
            Some(NotAttestable::NoSbom(7))
        );
    }

    #[test]
    fn the_subject_is_the_sbom_and_the_statement_reads_as_jackson_writes_it() {
        let statement = InTotoStatement::of(
            &scan("completed", Some("{}")),
            Some("1.0.0"),
            None,
            FindingsSummary::default(),
        )
        .expect("attestable");
        let json = serde_json::to_value(&statement).expect("json");
        assert_eq!(json["_type"], IN_TOTO_STATEMENT_V01);
        assert_eq!(json["subject"][0]["name"], "corp/payments/sbom-scan-7.json");
        assert_eq!(
            json["subject"][0]["digest"]["sha256"],
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        assert!(json["predicate"]["policy"].is_null());
        assert!(json["predicate"]["invocation"]["commitSha"].is_null());
        assert_eq!(
            json["predicate"]["invocation"]["timestamp"],
            "1970-01-01T00:00:00Z"
        );
    }
}
