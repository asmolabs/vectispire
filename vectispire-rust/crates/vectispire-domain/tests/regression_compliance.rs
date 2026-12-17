//! The compliance assessment against values the JVM computed — never against a re-reading of the formula.
//!
//! `golden/compliance_*.jsonl` are written by `java vectispire-rust/parity/Compliance.java`, which runs
//! vectispire-common's `ComplianceFramework`, `ComplianceEngine` and `MttrCalculator`, copied verbatim, and
//! `ComplianceService.TargetScores.of`. The assessment is what `GET /api/v1/compliance/summary` and
//! `GET /api/v1/compliance/frameworks/{framework}` answer a pipeline: every score, status and sentence is a
//! contract. A document is compared by the SHA-256 of its JSON as Jackson writes it (the records' components
//! in declaration order, enums by name) over 450 postures and platforms, and two are written out in full
//! (`compliance_documents.jsonl`) so that a divergence can be read.
//!
//! **One answer is not the JVM's, by decision (2026-12-16)**: a posture with successful scans but none
//! within the freshness window. Java scored it as stale; here it is not observed and reads `NO_DATA`
//! (`ARCHITECTURE.md`, "Differences with Java"). The golden files are the JVM's and are not rewritten: on
//! those cases — counted, and the count pinned — the test asserts the decision instead, and on every other
//! case the JVM's bytes.

#![allow(clippy::expect_used, clippy::float_cmp)]

use vectispire_domain::compliance::framework::FrameworkExt;
mod golden;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::HashMap;
use vectispire_domain::compliance::Framework;
use vectispire_domain::compliance::engine::{
    self, PasswordAccounts, Platform, PostureInput, Status,
};
use vectispire_domain::compliance::framework::Category;
use vectispire_domain::compliance::mttr::{self, ResolvedIssue, SeverityKey};
use vectispire_domain::compliance::summary::target_scores;
use vectispire_domain::issue::Severity;
use vectispire_kernel::instant::{Duration, Instant};

/// `ComplianceFramework.fromIdentifier(value)`: the framework, or the exception's message.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identifier {
    value: String,
    framework: Option<String>,
    error: Option<String>,
}

#[test]
fn a_framework_is_named_as_java_reads_its_identifier() {
    let ran = golden::run(
        "compliance_identifiers.jsonl",
        include_str!("golden/compliance_identifiers.jsonl"),
        |case: &Identifier, _, diffs| {
            let read = Framework::from_identifier(&case.value)
                .map(|f| f.wire_name().to_owned())
                .map_err(|e| e.to_string());
            let expected = match (&case.framework, &case.error) {
                (Some(framework), None) => Ok(framework.clone()),
                (None, Some(error)) => Err(error.clone()),
                _ => panic!("a framework or an error"),
            };
            diffs.eq("framework", read, expected);
        },
    );
    assert_eq!(ran, 26);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Posture {
    total_targets: i32,
    scanned_targets: i32,
    freshly_scanned_targets: i32,
    freshness_window_days: i32,
    gate_passing_targets: i32,
    critical_issues: i64,
    high_issues: i64,
    medium_issues: i64,
    low_issues: i64,
    kev_issues: i64,
    overdue_issues: i64,
    secret_issues: i64,
    sast_issues: i64,
    iac_issues: i64,
    targets_with_sbom: i32,
    audit_chain_valid: bool,
}

impl From<&Posture> for PostureInput {
    fn from(p: &Posture) -> Self {
        PostureInput {
            total_targets: p.total_targets,
            scanned_targets: p.scanned_targets,
            freshly_scanned_targets: p.freshly_scanned_targets,
            freshness_window_days: p.freshness_window_days,
            gate_passing_targets: p.gate_passing_targets,
            critical_issues: p.critical_issues,
            high_issues: p.high_issues,
            medium_issues: p.medium_issues,
            low_issues: p.low_issues,
            kev_issues: p.kev_issues,
            overdue_issues: p.overdue_issues,
            secret_issues: p.secret_issues,
            sast_issues: p.sast_issues,
            iac_issues: p.iac_issues,
            targets_with_sbom: p.targets_with_sbom,
            audit_chain_valid: p.audit_chain_valid,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PlatformIn {
    encryption_configured: bool,
    external_kms: bool,
    audit_mirror_configured: bool,
    four_eyes_required: bool,
    single_sign_on_configured: bool,
    password_login_open: bool,
    password_accounts: AccountsIn,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AccountsIn {
    accounts: i64,
    without_second_factor: i64,
}

/// The platform postures the assessments run on, by name.
fn platforms() -> HashMap<String, Platform> {
    golden::cases::<PlatformIn>(
        "compliance_platforms.jsonl",
        include_str!("golden/compliance_platforms.jsonl"),
    )
    .into_iter()
    .map(|(name, p)| {
        let platform = Platform {
            encryption_configured: p.encryption_configured,
            external_kms: p.external_kms,
            audit_mirror_configured: p.audit_mirror_configured,
            four_eyes_required: p.four_eyes_required,
            single_sign_on_configured: p.single_sign_on_configured,
            password_login_open: p.password_login_open,
            password_accounts: PasswordAccounts {
                accounts: p.password_accounts.accounts,
                without_second_factor: p.password_accounts.without_second_factor,
            },
        };
        (name, platform)
    })
    .collect()
}

/// A posture on a platform: the SHA-256 of `evaluateAll`'s JSON as Jackson writes it, and
/// `ComplianceService.TargetScores.of` over it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Assessment {
    posture: Posture,
    platform: String,
    document_sha256: String,
    target_scores: TargetScores,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetScores {
    average: i32,
    status: String,
}

#[test]
fn every_assessment_is_the_jvm_s_to_the_byte() {
    let platforms = platforms();
    let decided = Cell::new(0);
    let ran = golden::run(
        "compliance_assessments.jsonl",
        include_str!("golden/compliance_assessments.jsonl"),
        |case: &Assessment, _, diffs| {
            let posture = PostureInput::from(&case.posture);
            let evaluations = engine::evaluate_all(&posture, &platforms[&case.platform]);
            if decided_otherwise(&posture) {
                decided.set(decided.get() + 1);
                not_observed(&evaluations, diffs);
                // Java measured these: were the golden value `NO_DATA` already, the case would pin nothing.
                diffs.eq(
                    "the JVM measured it",
                    case.target_scores.status != "NO_DATA",
                    true,
                );
                return;
            }
            let document = serde_json::to_string(&evaluations).expect("serializes");
            diffs.eq(
                "documentSha256",
                hex::encode(Sha256::digest(document.as_bytes())),
                case.document_sha256.as_str(),
            );
            let (_, average, status) = target_scores(&evaluations);
            diffs.eq("targetScores.average", average, case.target_scores.average);
            diffs.eq(
                "targetScores.status",
                status.wire_name(),
                &case.target_scores.status,
            );
        },
    );
    assert_eq!(ran, 450);
    assert_eq!(
        decided.get(),
        DECIDED_OTHERWISE,
        "the cases held to the decision rather than to the JVM"
    );
}

/// The assessments of the 450 whose posture has successes and none within the window.
const DECIDED_OTHERWISE: usize = 56;

/// The one posture this engine answers differently from Java's: scanned successfully, but not within the
/// freshness window — not observed.
fn decided_otherwise(posture: &PostureInput) -> bool {
    posture.scanned_targets != 0 && posture.freshly_scanned_targets == 0
}

/// The decision, on such a posture: every control that reads the estate is `NO_DATA` at zero and says why,
/// so is every framework, and the audit trail's control — the instance's own — is still measured.
fn not_observed(evaluations: &[engine::ComplianceEvaluation], diffs: &mut golden::Diffs) {
    for evaluation in evaluations {
        let framework = evaluation.framework.wire_name();
        diffs.eq(
            &format!("{framework}.overallStatus"),
            evaluation.overall_status,
            Status::NoData,
        );
        diffs.eq(
            &format!("{framework}.scorePercentage"),
            evaluation.score_percentage,
            0,
        );
        for assessment in &evaluation.controls {
            let id = &assessment.control.id;
            if assessment.control.category == Category::AuditAndLogging {
                diffs.eq(
                    &format!("{id} is measured"),
                    assessment.status.measured(),
                    true,
                );
                continue;
            }
            diffs.eq(&format!("{id}.status"), assessment.status, Status::NoData);
            diffs.eq(
                &format!("{id}.scorePercentage"),
                assessment.score_percentage,
                0,
            );
            diffs.eq(
                &format!("{id}.details names the window"),
                assessment
                    .details
                    .contains("has a successful scan within the last"),
                true,
            );
        }
    }
    let (scores, average, status) = target_scores(evaluations);
    diffs.eq("targetScores.measured", scores.len(), 0);
    diffs.eq("targetScores.average", average, 0);
    diffs.eq("targetScores.status", status, Status::NoData);
}

/// Two assessments written out in full, so that a divergence can be read rather than only detected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    posture: Posture,
    platform: String,
    #[serde(rename = "document")]
    _document: serde::de::IgnoredAny,
}

#[test]
fn two_documents_written_out() {
    let platforms = platforms();
    let ran = golden::run(
        "compliance_documents.jsonl",
        include_str!("golden/compliance_documents.jsonl"),
        |case: &Document, line, diffs| {
            let posture = PostureInput::from(&case.posture);
            assert!(
                !decided_otherwise(&posture),
                "a document written out is one the JVM's bytes still hold for"
            );
            let document =
                serde_json::to_string(&engine::evaluate_all(&posture, &platforms[&case.platform]))
                    .expect("serializes");
            diffs.text("document", &document, line.raw("document"));
        },
    );
    assert_eq!(ran, 2);
}

/// `MttrCalculator.calculate`: each issue in seconds after 2026-01-01, and the result — by severity in
/// declaration order, overall, count.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Mttr {
    issues: Vec<Issue>,
    by_severity_days: Vec<SeverityDays>,
    overall_days: Option<f64>,
    resolved_count: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Issue {
    severity: String,
    first_seen_seconds: i64,
    resolved_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeverityDays {
    severity: String,
    days: f64,
}

#[test]
fn the_mean_time_to_remediate_is_the_jvm_s() {
    let origin = Instant::utc(2026, 1, 1, 0, 0, 0).expect("an instant");
    let key = |name: &str| {
        *SeverityKey::ALL
            .iter()
            .find(|k| k.wire_name() == name)
            .expect("a key")
    };
    let ran = golden::run(
        "compliance_mttr.jsonl",
        include_str!("golden/compliance_mttr.jsonl"),
        |case: &Mttr, _, diffs| {
            let issues: Vec<ResolvedIssue> = case
                .issues
                .iter()
                .map(|issue| ResolvedIssue {
                    severity: Severity::lenient(Some(&issue.severity)),
                    first_seen_at: Some(origin + Duration::seconds(issue.first_seen_seconds)),
                    resolved_at: issue
                        .resolved_seconds
                        .map(|r| origin + Duration::seconds(r)),
                })
                .collect();
            let result = mttr::calculate(&issues);
            let expected: Vec<(SeverityKey, f64)> = case
                .by_severity_days
                .iter()
                .map(|d| (key(&d.severity), d.days))
                .collect();
            let actual: Vec<(SeverityKey, f64)> =
                result.mttr_by_severity_days.into_iter().collect();
            diffs.eq("bySeverityDays", actual, expected);
            diffs.eq("overallDays", result.overall_mttr_days, case.overall_days);
            diffs.eq("resolvedCount", result.resolved_count, case.resolved_count);
        },
    );
    assert_eq!(ran, 8);
}
