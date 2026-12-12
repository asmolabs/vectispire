//! The assessment — vectispire-common's `ComplianceEngine`: a framework's controls scored from what
//! the estate shows ([`PostureInput`]) and capped by what this deployment has switched on
//! ([`Platform`]).
//!
//! **Java's arithmetic, overflow included.** A count is cast to an `int` before it is multiplied
//! (`(int) input.criticalIssues() * 20`), and an `int` wraps: a count past two billion, or one whose
//! product does, scores what the JVM scores. A ratio is a `float` rounded by `Math.round(float)`. Every
//! sentence is Java's. Proven by the JVM on 300 inputs and six platforms (`parity/Compliance.java`).

use super::framework::{Category, ComplianceControl, Framework};
use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// A control's verdict, and a framework's. The first three are a scale, best to worst; `NoData`
    /// is not on it: nothing was observed for the control to rest on.
    pub enum Status {
        Compliant => "COMPLIANT",
        Partial => "PARTIAL",
        NonCompliant => "NON_COMPLIANT",
        NoData => "NO_DATA",
    }
}

impl Status {
    /// Whether this is a verdict at all.
    #[must_use]
    pub const fn measured(self) -> bool {
        !matches!(self, Self::NoData)
    }

    /// The worse of two verdicts: declared best to worst, so the later one.
    fn worse_of(self, other: Self) -> Self {
        if self >= other { self } else { other }
    }

    const fn for_score(score: i32) -> Self {
        if score >= 90 {
            Self::Compliant
        } else if score >= 60 {
            Self::Partial
        } else {
            Self::NonCompliant
        }
    }
}

/// What the estate shows — Java's `PostureInput`, its `int`s and `long`s kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PostureInput {
    pub total_targets: i32,
    /// Observed at all, ever.
    pub scanned_targets: i32,
    /// Observed within `freshness_window_days`.
    pub freshly_scanned_targets: i32,
    pub freshness_window_days: i32,
    pub gate_passing_targets: i32,
    pub critical_issues: i64,
    pub high_issues: i64,
    pub medium_issues: i64,
    pub low_issues: i64,
    pub kev_issues: i64,
    pub overdue_issues: i64,
    pub secret_issues: i64,
    pub sast_issues: i64,
    pub iac_issues: i64,
    pub targets_with_sbom: i32,
    pub audit_chain_valid: bool,
}

/// Local accounts that sign in with a password, and how many have no second factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PasswordAccounts {
    pub accounts: i64,
    pub without_second_factor: i64,
}

/// What this deployment has switched on — Java's `PlatformPosture`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Platform {
    pub encryption_configured: bool,
    pub external_kms: bool,
    pub audit_mirror_configured: bool,
    pub four_eyes_required: bool,
    pub single_sign_on_configured: bool,
    pub password_login_open: bool,
    pub password_accounts: PasswordAccounts,
}

/// One control's verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ControlAssessment {
    pub control: ComplianceControl,
    pub status: Status,
    pub score_percentage: i32,
    pub details: String,
    pub remediation_guidance: String,
}

/// One framework's verdict. `score_percentage` is zero wherever the status is `NO_DATA`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ComplianceEvaluation {
    pub framework: Framework,
    pub score_percentage: i32,
    pub overall_status: Status,
    pub controls: Vec<ControlAssessment>,
}

/// `Math.round(float)`: the nearest integer, a half rounded up, saturated to an `int`. Exact: the
/// `f32` widens to `f64` without loss and adding a half cannot round there.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn round_float(value: f32) -> i32 {
    if value.is_nan() {
        return 0;
    }
    // A saturating cast, as Java's.
    (f64::from(value) + 0.5).floor() as i32
}

/// `(float) part / whole * 100`, rounded as Java rounds it.
#[allow(clippy::cast_precision_loss)]
fn percent(part: i32, whole: i32) -> i32 {
    round_float((part as f32 / whole as f32) * 100.0)
}

/// `(int) count`: the low 32 bits, as Java's narrowing cast keeps them.
#[allow(clippy::cast_possible_truncation)]
const fn int(count: i64) -> i32 {
    count as i32
}

/// Every framework, in declaration order.
#[must_use]
pub fn evaluate_all(input: &PostureInput, platform: &Platform) -> Vec<ComplianceEvaluation> {
    Framework::ALL
        .iter()
        .map(|&framework| evaluate(framework, input, platform))
        .collect()
}

/// One framework.
#[must_use]
pub fn evaluate(
    framework: Framework,
    input: &PostureInput,
    platform: &Platform,
) -> ComplianceEvaluation {
    let controls: Vec<ControlAssessment> = framework
        .controls()
        .iter()
        .map(|control| capped_by_platform(evaluate_control(control, input), platform))
        .collect();

    // A control with no data makes the framework's verdict no data too, even beside a measured one.
    if controls.iter().any(|c| !c.status.measured()) {
        return ComplianceEvaluation {
            framework,
            score_percentage: 0,
            overall_status: Status::NoData,
            controls,
        };
    }
    let total: i32 = controls
        .iter()
        .map(|c| c.score_percentage)
        .fold(0, i32::wrapping_add);
    let non_compliant = controls.iter().any(|c| c.status == Status::NonCompliant);
    let partial = controls.iter().any(|c| c.status == Status::Partial);
    let size = i32::try_from(controls.len()).unwrap_or(i32::MAX);
    #[allow(clippy::cast_precision_loss)]
    let overall = if controls.is_empty() {
        100
    } else {
        round_float(total as f32 / size as f32)
    };
    let overall_status = if non_compliant || overall < 70 {
        Status::NonCompliant
    } else if partial || overall < 95 {
        Status::Partial
    } else {
        Status::Compliant
    };
    ComplianceEvaluation {
        framework,
        score_percentage: overall,
        overall_status,
        controls,
    }
}

fn assessment(
    control: &ComplianceControl,
    status: Status,
    score: i32,
    details: impl Into<String>,
    guidance: impl Into<String>,
) -> ControlAssessment {
    ControlAssessment {
        control: control.clone(),
        status,
        score_percentage: score,
        details: details.into(),
        remediation_guidance: guidance.into(),
    }
}

fn evaluate_control(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    if control.category != Category::AuditAndLogging && input.scanned_targets == 0 {
        return no_data(control, input);
    }
    match control.category {
        Category::VulnerabilityManagement => vulnerabilities(control, input),
        Category::SupplyChain => supply_chain(control, input),
        Category::SecretsManagement => secrets(control, input),
        Category::SecureCoding => secure_coding(control, input),
        Category::InfrastructureAsCode => infrastructure_as_code(control, input),
        Category::Governance => governance(control, input),
        Category::AuditAndLogging => audit(control, input),
    }
}

/// A control of the estate with no target ever observed: not measured, whatever the counts say.
fn no_data(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    let details = if input.total_targets == 0 {
        "No target is registered: nothing here measures this control yet.".to_owned()
    } else {
        format!(
            "None of the {} target(s) has ever been scanned successfully: nothing here measures this control yet.",
            input.total_targets
        )
    };
    assessment(
        control,
        Status::NoData,
        0,
        details,
        "Register and scan the estate: a control cannot be evidenced before anything has been observed.",
    )
}

/// Lowers an assessment when the platform capability the control rests on is switched off.
fn capped_by_platform(assessment: ControlAssessment, platform: &Platform) -> ControlAssessment {
    match assessment.control.category {
        Category::SecretsManagement if !platform.encryption_configured => capped(
            assessment,
            60,
            "No encryption key is configured, so secrets stored by Vectispire itself (deployment SSH keys, integration tokens) cannot be encrypted at rest — this control counts only what was found in the scanned repositories",
            "Set ENCRYPTION_KEY (or ENCRYPTION_KEY_FILE) and re-save the stored credentials.",
        ),
        Category::AuditAndLogging => {
            let mirrored = if platform.audit_mirror_configured {
                assessment
            } else {
                capped(
                    assessment,
                    70,
                    "No audit mirror is configured. The hash chain makes a modified entry detectable, but it cannot detect the deletion of an entry nobody descends from — the last one written, which is the one an attacker removes",
                    "Configure vectispire.audit.mirror-path and ship the file off the host, so the deletion has to be performed twice in two media.",
                )
            };
            authentication_cap(mirrored, platform)
        }
        Category::Governance if !platform.four_eyes_required => capped(
            assessment,
            75,
            "Four-eyes approval is disabled, so the account that raises an exemption can also grant it — the gate verdict below is advisory rather than enforced",
            "Enable triage_four_eyes_required so a dismissal needs a second person.",
        ),
        _ => assessment,
    }
}

/// The ceiling that identity puts on accountability.
fn authentication_cap(assessment: ControlAssessment, platform: &Platform) -> ControlAssessment {
    if !platform.single_sign_on_configured {
        let local = platform.password_accounts;
        if local.accounts > 0 && local.without_second_factor == 0 {
            return capped(
                assessment,
                85,
                &format!(
                    "No identity provider is configured. Every one of the {} active account(s) holding a local password has enrolled a TOTP second factor, but each account chooses it: nothing here requires it of the next account, or keeps one from switching it off",
                    local.accounts
                ),
                "Set VECTISPIRE_OIDC_ISSUER so the organisation's own authentication policy — including its second factor — stands behind every entry in this log.",
            );
        }
        return capped(
            assessment,
            65,
            &format!(
                "No identity provider is configured, and {} of the {} active account(s) holding a local password have no second factor. The audit chain proves an entry was not altered; it cannot prove the name on it belongs to the person who acted",
                local.without_second_factor, local.accounts
            ),
            "Set VECTISPIRE_OIDC_ISSUER so the organisation's own authentication policy — including its second factor — stands behind every entry in this log, or have every account enrol a TOTP second factor under Account.",
        );
    }
    if platform.password_login_open {
        return capped(
            assessment,
            85,
            "An identity provider is configured, and local password sign-in is still open beside it. Whatever second factor the realm enforces can be walked around through the other door",
            "Set VECTISPIRE_PASSWORD_LOGIN=false once single sign-on is verified working. It is refused, loudly, while no provider is configured.",
        );
    }
    assessment
}

/// The lower of the two scores, and never better than `PARTIAL`; a control with no data keeps it.
fn capped(assessment: ControlAssessment, ceiling: i32, why: &str, how: &str) -> ControlAssessment {
    let status = match assessment.status {
        Status::NonCompliant | Status::NoData => assessment.status,
        Status::Compliant | Status::Partial => Status::Partial,
    };
    let guidance = if why.is_empty() {
        assessment.remediation_guidance
    } else {
        format!("{how} {}", assessment.remediation_guidance)
    };
    ControlAssessment {
        status,
        score_percentage: assessment.score_percentage.min(ceiling),
        details: format!("{} {why}.", assessment.details),
        remediation_guidance: guidance,
        control: assessment.control,
    }
}

fn vulnerabilities(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    let mut score: i32 = 100;
    let mut notes = Vec::new();
    let mut guidance = Vec::new();
    if input.critical_issues > 0 {
        score = score.wrapping_sub(50.min(int(input.critical_issues).wrapping_mul(20)));
        notes.push(format!(
            "{} critical CVE(s) detected",
            input.critical_issues
        ));
        guidance.push("Remediate or triage all critical CVEs immediately.");
    }
    if input.kev_issues > 0 {
        score = score.wrapping_sub(30.min(int(input.kev_issues).wrapping_mul(15)));
        notes.push(format!(
            "{} actively exploited CISA KEV vulnerability(ies)",
            input.kev_issues
        ));
        guidance.push("Apply patches for CISA Known Exploited Vulnerabilities.");
    }
    if input.overdue_issues > 0 {
        score = score.wrapping_sub(40.min(int(input.overdue_issues).wrapping_mul(10)));
        notes.push(format!(
            "{} vulnerability(ies) in SLA breach (overdue)",
            input.overdue_issues
        ));
        guidance.push("Resolve overdue findings to maintain compliance windows.");
    }
    if input.high_issues > 5 {
        score = score.wrapping_sub(10);
        notes.push(format!(
            "{} high severity findings in backlog",
            input.high_issues
        ));
    }
    let score = score.max(0);
    let details = if notes.is_empty() {
        "All vulnerabilities are within SLA thresholds with zero unmitigated criticals.".to_owned()
    } else {
        format!("{}.", notes.join(", "))
    };
    let guidance = if guidance.is_empty() {
        "Maintain continuous vulnerability scanning and remediation cadence.".to_owned()
    } else {
        guidance.join(" ")
    };
    with_coverage(
        assessment(control, Status::for_score(score), score, details, guidance),
        input,
    )
}

/// Scored on a presence — an inventory — so a never-scanned target already counts against it, and
/// the coverage cap does not apply.
fn supply_chain(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    let total = input.total_targets.max(1);
    let with_sbom = input.targets_with_sbom;
    let ratio = percent(with_sbom, total);
    let guidance = if ratio < 100 {
        "Scan the remaining targets: a target with no recorded components has no inventory to exhibit, whether it was never scanned or its scan produced none."
    } else {
        "SBOM inventory is complete across all targets."
    };
    assessment(
        control,
        Status::for_score(ratio),
        ratio,
        format!(
            "{with_sbom}/{total} monitored targets have an active Software Bill of Materials (SBOM)."
        ),
        guidance,
    )
}

fn secrets(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    let secrets = input.secret_issues;
    let clean = secrets == 0;
    let score = if clean {
        100
    } else {
        0.max(100_i32.wrapping_sub(int(secrets).wrapping_mul(25)))
    };
    let (status, details, guidance) = if clean {
        (
            Status::Compliant,
            "Zero exposed plaintext credentials or tokens detected.".to_owned(),
            "Maintain automated Gitleaks pre-commit and pipeline verification.",
        )
    } else {
        (
            Status::NonCompliant,
            format!("{secrets} plaintext secret(s) or API key(s) detected in source code."),
            "Rotate all leaked secrets immediately and purge from Git history.",
        )
    };
    with_coverage(assessment(control, status, score, details, guidance), input)
}

fn secure_coding(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    let sast = input.sast_issues;
    let (score, details, guidance) = if sast == 0 {
        (
            100,
            "No high-severity static analysis (SAST) flaws identified.".to_owned(),
            "Continue enforcing automated Semgrep rules in development pipelines.",
        )
    } else {
        (
            20.max(100_i32.wrapping_sub(int(sast).wrapping_mul(5))),
            format!("{sast} code quality / SAST finding(s) detected by Semgrep."),
            "Remediate static analysis findings in custom application code.",
        )
    };
    with_coverage(
        assessment(control, Status::for_score(score), score, details, guidance),
        input,
    )
}

fn infrastructure_as_code(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    let iac = input.iac_issues;
    let (score, details, guidance) = if iac == 0 {
        (
            100,
            "Infrastructure-as-Code manifests conform to security baselines.".to_owned(),
            "Keep IaC configurations locked to CIS security baselines.",
        )
    } else {
        (
            30.max(100_i32.wrapping_sub(int(iac).wrapping_mul(10))),
            format!("{iac} IaC security misconfiguration(s) detected by Checkov."),
            "Remediate Terraform / Kubernetes / Dockerfile misconfigurations.",
        )
    };
    with_coverage(
        assessment(control, Status::for_score(score), score, details, guidance),
        input,
    )
}

fn governance(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    let total = input.total_targets.max(1);
    let passing = input.gate_passing_targets;
    let score = percent(passing, total);
    let guidance = if score < 100 {
        "Resolve blocking gate violations before deploying targets to production."
    } else {
        "All targets currently satisfy gate security policies."
    };
    assessment(
        control,
        Status::for_score(score),
        score,
        format!("{passing}/{total} monitored targets pass active Gate release policies."),
        guidance,
    )
}

fn audit(control: &ComplianceControl, input: &PostureInput) -> ControlAssessment {
    if input.audit_chain_valid {
        assessment(
            control,
            Status::Compliant,
            100,
            "The audit log's SHA-256 hash chain verifies intact: no entry was modified or removed selectively.",
            "Audit logs are continuously sealed and tamper-evident.",
        )
    } else {
        assessment(
            control,
            Status::NonCompliant,
            0,
            "Audit log integrity check failed or tampering detected.",
            "Investigate audit log integrity anomaly immediately.",
        )
    }
}

/// Caps a finding-based verdict by how much of the estate was actually looked at: a backlog of zero
/// is not evidence of anything on its own.
fn with_coverage(assessment: ControlAssessment, input: &PostureInput) -> ControlAssessment {
    let total = input.total_targets.max(1);
    let never = 0.max(total.wrapping_sub(input.scanned_targets));
    let stale = 0.max(
        input
            .scanned_targets
            .wrapping_sub(input.freshly_scanned_targets),
    );
    if never == 0 && stale == 0 {
        return assessment;
    }
    let mut gaps = Vec::new();
    if never > 0 {
        gaps.push(format!("{never} target(s) have never been scanned"));
    }
    if stale > 0 {
        gaps.push(format!(
            "{stale} target(s) were last scanned more than {} days ago",
            input.freshness_window_days
        ));
    }
    // Never scanned is the harder failure: a stale observation is out of date, an absent one was
    // never made.
    let status = if never > 0 {
        Status::NonCompliant
    } else {
        assessment.status.worse_of(Status::Partial)
    };
    ControlAssessment {
        status,
        score_percentage: assessment
            .score_percentage
            .min(percent(input.freshly_scanned_targets, total)),
        details: format!(
            "{} Assessment covers {}/{total} target(s) observed within {} days — {}.",
            assessment.details,
            input.freshly_scanned_targets,
            input.freshness_window_days,
            gaps.join(", ")
        ),
        remediation_guidance: format!(
            "Scan the targets named above: a control cannot be evidenced on an estate it has not observed. {}",
            assessment.remediation_guidance
        ),
        control: assessment.control,
    }
}
