//! The wire side of the domain's `compliance::engine`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::engine`.

use vectispire_kernel::wire_enum;

use super::framework::Framework;
use serde::Deserialize;
use serde::Serialize;

use super::framework::ComplianceControl;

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
    pub fn worse_of(self, other: Self) -> Self {
        if self >= other { self } else { other }
    }

    pub const fn for_score(score: i32) -> Self {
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
    /// Scanned successfully at least once, however long ago.
    pub scanned_targets: i32,
    /// Observed: the last successful scan is within `freshness_window_days` (all of the above when the
    /// window is zero).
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
