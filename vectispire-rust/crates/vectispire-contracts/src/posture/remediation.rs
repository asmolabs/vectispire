//! The wire side of the domain's `posture::remediation`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::posture::remediation`.

use crate::issue::Severity;
use serde::Deserialize;
use serde::Serialize;

/// One line of the work order: an upgrade, what it closes, what it costs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HighImpactFix {
    pub package_name: String,
    /// The smallest version found, or `various`.
    pub current_version: String,
    /// The highest version the findings say fixes it; `null` when none announces a fix.
    pub recommended_version: Option<String>,
    pub cve_count_resolved: i64,
    pub critical_cve_count: i64,
    pub high_cve_count: i64,
    pub estimated_hours: f64,
    pub leverage_score: f64,
    pub affected_cves: Vec<String>,
    pub affected_target_names: Vec<String>,
}

/// `GET /api/v1/remediation/debt`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SecurityDebtReport {
    pub total_open_issues: i64,
    pub critical_issues: i64,
    pub high_issues: i64,
    pub medium_issues: i64,
    pub low_issues: i64,
    pub total_estimated_hours: f64,
    /// From the rounded total, not the raw sum: the figure beside it on screen is the rounded one.
    pub total_estimated_person_days: f64,
    pub vulnerabilities_debt_hours: f64,
    pub secrets_debt_hours: f64,
    pub sast_debt_hours: f64,
    pub iac_debt_hours: f64,
    pub license_debt_hours: f64,
    pub eol_debt_hours: f64,
    pub top_high_impact_fixes: Vec<HighImpactFix>,
}

/// One open family, as the store counts it: its type's wire name **as stored**, and how many of its
/// findings name a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFamily {
    pub kind: Option<String>,
    pub package_named: i64,
    pub unnamed: i64,
}

/// `GET /api/v1/remediation/coverage`: what the plan reaches, and what escapes it — so a screen showing
/// one upgrade against hundreds of findings can say why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RemediationCoverage {
    pub open_findings: i64,
    pub addressable_by_upgrade: i64,
    pub beyond_upgrades: i64,
    /// The most numerous first, ties by name.
    pub gaps: Vec<RemediationGap>,
}

/// The family of vulnerabilities that no package names.
pub const UNPACKAGED: &str = "unpackaged";

/// One severity's open backlog, aggregated by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open {
    pub severity: Severity,
    pub total: i64,
    pub overdue: i64,
    pub oldest_days: Option<i64>,
}

/// `GET /api/v1/remediation/distribution`: how long remediation takes, as a shape rather than an average.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RemediationDistribution {
    pub window_days: u32,
    pub by_severity: Vec<BySeverity>,
    pub oldest_open_days: Option<i64>,
    pub oldest_open_severity: Option<Severity>,
}

/// A set of open findings no version bump will close, by a token the screen translates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RemediationGap {
    /// A finding type's wire name, or `unpackaged` for vulnerabilities that name no package.
    pub family: String,
    pub findings: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BySeverity {
    pub severity: Severity,
    /// The deadline in days, zero when none is set.
    pub window_days: i64,
    pub within_sla: i64,
    pub late: i64,
    /// `null` with no deadline — a hundred per cent against no rule would be flattering — or nothing
    /// resolved.
    pub percentage_within_sla: Option<f64>,
    pub median_days: Option<f64>,
    /// The tail: the number that moves when a process is failing.
    pub ninetieth_days: Option<f64>,
    pub open_overdue: i64,
    pub oldest_open_days: Option<i64>,
}
