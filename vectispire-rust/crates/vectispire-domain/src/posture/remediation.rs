//! The remediation views — Java's `SecurityDebtService`, `RemediationDistribution`,
//! `RemediationCoverage` and `Versions` (`GET /api/v1/remediation/{debt,high-impact-fixes,coverage,
//! distribution}`).
//!
//! **Every view reads the open issues whose triage is not settled**: a finding argued `not_affected` or
//! marked `fixed` is not work to plan. Everything counted is costed — except the types that count only
//! on request (AI review, plugins, imports), whose severity a model or a third-party tool chose: left out
//! of the count, never given an effort of zero.

use super::trends::WindowDays;
use crate::issue::{FindingType, GateParticipation, Severity};
use crate::scorecard::card::Names;
use crate::sla::RemediationSla;
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// One decimal, a half rounded up — `Math.round(value * 10.0) / 10.0`.
fn round(value: f64) -> f64 {
    (value * 10.0 + 0.5).floor() / 10.0
}

const fn on_request(kind: FindingType) -> bool {
    matches!(kind.gate_participation(), GateParticipation::OnRequest)
}

// ---------------------------------------------------------------------------------------- the debt

/// Open issues of one severity and one type, as the store groups them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeverityTypeCount {
    pub severity: Option<String>,
    pub kind: Option<String>,
    pub count: i64,
}

/// A package's weight in the ranking: its findings' distinct identifiers and how many are severe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageWeight {
    pub package_name: String,
    /// The smallest version among its findings — a label that does not move between two runs.
    pub version: Option<String>,
    pub distinct_identifiers: i64,
    pub critical: i64,
    pub high: i64,
}

/// One distinct (package, identifier, target, fixes) row of a ranked package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDetail {
    pub package_name: String,
    pub identifier: String,
    pub target: Option<ScanTarget>,
    pub fix_versions: Option<String>,
}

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

/// How many lines the work order shows by default, and at most.
pub const MOST_LEVERAGE: u32 = 10;
pub const MOST_LEVERAGE_EVER: u32 = 50;

/// A limit outside `1..=50`. A work order of five hundred lines is no longer one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("limit must be between 1 and 50.")]
pub struct LimitRefused;

/// How many fixes are asked for: ten when absent, refused outside its bounds.
///
/// # Errors
/// [`LimitRefused`].
pub fn fixes_wanted(limit: Option<i64>) -> Result<u32, LimitRefused> {
    limit.map_or(Ok(MOST_LEVERAGE), |l| {
        u32::try_from(l)
            .ok()
            .filter(|l| (1..=MOST_LEVERAGE_EVER).contains(l))
            .ok_or(LimitRefused)
    })
}

/// `calculateDebt`'s tallies: effort is a function of `(type, severity)` and a count, so it needs no
/// rows at all. An unknown type counts as a vulnerability, as it always has.
#[must_use]
pub fn debt(rows: &[SeverityTypeCount], fixes: Vec<HighImpactFix>) -> SecurityDebtReport {
    let (mut total, mut critical, mut high, mut medium, mut low) = (0, 0, 0, 0, 0);
    let mut hours: BTreeMap<&'static str, f64> = BTreeMap::new();
    for row in rows {
        let severity = Severity::lenient(row.severity.as_deref());
        let kind = row
            .kind
            .as_deref()
            .and_then(FindingType::from_wire)
            .unwrap_or(FindingType::Vulnerability);
        if on_request(kind) {
            continue;
        }
        let n = row.count;
        total += n;
        match severity {
            Severity::Critical => critical += n,
            Severity::High => high += n,
            Severity::Medium => medium += n,
            Severity::Low | Severity::Negligible | Severity::Unknown => low += n,
        }
        #[allow(clippy::cast_precision_loss)]
        let count = n as f64;
        let (bucket, each) = match kind {
            FindingType::Vulnerability => (
                "vulnerabilities",
                if matches!(severity, Severity::Critical | Severity::High) {
                    1.5
                } else {
                    0.8
                },
            ),
            FindingType::Secret => ("secrets", 2.0),
            // SAST costs what the documentation has always said: "source code refactoring: 2.5h".
            FindingType::Sast | FindingType::Quality => ("sast", 2.5),
            FindingType::Iac => ("iac", 1.0),
            FindingType::License => ("license", 3.0),
            FindingType::Eol => ("eol", 4.0),
            FindingType::AiReview | FindingType::Plugin | FindingType::Imported => continue,
        };
        *hours.entry(bucket).or_default() += count * each;
    }
    let of = |bucket: &str| hours.get(bucket).copied().unwrap_or(0.0);
    let total_hours = round(
        of("vulnerabilities") + of("secrets") + of("sast") + of("iac") + of("license") + of("eol"),
    );
    SecurityDebtReport {
        total_open_issues: total,
        critical_issues: critical,
        high_issues: high,
        medium_issues: medium,
        low_issues: low,
        total_estimated_hours: total_hours,
        total_estimated_person_days: round(total_hours / 8.0),
        vulnerabilities_debt_hours: round(of("vulnerabilities")),
        secrets_debt_hours: round(of("secrets")),
        sast_debt_hours: round(of("sast")),
        iac_debt_hours: round(of("iac")),
        license_debt_hours: round(of("license")),
        eol_debt_hours: round(of("eol")),
        top_high_impact_fixes: fixes,
    }
}

#[allow(clippy::cast_precision_loss)]
fn effort_of(weight: &PackageWeight) -> f64 {
    round(1.0 + weight.distinct_identifiers as f64 * 0.1)
}

/// What the upgrade buys over what it costs. Severe CVEs weigh more than their number.
#[allow(clippy::cast_precision_loss)]
fn leverage_of(weight: &PackageWeight) -> f64 {
    round(
        (weight.distinct_identifiers as f64 * 2.0
            + weight.critical as f64 * 3.0
            + weight.high as f64 * 1.5)
            / effort_of(weight),
    )
}

/// The packages worth upgrading first, at most `wanted`: highest leverage first, ties by name so two runs
/// agree. Only these are detailed — the part whose size follows the backlog.
#[must_use]
pub fn ranked(mut weights: Vec<PackageWeight>, wanted: u32) -> Vec<PackageWeight> {
    weights.retain(|w| w.distinct_identifiers > 0);
    weights.sort_by(|a, b| {
        leverage_of(b)
            .total_cmp(&leverage_of(a))
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    weights.truncate(usize::try_from(wanted).unwrap_or(usize::MAX));
    weights
}

/// The ranked packages' lines, their identifiers, fixes and targets in the order the rows came.
#[must_use]
pub fn fixes(
    ranked: &[PackageWeight],
    details: &[PackageDetail],
    names: &Names,
) -> Vec<HighImpactFix> {
    ranked
        .iter()
        .map(|weight| {
            let mut cves: Vec<String> = Vec::new();
            let mut targets: Vec<String> = Vec::new();
            let mut fixes: Vec<String> = Vec::new();
            for row in details
                .iter()
                .filter(|d| d.package_name == weight.package_name)
            {
                push_once(&mut cves, row.identifier.clone());
                for version in split(row.fix_versions.as_deref()) {
                    push_once(&mut fixes, version);
                }
                if let Some(target) = row.target
                    && names.0.contains_key(&target)
                {
                    push_once(&mut targets, names.of(target));
                }
            }
            HighImpactFix {
                package_name: weight.package_name.clone(),
                current_version: weight
                    .version
                    .clone()
                    .unwrap_or_else(|| "various".to_owned()),
                recommended_version: highest(&fixes),
                cve_count_resolved: weight.distinct_identifiers,
                critical_cve_count: weight.critical,
                high_cve_count: weight.high,
                estimated_hours: effort_of(weight),
                leverage_score: leverage_of(weight),
                affected_cves: cves,
                affected_target_names: targets,
            }
        })
        .collect()
}

fn push_once(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// `Versions.split`: a comma-separated list, each part trimmed, the empty ones dropped.
#[must_use]
pub fn split(list: Option<&str>) -> Vec<String> {
    list.map(|l| {
        l.split(',')
            .map(|p| vectispire_kernel::text::java_trim(p).to_owned())
            .filter(|p| !p.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// `Versions.highest`: the greatest of the non-blank candidates under [`compare_versions`].
#[must_use]
pub fn highest(candidates: &[String]) -> Option<String> {
    candidates
        .iter()
        .filter(|c| !vectispire_kernel::text::java_strip(c).is_empty())
        .map(|c| vectispire_kernel::text::java_trim(c).to_owned())
        .reduce(|best, next| {
            if compare_versions(&next, &best) == Ordering::Greater {
                next
            } else {
                best
            }
        })
}

/// `Versions.compare`: segment by segment on `.`, `_`, `-` and `+`, an absent segment being zero;
/// numbers compared as numbers, a number after a word (`2.0` after `2.rc`), words ignoring case.
#[must_use]
pub fn compare_versions(left: &str, right: &str) -> Ordering {
    let (l, r) = (segments(left), segments(right));
    (0..l.len().max(r.len()))
        .map(|i| {
            compare_part(
                l.get(i).copied().unwrap_or("0"),
                r.get(i).copied().unwrap_or("0"),
            )
        })
        .find(|o| *o != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}

/// `String.split("[._\\-+]")`, which drops the trailing empty segments.
fn segments(text: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = text.split(['.', '_', '-', '+']).collect();
    while parts.len() > 1 && parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    parts
}

fn compare_part(left: &str, right: &str) -> Ordering {
    let number = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    match (number(left), number(right)) {
        (true, true) => match (left.parse::<i64>(), right.parse::<i64>()) {
            (Ok(a), Ok(b)) => a.cmp(&b),
            _ => left.len().cmp(&right.len()).then_with(|| left.cmp(right)),
        },
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => left.to_lowercase().cmp(&right.to_lowercase()),
    }
}

// ------------------------------------------------------------------------------------ the coverage

/// One open family, as the store counts it: its type's wire name **as stored**, and how many of its
/// findings name a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFamily {
    pub kind: Option<String>,
    pub package_named: i64,
    pub unnamed: i64,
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

impl RemediationCoverage {
    /// `RemediationCoverage.of`: an unknown type becomes a gap of its own token, never a vulnerability
    /// the plan would claim to cover.
    #[must_use]
    pub fn of(families: &[OpenFamily]) -> Self {
        let (mut addressable, mut beyond) = (0, 0);
        let mut gaps = Vec::new();
        for family in families {
            let token = family.kind.as_deref().unwrap_or("null");
            let kind = FindingType::from_wire(token);
            if kind.is_some_and(on_request) {
                continue;
            }
            if kind == Some(FindingType::Vulnerability) {
                addressable += family.package_named;
                if family.unnamed > 0 {
                    beyond += family.unnamed;
                    gaps.push(RemediationGap {
                        family: UNPACKAGED.to_owned(),
                        findings: family.unnamed,
                    });
                }
                continue;
            }
            let all = family.package_named + family.unnamed;
            if all > 0 {
                beyond += all;
                gaps.push(RemediationGap {
                    family: token.to_owned(),
                    findings: all,
                });
            }
        }
        gaps.sort_by(|a, b| {
            b.findings
                .cmp(&a.findings)
                .then_with(|| a.family.cmp(&b.family))
        });
        Self {
            open_findings: addressable + beyond,
            addressable_by_upgrade: addressable,
            beyond_upgrades: beyond,
            gaps,
        }
    }
}

// -------------------------------------------------------------------------------- the distribution

/// One resolved issue of the window: its severity and its measured duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    pub severity: Severity,
    pub seconds: i64,
}

/// One severity's open backlog, aggregated by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open {
    pub severity: Severity,
    pub total: i64,
    pub overdue: i64,
    pub oldest_days: Option<i64>,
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

/// The nearest-rank percentile, in days: no duration invented between two real ones.
fn percentile(sorted: &[i64], percentile: u32) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let rank = ((f64::from(percentile) / 100.0) * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    #[allow(clippy::cast_precision_loss)]
    Some(round(sorted[index] as f64 / 86_400.0))
}

/// `RemediationDistribution.calculate`: per severity, in declaration order, the share resolved within its
/// deadline, the median and ninetieth percentile, and the open tail. Open items are **not** windowed: an
/// issue open for eight months is the point of the measurement.
#[must_use]
pub fn distribution(
    window: WindowDays,
    sla: &RemediationSla,
    resolved: &[Resolved],
    open: &[Open],
) -> RemediationDistribution {
    let rows = Severity::ALL
        .iter()
        .map(|severity| {
            let mut seconds: Vec<i64> = resolved
                .iter()
                .filter(|r| r.severity == *severity)
                .map(|r| r.seconds)
                .collect();
            seconds.sort_unstable();
            let deadline = sla.window_for(*severity).map_or(0, |d| d.whole_seconds());
            let late = i64::try_from(
                seconds
                    .iter()
                    .filter(|s| deadline > 0 && **s > deadline)
                    .count(),
            )
            .unwrap_or(i64::MAX);
            let within = i64::try_from(seconds.len()).unwrap_or(i64::MAX) - late;
            let backlog = open.iter().find(|o| o.severity == *severity);
            #[allow(clippy::cast_precision_loss)]
            let percentage = (deadline != 0 && !seconds.is_empty())
                .then(|| round(100.0 * within as f64 / seconds.len() as f64));
            BySeverity {
                severity: *severity,
                window_days: deadline / 86_400,
                within_sla: within,
                late,
                percentage_within_sla: percentage,
                median_days: percentile(&seconds, 50),
                ninetieth_days: percentile(&seconds, 90),
                open_overdue: backlog.map_or(0, |b| b.overdue),
                oldest_open_days: backlog.and_then(|b| b.oldest_days),
            }
        })
        .collect();
    let worst = open
        .iter()
        .filter_map(|o| o.oldest_days.map(|days| (days, o.severity)))
        .fold(None::<(i64, Severity)>, |worst, next| match worst {
            Some(w) if w.0 >= next.0 => Some(w),
            _ => Some(next),
        });
    RemediationDistribution {
        window_days: window.get(),
        by_severity: rows,
        oldest_open_days: worst.map(|w| w.0),
        oldest_open_severity: worst.map(|w| w.1),
    }
}

#[cfg(test)]
mod tests;
