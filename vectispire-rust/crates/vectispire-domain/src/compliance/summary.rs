//! The compliance summary — vectispire-core's `ComplianceService.getSummary` over already-read rows,
//! and the security overview it rests on (`SecurityOverview.build`): where each target stands, judged
//! by the gate's own `evaluate` under the policy the gate endpoint resolves.
//!
//! **An external contract** (`GET /api/v1/compliance/summary`, `GET /api/v1/compliance/frameworks/…`):
//! the shape, the counts and their quirks are Java's — a targeted summary keeps the estate's freshness
//! count, the fleet figures count a severity spelt exactly while the per-target table reads it
//! leniently, as the two Java queries do.

use super::engine::{self, ComplianceEvaluation, Platform, PostureInput, Status};
use super::framework::Framework;
use super::mttr::{self, MttrResult, ResolvedIssue};
use crate::gate::{
    self, GateIssue, Observation, PolicyScope, PolicyVersion, RequestedPolicy, ResolveFor,
};
use crate::issue::{FindingType, Severity};
use crate::rule_set::{ActiveSet, InvalidRuleSet, installed, uncovered_by_target};
use crate::scan::ScanStatus;
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::{is_java_whitespace, java_equals_ignore_case, java_trim};

/// A scan as the overview reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatestScan {
    pub id: i64,
    pub status: ScanStatus,
    pub created_at: Instant,
}

/// Everything the overview needs, already read — Java's `SecurityOverview.Input`.
#[derive(Debug, Default)]
pub struct OverviewInput {
    /// The visible targets, repositories then images, with their names.
    pub targets: Vec<(ScanTarget, String)>,
    pub policies: Vec<PolicyVersion>,
    pub open_issues: HashMap<ScanTarget, Vec<GateIssue>>,
    /// Each target's newest scan, whatever its status.
    pub latest_scans: HashMap<ScanTarget, LatestScan>,
    /// Each target's newest scan no longer in flight — what the verdict rests on.
    pub latest_finished: HashMap<ScanTarget, LatestScan>,
    /// The active rule set, for the coverage rule: what reads each target's ecosystems.
    pub active_rules: Option<ActiveSet>,
    /// Every package type of the estate's inventory with its target — the coverage rule's other half.
    pub purl_types: Vec<(ScanTarget, String)>,
}

/// Where one target stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetPosture {
    pub target: ScanTarget,
    pub name: String,
    /// What the newest scan says, running or not.
    pub observation: Observation,
    pub last_scan: Option<LatestScan>,
    /// The gate's verdict on the newest finished scan's backlog — the one `POST /gate` answers.
    pub verdict: gate::GateVerdict,
    /// The policy it was judged under.
    pub policy: gate::ResolvedPolicy,
    /// `verdict.passed`.
    pub passed: bool,
}

impl TargetPosture {
    /// The newest scan is a finished, successful one.
    #[must_use]
    pub const fn observed(&self) -> bool {
        self.observation.examined()
    }

    /// `PASSED`, `FAILED`, `SCANNING` or `NEVER_SCANNED`, as the matrix shows it.
    #[must_use]
    pub const fn gate_status(&self) -> &'static str {
        match self.observation {
            Observation::InProgress => "SCANNING",
            Observation::NeverScanned => "NEVER_SCANNED",
            Observation::LastScanFailed => "FAILED",
            Observation::Ok if self.passed => "PASSED",
            Observation::Ok => "FAILED",
        }
    }
}

/// `SecurityOverview.build`: each target judged under the policy `PolicyResolution.resolve` gives it,
/// with no request, over its open issues, its newest finished scan and the ecosystems of its inventory no
/// installed rule covers (`RuleCoverageService.uncoveredEcosystemsByTarget`).
///
/// # Errors
/// The active rule set's stored rules do not read back — Java's `InvalidRuleSetException`, asked of every
/// overview whatever the policies, as `GateService.overview` reads the coverage for all of them.
pub fn overview(input: &OverviewInput) -> Result<Vec<TargetPosture>, InvalidRuleSet> {
    let uncovered =
        uncovered_by_target(&installed(input.active_rules.as_ref())?, &input.purl_types);
    let stored = |scope: PolicyScope| {
        input
            .policies
            .iter()
            .find(|version| version.scope == scope)
            .map(|version| version.stored)
    };
    let global = stored(PolicyScope::Global);
    Ok(input
        .targets
        .iter()
        .map(|(target, name)| {
            let resolved = gate::resolve(
                stored(PolicyScope::Target(*target)),
                global,
                &RequestedPolicy::default(),
                ResolveFor::Target,
            );
            let last_scan = input.latest_scans.get(target).copied();
            let examination =
                Observation::of(input.latest_finished.get(target).map(|scan| scan.status));
            let verdict = gate::evaluate(
                input.open_issues.get(target).map_or(&[][..], Vec::as_slice),
                &resolved.policy,
                uncovered.get(target).map_or(&[][..], Vec::as_slice),
                Some(examination),
            );
            TargetPosture {
                target: *target,
                name: name.clone(),
                observation: Observation::of(last_scan.map(|scan| scan.status)),
                last_scan,
                passed: verdict.passed,
                verdict,
                policy: resolved,
            }
        })
        .collect())
}

/// Open, unsettled issues counted by where they are and what they are — one row of
/// `IssueCatalog.countOpenGroupedByTarget`, the two target columns as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenGroup {
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub severity: Option<String>,
    pub kind: Option<String>,
    pub kev: bool,
    pub count: i64,
}

/// Open, unsettled issues past their window, counted by the two target columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverdueGroup {
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub count: i64,
}

/// A resolved issue and the two target columns it was filed under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRow {
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub issue: ResolvedIssue,
}

/// The target a row is attributed to: its repository, else its image — `targetKey`.
fn attributed(repository: Option<i64>, container: Option<i64>) -> Option<ScanTarget> {
    repository
        .map(|id| ScanTarget::Repository(RepositoryId(id)))
        .or_else(|| container.map(|id| ScanTarget::Container(ContainerId(id))))
}

/// What the summary is about, read from its `targetId` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryScope {
    Estate,
    Target(ScanTarget),
}

/// `ComplianceService.namedTarget`: the target a `targetId` names as it was written, or `None` when it asks
/// for the estate — absent, blank, `ALL`, or the `null` / `undefined` a client's template writes for
/// nothing. One reading for the summary and for the audit sentence of its export, which once named a
/// target called "ALL" while rendering the estate.
#[must_use]
pub fn named_target(target_id: Option<&str>) -> Option<&str> {
    target_id.filter(|value| {
        !value.chars().all(is_java_whitespace)
            && !["ALL", "null", "undefined"]
                .iter()
                .any(|word| java_equals_ignore_case(value, word))
    })
}

/// A `targetId` that names neither kind of target, or no number after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("A target is written repository:<id> or container:<id>.")]
pub struct MalformedTarget;

impl SummaryScope {
    /// `ComplianceService.namedTarget` then `getSummaryForTarget`'s reading: absent, blank, `ALL`, or the
    /// `null` / `undefined` a client's template writes for nothing, is the estate; `repo:`,
    /// `repository:` or `container:` and a number is a target. The number is `Long.parseLong` of what
    /// follows the first colon, `String.trim`med — an optional sign and ASCII digits (Java also reads
    /// other scripts' digits; `ARCHITECTURE.md`).
    ///
    /// # Errors
    /// Any other value.
    pub fn parse(target_id: Option<&str>) -> Result<Self, MalformedTarget> {
        let Some(value) = named_target(target_id) else {
            return Ok(Self::Estate);
        };
        let repository = value.starts_with("repo:") || value.starts_with("repository:");
        if !repository && !value.starts_with("container:") {
            return Err(MalformedTarget);
        }
        let number = value.split_once(':').map_or("", |(_, rest)| rest);
        let number = java_trim(number);
        let digits = number.strip_prefix(['+', '-']).unwrap_or(number);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MalformedTarget);
        }
        let id: i64 = number.parse().map_err(|_| MalformedTarget)?;
        Ok(Self::Target(if repository {
            ScanTarget::Repository(RepositoryId(id))
        } else {
            ScanTarget::Container(ContainerId(id))
        }))
    }
}

/// Everything the summary is computed from, already read and narrowed to the caller's visibility.
#[derive(Debug, Clone)]
pub struct Estate {
    pub postures: Vec<TargetPosture>,
    pub open: Vec<OpenGroup>,
    pub overdue: Vec<OverdueGroup>,
    pub resolved: Vec<ResolvedRow>,
    pub with_inventory: BTreeSet<ScanTarget>,
    /// `compliance_freshness_days`, at least zero; zero disables the cap.
    pub freshness_days: i32,
    pub audit_chain_valid: bool,
    pub platform: Platform,
    pub now: Instant,
}

/// One target's row of the matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetCompliance {
    pub target_id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub gate_status: String,
    pub open_issues_count: i64,
    pub overdue_count: i64,
    pub overall_score: i32,
    /// Computed, never read back from a column: the enum outright.
    pub overall_status: Status,
    /// The measured frameworks only: one with no data is left out (the screen shows a dash).
    pub framework_scores: BTreeMap<Framework, i32>,
}

/// Java's `ComplianceSummary`, field for field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ComplianceSummary {
    pub evaluations: Vec<ComplianceEvaluation>,
    pub mttr: MttrResult,
    pub overdue_count: i64,
    /// Always zero: Java computes nothing for it.
    pub due_soon_count: i64,
    pub total_monitored_targets: i32,
    pub passing_gate_targets: i32,
    pub observed_targets: i32,
    pub fresh_targets: i32,
    pub targets: Vec<TargetCompliance>,
}

/// The open counts the engine reads, for one target or the fleet.
#[derive(Debug, Clone, Copy, Default)]
struct Counts {
    critical: i64,
    high: i64,
    medium: i64,
    low: i64,
    kev: i64,
    secrets: i64,
    sast: i64,
    iac: i64,
}

/// How a severity column is compared: exactly, as the fleet's `severity = ?` filter does, or as
/// `Severity.of` reads it, as the per-target table does.
#[derive(Debug, Clone, Copy)]
enum SeverityReading {
    Exact,
    Lenient,
}

impl Counts {
    fn of<'a>(groups: impl Iterator<Item = &'a OpenGroup>, reading: SeverityReading) -> Self {
        let mut counts = Self::default();
        for group in groups {
            let n = group.count;
            let severity = match reading {
                SeverityReading::Exact => group.severity.as_deref().and_then(Severity::from_wire),
                SeverityReading::Lenient => Some(Severity::lenient(group.severity.as_deref())),
            };
            match severity {
                Some(Severity::Critical) => counts.critical += n,
                Some(Severity::High) => counts.high += n,
                Some(Severity::Medium) => counts.medium += n,
                Some(Severity::Low) => counts.low += n,
                _ => {}
            }
            if group.kev {
                counts.kev += n;
            }
            // `QUALITY`, not `SAST`: what the summary has always counted as secure coding.
            match group.kind.as_deref().and_then(FindingType::from_wire) {
                Some(FindingType::Secret) => counts.secrets += n,
                Some(FindingType::Quality) => counts.sast += n,
                Some(FindingType::Iac) => counts.iac += n,
                _ => {}
            }
        }
        counts
    }

    const fn total(self) -> i64 {
        self.critical + self.high + self.medium + self.low
    }
}

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

impl Estate {
    /// A target's newest scan is recent enough to count — or anything, when the cap is disabled.
    fn fresh(&self, posture: &TargetPosture) -> bool {
        if self.freshness_days == 0 {
            return true;
        }
        let cutoff = self.now - Duration::days(i64::from(self.freshness_days));
        posture
            .last_scan
            .is_some_and(|scan| scan.created_at >= cutoff)
    }

    fn fresh_count(&self) -> i32 {
        if self.freshness_days == 0 {
            return count(self.postures.len());
        }
        count(self.postures.iter().filter(|p| self.fresh(p)).count())
    }

    fn input(&self, figures: Figures, counts: Counts, overdue: i64) -> PostureInput {
        PostureInput {
            total_targets: figures.total,
            scanned_targets: figures.observed,
            freshly_scanned_targets: figures.fresh,
            freshness_window_days: self.freshness_days,
            gate_passing_targets: figures.passing,
            critical_issues: counts.critical,
            high_issues: counts.high,
            medium_issues: counts.medium,
            low_issues: counts.low,
            kev_issues: counts.kev,
            overdue_issues: overdue,
            secret_issues: counts.secrets,
            sast_issues: counts.sast,
            iac_issues: counts.iac,
            targets_with_sbom: figures.with_sbom,
            audit_chain_valid: self.audit_chain_valid,
        }
    }

    /// The per-target matrix, every visible target, whatever the scope.
    fn matrix(&self) -> Vec<TargetCompliance> {
        let mut open: HashMap<ScanTarget, Vec<&OpenGroup>> = HashMap::new();
        for group in &self.open {
            if let Some(target) = attributed(group.repository, group.container) {
                open.entry(target).or_default().push(group);
            }
        }
        let mut overdue: HashMap<ScanTarget, i64> = HashMap::new();
        for group in &self.overdue {
            if let Some(target) = attributed(group.repository, group.container) {
                *overdue.entry(target).or_default() += group.count;
            }
        }
        self.postures
            .iter()
            .map(|posture| {
                let counts = Counts::of(
                    open.get(&posture.target).into_iter().flatten().copied(),
                    SeverityReading::Lenient,
                );
                let late = overdue.get(&posture.target).copied().unwrap_or(0);
                let observed = posture.observed();
                let figures = Figures {
                    total: 1,
                    observed: i32::from(observed),
                    fresh: i32::from(self.fresh(posture)),
                    passing: i32::from(observed && posture.passed),
                    with_sbom: i32::from(self.with_inventory.contains(&posture.target)),
                };
                let evaluations =
                    engine::evaluate_all(&self.input(figures, counts, late), &self.platform);
                let (framework_scores, overall_score, overall_status) = target_scores(&evaluations);
                let (key, kind) = match posture.target {
                    ScanTarget::Repository(id) => (format!("repo:{}", id.0), "REPOSITORY"),
                    ScanTarget::Container(id) => (format!("container:{}", id.0), "CONTAINER"),
                };
                TargetCompliance {
                    target_id: key,
                    name: posture.name.clone(),
                    kind: kind.to_owned(),
                    gate_status: posture.gate_status().to_owned(),
                    open_issues_count: counts.total(),
                    overdue_count: late,
                    overall_score,
                    overall_status,
                    framework_scores,
                }
            })
            .collect()
    }

    /// The summary of the scope.
    #[must_use]
    pub fn summary(&self, scope: SummaryScope) -> ComplianceSummary {
        let fresh = self.fresh_count();
        let targets = self.matrix();
        match scope {
            SummaryScope::Estate => {
                let observed = count(self.postures.iter().filter(|p| p.observed()).count());
                let passing = count(
                    self.postures
                        .iter()
                        .filter(|p| p.observed() && p.passed)
                        .count(),
                );
                let with_sbom = count(
                    self.postures
                        .iter()
                        .filter(|p| self.with_inventory.contains(&p.target))
                        .count(),
                );
                let total = count(self.postures.len());
                let overdue: i64 = self.overdue.iter().map(|g| g.count).sum();
                let counts = Counts::of(self.open.iter(), SeverityReading::Exact);
                let figures = Figures {
                    total,
                    observed,
                    fresh,
                    passing,
                    with_sbom,
                };
                let resolved: Vec<ResolvedIssue> = self.resolved.iter().map(|r| r.issue).collect();
                ComplianceSummary {
                    evaluations: engine::evaluate_all(
                        &self.input(figures, counts, overdue),
                        &self.platform,
                    ),
                    mttr: mttr::calculate(&resolved),
                    overdue_count: overdue,
                    due_soon_count: 0,
                    total_monitored_targets: total,
                    passing_gate_targets: passing,
                    observed_targets: observed,
                    fresh_targets: fresh,
                    targets,
                }
            }
            SummaryScope::Target(only) => {
                // The target's own rows, as Java's `repoId = ?` or `containerId = ?` filter reads them —
                // an image's by its column alone.
                let names = |repository: Option<i64>, container: Option<i64>| match only {
                    ScanTarget::Repository(id) => repository == Some(id.0),
                    ScanTarget::Container(id) => container == Some(id.0),
                };
                let posture = self.postures.iter().find(|p| p.target == only);
                let observed = posture.is_some_and(TargetPosture::observed);
                let passing = i32::from(posture.is_some_and(|p| p.observed() && p.passed));
                let counts = Counts::of(
                    self.open
                        .iter()
                        .filter(|g| names(g.repository, g.container)),
                    SeverityReading::Exact,
                );
                let overdue: i64 = self
                    .overdue
                    .iter()
                    .filter(|g| names(g.repository, g.container))
                    .map(|g| g.count)
                    .sum();
                // The estate's freshness count, as Java hands it — a quirk the contract keeps.
                let figures = Figures {
                    total: 1,
                    observed: i32::from(observed),
                    fresh,
                    passing,
                    with_sbom: i32::from(self.with_inventory.contains(&only)),
                };
                let resolved: Vec<ResolvedIssue> = self
                    .resolved
                    .iter()
                    .filter(|r| names(r.repository, r.container))
                    .map(|r| r.issue)
                    .collect();
                ComplianceSummary {
                    evaluations: engine::evaluate_all(
                        &self.input(figures, counts, overdue),
                        &self.platform,
                    ),
                    mttr: mttr::calculate(&resolved),
                    overdue_count: overdue,
                    due_soon_count: 0,
                    total_monitored_targets: 1,
                    passing_gate_targets: passing,
                    observed_targets: i32::from(observed),
                    fresh_targets: fresh,
                    targets,
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Figures {
    total: i32,
    observed: i32,
    fresh: i32,
    passing: i32,
    with_sbom: i32,
}

/// `ComplianceService.TargetScores.of`: the measured frameworks' scores, their average rounded by
/// `Math.round(double)`, and `COMPLIANT` at 100, `PARTIAL` from 70, else `NON_COMPLIANT` — `NO_DATA`
/// with an average of zero when none was measured.
#[must_use]
pub fn target_scores(
    evaluations: &[ComplianceEvaluation],
) -> (BTreeMap<Framework, i32>, i32, Status) {
    let scores: BTreeMap<Framework, i32> = evaluations
        .iter()
        .filter(|e| e.overall_status.measured())
        .map(|e| (e.framework, e.score_percentage))
        .collect();
    if scores.is_empty() {
        return (scores, 0, Status::NoData);
    }
    let sum: i64 = scores.values().map(|&s| i64::from(s)).sum();
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    let average = (sum as f64 / scores.len() as f64 + 0.5).floor() as i32;
    let status = if average == 100 {
        Status::Compliant
    } else if average >= 70 {
        Status::Partial
    } else {
        Status::NonCompliant
    };
    (scores, average, status)
}
