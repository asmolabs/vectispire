//! The CI gate: which open issues fail a pipeline — Java's `PolicyGate`, `GatePolicy`,
//! `PolicyResolution` and `Observation`.
//!
//! **A caller can only tighten a policy, never relax it.** A pipeline asking for a looser
//! threshold than the stored one is answered with the stored one and told which relaxations were
//! ignored; otherwise every pipeline would be one query parameter away from green.

use crate::issue::{FindingType, GateParticipation, Severity, TriageStatus};
use crate::scan::ScanStatus;
use crate::text::java_trim;
use std::collections::BTreeMap;

/// What the gate applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatePolicy {
    /// `None`: the severity rule is off.
    pub fail_on_severity: Option<Severity>,
    pub fail_on_kev: bool,
    pub fixable_only: bool,
    pub include_triaged: bool,
    pub include_ai_review: bool,
    pub fail_on_uncovered_languages: bool,
    pub include_plugins: bool,
}

impl GatePolicy {
    /// The application's own policy when none is stored.
    pub const BUILT_IN: Self = Self {
        fail_on_severity: Some(Severity::High),
        fail_on_kev: true,
        fixable_only: false,
        include_triaged: false,
        include_ai_review: false,
        fail_on_uncovered_languages: false,
        include_plugins: false,
    };

    #[must_use]
    pub const fn flag(&self, flag: PolicyFlag) -> bool {
        match flag {
            PolicyFlag::FailOnKev => self.fail_on_kev,
            PolicyFlag::IncludeTriaged => self.include_triaged,
            PolicyFlag::IncludeAiReview => self.include_ai_review,
            PolicyFlag::IncludePlugins => self.include_plugins,
            PolicyFlag::FixableOnly => self.fixable_only,
            PolicyFlag::FailOnUncoveredLanguages => self.fail_on_uncovered_languages,
        }
    }

    #[must_use]
    pub const fn with(mut self, flag: PolicyFlag, value: bool) -> Self {
        match flag {
            PolicyFlag::FailOnKev => self.fail_on_kev = value,
            PolicyFlag::IncludeTriaged => self.include_triaged = value,
            PolicyFlag::IncludeAiReview => self.include_ai_review = value,
            PolicyFlag::IncludePlugins => self.include_plugins = value,
            PolicyFlag::FixableOnly => self.fixable_only = value,
            PolicyFlag::FailOnUncoveredLanguages => self.fail_on_uncovered_languages = value,
        }
        self
    }
}

wire_enum! {
    /// Declaration order is Java's: the order relaxations are reported in.
    pub enum PolicyFlag {
        FailOnKev => "fail_on_kev",
        IncludeTriaged => "include_triaged",
        IncludeAiReview => "include_ai_review",
        IncludePlugins => "include_plugins",
        FixableOnly => "fixable_only",
        FailOnUncoveredLanguages => "fail_on_uncovered_languages",
    }
}

impl PolicyFlag {
    /// The value that fails on more issues.
    #[must_use]
    pub const fn strict_value(self) -> bool {
        !matches!(self, Self::FixableOnly)
    }
}

/// A severity a caller sent, or did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeverityRequest {
    #[default]
    Unset,
    /// `"none"`: the severity rule off.
    Disabled,
    Threshold(Severity),
}

/// A severity the caller sent that names none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Unknown severity: \"{0}\".")]
pub struct UnknownSeverity(pub String);

impl SeverityRequest {
    /// `"none"` switches the rule off; an unreadable value is refused rather than read as
    /// `unknown`, which ranks below every real severity and would fail nothing.
    pub fn parse(value: &str) -> Result<Self, UnknownSeverity> {
        if java_trim(value).eq_ignore_ascii_case("none") {
            return Ok(Self::Disabled);
        }
        match Severity::lenient(Some(value)) {
            Severity::Unknown => Err(UnknownSeverity(value.chars().take(64).collect())),
            severity => Ok(Self::Threshold(severity)),
        }
    }
}

/// What a pipeline asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestedPolicy {
    pub fail_on_severity: SeverityRequest,
    pub flags: BTreeMap<PolicyFlag, bool>,
}

/// The policy applied, and the relaxations that were asked for and ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hardened {
    pub policy: GatePolicy,
    pub ignored_relaxations: Vec<&'static str>,
}

#[must_use]
pub fn harden(base: GatePolicy, requested: &RequestedPolicy) -> Hardened {
    let mut policy = base;
    let mut ignored = Vec::new();

    match requested.fail_on_severity {
        SeverityRequest::Unset => {}
        SeverityRequest::Disabled => {
            if base.fail_on_severity.is_some() {
                ignored.push("fail_on_severity");
            }
        }
        SeverityRequest::Threshold(wanted) => match base.fail_on_severity {
            None => policy.fail_on_severity = Some(wanted),
            Some(current) if wanted.is_stricter_threshold_than(current) => {
                policy.fail_on_severity = Some(wanted)
            }
            Some(current) if wanted != current => ignored.push("fail_on_severity"),
            Some(_) => {}
        },
    }

    for &flag in PolicyFlag::ALL {
        let Some(&wanted) = requested.flags.get(&flag) else {
            continue;
        };
        if wanted == policy.flag(flag) {
            continue;
        }
        if wanted == flag.strict_value() {
            policy = policy.with(flag, wanted);
        } else {
            ignored.push(flag.wire_name());
        }
    }
    Hardened {
        policy,
        ignored_relaxations: ignored,
    }
}

/// Where the base policy came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySource {
    Target,
    Global,
    BuiltIn,
}

impl PolicySource {
    /// `TARGET`, `GLOBAL`, `BUILT_IN` — the stored spelling.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Target => "TARGET",
            Self::Global => "GLOBAL",
            Self::BuiltIn => "BUILT_IN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredPolicy {
    pub policy: GatePolicy,
    pub version: i32,
}

/// Whether the target's own policy may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyScope {
    Target,
    Global,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPolicy {
    pub policy: GatePolicy,
    pub source: PolicySource,
    pub version: Option<i32>,
    pub ignored_relaxations: Vec<&'static str>,
}

impl ResolvedPolicy {
    #[must_use]
    pub fn describe_source(&self) -> String {
        let version = self
            .version
            .map_or_else(|| "?".to_owned(), |v| v.to_string());
        match self.source {
            PolicySource::BuiltIn => "the application's default policy".to_owned(),
            PolicySource::Target => format!("the target's policy v{version}"),
            PolicySource::Global => format!("the global policy v{version}"),
        }
    }
}

/// The target's policy when the scope allows and one exists, else the global one, else the
/// built-in one — then hardened by the request.
#[must_use]
pub fn resolve(
    for_target: Option<StoredPolicy>,
    global: Option<StoredPolicy>,
    requested: &RequestedPolicy,
    scope: PolicyScope,
) -> ResolvedPolicy {
    let (stored, source) = match (scope, for_target, global) {
        (PolicyScope::Target, Some(target), _) => (Some(target), PolicySource::Target),
        (_, _, Some(global)) => (Some(global), PolicySource::Global),
        _ => (None, PolicySource::BuiltIn),
    };
    let hardened = harden(stored.map_or(GatePolicy::BUILT_IN, |s| s.policy), requested);
    ResolvedPolicy {
        policy: hardened.policy,
        source,
        version: stored.map(|s| s.version),
        ignored_relaxations: hardened.ignored_relaxations,
    }
}

/// Whether the target's backlog is an observation of its code at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Ok,
    NeverScanned,
    LastScanFailed,
    InProgress,
}

impl Observation {
    #[must_use]
    pub fn of(latest: Option<ScanStatus>) -> Self {
        match latest {
            None => Self::NeverScanned,
            Some(status) if status.is_in_flight() => Self::InProgress,
            Some(ScanStatus::Failed) => Self::LastScanFailed,
            Some(_) => Self::Ok,
        }
    }

    #[must_use]
    pub const fn examined(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// An empty backlog is not a clean one when nothing looked.
    #[must_use]
    pub const fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Ok => None,
            Self::NeverScanned => Some(
                "no scan of this target has completed — it was never examined, and an empty backlog is not a clean one",
            ),
            Self::LastScanFailed => Some(
                "the last scan of this target failed — its backlog is not an observation of the code as it is",
            ),
            Self::InProgress => Some("no scan of this target has finished yet"),
        }
    }
}

/// An issue as the gate reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateIssue {
    pub id: i64,
    pub open: bool,
    /// `None` for a type this version does not know; such an issue counts.
    pub kind: Option<FindingType>,
    pub severity: Severity,
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub fix_versions: Option<String>,
    pub kev: bool,
    pub triage: Option<TriageStatus>,
}

impl GateIssue {
    fn has_published_fix(&self) -> bool {
        crate::text::non_blank(self.fix_versions.as_deref()).is_some()
    }
}

wire_enum! {
    pub enum GateRule {
        Kev => "KEV",
        Severity => "SEVERITY",
        Coverage => "COVERAGE",
        Observation => "OBSERVATION",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub rule: GateRule,
    pub issue_id: Option<i64>,
    pub identifier: Option<String>,
    pub severity: Option<Severity>,
    pub package_name: Option<String>,
    pub fix_versions: Option<String>,
    pub reason: String,
}

impl Violation {
    fn general(rule: GateRule, reason: String) -> Self {
        Self {
            rule,
            issue_id: None,
            identifier: None,
            severity: None,
            package_name: None,
            fix_versions: None,
            reason,
        }
    }

    fn of(issue: &GateIssue, rule: GateRule, reason: String) -> Self {
        Self {
            rule,
            issue_id: Some(issue.id),
            identifier: issue.identifier.clone(),
            severity: Some(issue.severity),
            package_name: issue.package_name.clone(),
            fix_versions: issue.fix_versions.clone(),
            reason,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateVerdict {
    pub passed: bool,
    pub violations: Vec<Violation>,
    pub evaluated: usize,
    pub counts_by_severity: BTreeMap<Severity, u64>,
}

/// The ecosystems no installed rule reads; empty when coverage does not apply.
pub type UncoveredEcosystems<'a> = &'a [String];

/// Evaluates the policy over the issues.
///
/// `examination` is `None` when the verdict is not about one target's latest scan; otherwise a
/// target never examined, or whose last scan failed, fails — an empty backlog is not a clean one.
#[must_use]
pub fn evaluate(
    issues: &[GateIssue],
    policy: &GatePolicy,
    uncovered: UncoveredEcosystems<'_>,
    examination: Option<Observation>,
) -> GateVerdict {
    let considered: Vec<&GateIssue> = issues
        .iter()
        .filter(|issue| is_considered(issue, policy))
        .collect();

    let mut counts_by_severity = BTreeMap::new();
    for issue in &considered {
        *counts_by_severity.entry(issue.severity).or_insert(0) += 1;
    }

    let mut violations = Vec::new();
    if let Some(reason) = examination.and_then(Observation::refusal) {
        violations.push(Violation::general(GateRule::Observation, reason.to_owned()));
    }
    for issue in &considered {
        if policy.fail_on_kev && issue.kev {
            violations.push(Violation::of(
                issue,
                GateRule::Kev,
                "actively exploited vulnerability (CISA KEV catalog)".to_owned(),
            ));
            continue;
        }
        if let Some(threshold) = policy.fail_on_severity
            && issue.severity.is_at_least(threshold)
        {
            violations.push(Violation::of(
                issue,
                GateRule::Severity,
                format!("severity {} >= threshold {}", issue.severity, threshold),
            ));
        }
    }
    if policy.fail_on_uncovered_languages && !uncovered.is_empty() {
        violations.push(Violation::general(
            GateRule::Coverage,
            format!(
                "no installed rule covers {} — this target's code was not examined",
                uncovered.join(", ")
            ),
        ));
    }

    GateVerdict {
        passed: violations.is_empty(),
        violations,
        evaluated: considered.len(),
        counts_by_severity,
    }
}

fn is_considered(issue: &GateIssue, policy: &GatePolicy) -> bool {
    if !issue.open {
        return false;
    }
    if let Some(kind) = issue.kind {
        let counts = match kind.gate_participation() {
            GateParticipation::Never => false,
            GateParticipation::Always => true,
            GateParticipation::OnRequest => match kind {
                FindingType::AiReview => policy.include_ai_review,
                FindingType::Plugin | FindingType::Imported => policy.include_plugins,
                _ => false,
            },
        };
        if !counts {
            return false;
        }
    }
    if !policy.include_triaged && issue.triage.is_some_and(TriageStatus::is_settled) {
        return false;
    }
    !policy.fixable_only || issue.has_published_fix()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(id: i64, severity: Severity) -> GateIssue {
        GateIssue {
            id,
            open: true,
            kind: Some(FindingType::Vulnerability),
            severity,
            identifier: Some(format!("CVE-{id}")),
            package_name: None,
            fix_versions: None,
            kev: false,
            triage: None,
        }
    }

    #[test]
    fn a_caller_tightens_but_never_relaxes() {
        let mut requested = RequestedPolicy {
            fail_on_severity: SeverityRequest::Threshold(Severity::Critical),
            ..Default::default()
        };
        requested.flags.insert(PolicyFlag::FailOnKev, false);
        requested.flags.insert(PolicyFlag::IncludeTriaged, true);
        let hardened = harden(GatePolicy::BUILT_IN, &requested);
        assert_eq!(hardened.policy.fail_on_severity, Some(Severity::High));
        assert!(hardened.policy.fail_on_kev);
        assert!(hardened.policy.include_triaged);
        assert_eq!(
            hardened.ignored_relaxations,
            vec!["fail_on_severity", "fail_on_kev"]
        );

        let stricter = RequestedPolicy {
            fail_on_severity: SeverityRequest::Threshold(Severity::Low),
            ..Default::default()
        };
        assert_eq!(
            harden(GatePolicy::BUILT_IN, &stricter)
                .policy
                .fail_on_severity,
            Some(Severity::Low)
        );
        let disabled = RequestedPolicy {
            fail_on_severity: SeverityRequest::Disabled,
            ..Default::default()
        };
        assert_eq!(
            harden(GatePolicy::BUILT_IN, &disabled).ignored_relaxations,
            vec!["fail_on_severity"]
        );
    }

    #[test]
    fn kev_wins_over_severity_and_settled_triage_is_out() {
        let mut kev = issue(1, Severity::Critical);
        kev.kev = true;
        let mut settled = issue(2, Severity::Critical);
        settled.triage = Some(TriageStatus::NotAffected);
        let quality = GateIssue {
            kind: Some(FindingType::Quality),
            ..issue(3, Severity::Critical)
        };
        let verdict = evaluate(
            &[kev, settled, quality, issue(4, Severity::Low)],
            &GatePolicy::BUILT_IN,
            &[],
            None,
        );
        assert!(!verdict.passed);
        assert_eq!(verdict.evaluated, 2);
        assert_eq!(verdict.violations.len(), 1);
        assert_eq!(verdict.violations[0].rule, GateRule::Kev);
    }

    #[test]
    fn an_unexamined_target_fails_on_an_empty_backlog() {
        let verdict = evaluate(&[], &GatePolicy::BUILT_IN, &[], Some(Observation::of(None)));
        assert!(!verdict.passed);
        assert_eq!(verdict.violations[0].rule, GateRule::Observation);
        assert!(
            evaluate(
                &[],
                &GatePolicy::BUILT_IN,
                &[],
                Some(Observation::of(Some(ScanStatus::Completed)))
            )
            .passed
        );
    }

    #[test]
    fn severity_requests_refuse_the_unreadable() {
        assert_eq!(
            SeverityRequest::parse(" NONE "),
            Ok(SeverityRequest::Disabled)
        );
        assert_eq!(
            SeverityRequest::parse("Medium"),
            Ok(SeverityRequest::Threshold(Severity::Medium))
        );
        assert!(SeverityRequest::parse("unknown").is_err());
        assert!(SeverityRequest::parse("severe").is_err());
    }

    #[test]
    fn resolution_prefers_the_target_then_global_then_built_in() {
        let target = StoredPolicy {
            policy: GatePolicy {
                fail_on_severity: None,
                ..GatePolicy::BUILT_IN
            },
            version: 3,
        };
        let global = StoredPolicy {
            policy: GatePolicy::BUILT_IN,
            version: 7,
        };
        let none = RequestedPolicy::default();
        assert_eq!(
            resolve(Some(target), Some(global), &none, PolicyScope::Target).describe_source(),
            "the target's policy v3"
        );
        assert_eq!(
            resolve(Some(target), Some(global), &none, PolicyScope::Global).describe_source(),
            "the global policy v7"
        );
        assert_eq!(
            resolve(None, None, &none, PolicyScope::Target).source,
            PolicySource::BuiltIn
        );
    }
}
