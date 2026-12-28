//! The CI gate: which open issues fail a pipeline — Java's `PolicyGate`, `GatePolicy`,
//! `PolicyResolution` and `Observation`.
//!
//! **A caller can only tighten a policy, never relax it.** A pipeline asking for a looser
//! threshold than the stored one is answered with the stored one and told which relaxations were
//! ignored; otherwise every pipeline would be one query parameter away from green.

use crate::issue::FindingTypeExt;
use crate::issue::{FindingType, GateParticipation, Severity, TriageStatus};
use std::collections::BTreeMap;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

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

/// Whether the target's own policy may be used, or the global one only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveFor {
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
    resolve_for: ResolveFor,
) -> ResolvedPolicy {
    let (stored, source) = match (resolve_for, for_target, global) {
        (ResolveFor::Target, Some(target), _) => (Some(target), PolicySource::Target),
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

pub use vectispire_contracts::gate::Observation;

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
        vectispire_kernel::text::non_blank(self.fix_versions.as_deref()).is_some()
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

// ---- where a policy is stored, and how the API spells it ------------------------------------

use crate::api::{
    AppliedPolicy, GatePolicyView, GateRequest, GateResponse, PolicyKind, PolicyRequest,
    ViolationView,
};
use crate::target::ScanTarget;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// What a stored policy applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyScope {
    Global,
    Target(ScanTarget),
}

impl PolicyScope {
    /// The `target_kind` column: `global`, `repository` or `container`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Target(target) => target.kind().wire_name(),
        }
    }

    /// The kind the policies screen lists it under.
    #[must_use]
    pub const fn policy_kind(self) -> PolicyKind {
        match self {
            Self::Global => PolicyKind::Global,
            Self::Target(ScanTarget::Repository(_)) => PolicyKind::Repository,
            Self::Target(ScanTarget::Container(_)) => PolicyKind::Container,
        }
    }

    /// The `target_id` column: 0 for the global policy.
    #[must_use]
    pub const fn id(self) -> i64 {
        match self {
            Self::Global => 0,
            Self::Target(target) => target.id(),
        }
    }
}

/// A stored, active version of a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyVersion {
    pub scope: PolicyScope,
    pub stored: StoredPolicy,
    pub note: Option<String>,
    pub created_by: Option<String>,
    pub created_at: Instant,
}

impl GatePolicy {
    /// What the policy does, as the audit log records it — Java's `describe`.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = vec![format!(
            "fail on {}",
            self.fail_on_severity
                .map_or("no severity", Severity::wire_name)
        )];
        for (on, text) in [
            (self.fail_on_kev, "fail on actively exploited"),
            (self.fixable_only, "fixable only"),
            (self.include_triaged, "triaged findings counted"),
            (self.include_ai_review, "model review counted"),
            (
                self.fail_on_uncovered_languages,
                "fail when no rule covers the target",
            ),
            (self.include_plugins, "plugin and imported findings counted"),
        ] {
            if on {
                parts.push(text.to_owned());
            }
        }
        parts.join(", ")
    }

    fn view(&self, kind: PolicyKind, version: i32) -> GatePolicyView {
        GatePolicyView {
            kind,
            target_id: None,
            target_name: None,
            version,
            fail_on_severity: self.fail_on_severity.map(|s| s.wire_name().to_owned()),
            fail_on_kev: self.fail_on_kev,
            fixable_only: self.fixable_only,
            include_triaged: self.include_triaged,
            include_ai_review: self.include_ai_review,
            fail_on_uncovered_languages: self.fail_on_uncovered_languages,
            include_plugins: self.include_plugins,
            note: None,
            created_by: None,
            created_at: None,
        }
    }
}

/// What this module adds to [`GatePolicyView`], which `vectispire_contracts` defines: methods that read the domain.
pub trait GatePolicyViewGateExt: Sized {
    /// The application's own policy, shown beside the stored ones.
    #[must_use]
    fn built_in() -> Self;
}

impl GatePolicyViewGateExt for GatePolicyView {
    fn built_in() -> Self {
        GatePolicy::BUILT_IN.view(PolicyKind::BuiltIn, 0)
    }
}

impl PolicyVersion {
    /// The version as the policies screen lists it; `target_name` is the target's display name.
    #[must_use]
    pub fn view(&self, target_name: Option<String>) -> GatePolicyView {
        GatePolicyView {
            target_id: (self.scope != PolicyScope::Global).then(|| self.scope.id()),
            target_name: target_name.filter(|_| self.scope != PolicyScope::Global),
            note: self.note.clone(),
            created_by: self.created_by.clone(),
            created_at: Some(self.created_at),
            ..self
                .stored
                .policy
                .view(self.scope.policy_kind(), self.stored.version)
        }
    }
}

/// Why a stored policy was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyRequestError {
    #[error("\"failOnSeverity\" is required — a severity, or \"none\" to switch the rule off.")]
    SeverityRequired,
    #[error(transparent)]
    Severity(#[from] UnknownSeverity),
    #[error("\"{0}\" is required.")]
    Required(&'static str),
}

/// A stored policy states every rule: `fail_on_severity` and the four historical flags are
/// required, the two later ones default to off — Java's `GatePolicyFields.asReplacement`.
impl TryFrom<&PolicyRequest> for GatePolicy {
    type Error = PolicyRequestError;

    fn try_from(body: &PolicyRequest) -> Result<Self, Self::Error> {
        let severity = body
            .fail_on_severity
            .as_deref()
            .filter(|s| !vectispire_kernel::text::java_strip(s).is_empty())
            .ok_or(PolicyRequestError::SeverityRequired)?;
        let required =
            |value: Option<bool>, field| value.ok_or(PolicyRequestError::Required(field));
        Ok(Self {
            fail_on_severity: match SeverityRequest::parse(severity)? {
                SeverityRequest::Threshold(severity) => Some(severity),
                SeverityRequest::Disabled | SeverityRequest::Unset => None,
            },
            fail_on_kev: required(body.fail_on_kev, "failOnKev")?,
            fixable_only: required(body.fixable_only, "fixableOnly")?,
            include_triaged: required(body.include_triaged, "includeTriaged")?,
            include_ai_review: required(body.include_ai_review, "includeAiReview")?,
            fail_on_uncovered_languages: body.fail_on_uncovered_languages.unwrap_or(false),
            include_plugins: body.include_plugins.unwrap_or(false),
        })
    }
}

/// The longest note a stored policy carries — `BoundedText.TEXT_MAX`, in UTF-16 units as Java counts them.
pub const NOTE_MAX: usize = 16_000;

/// A note longer than [`NOTE_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("The note is longer than {NOTE_MAX} characters.")]
pub struct NoteTooLong;

/// Refuses the note left with a stored policy when it is longer than the column Java bounded it to. Counted
/// in UTF-16 units: a note of astral characters reaches the bound at half as many of them.
pub fn bounded_note(note: Option<&str>) -> Result<(), NoteTooLong> {
    if note.is_some_and(|n| n.encode_utf16().count() > NOTE_MAX) {
        return Err(NoteTooLong);
    }
    Ok(())
}

/// A pipeline's question: one target, and what it asks of the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictQuery {
    pub target: ScanTarget,
    pub requested: RequestedPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerdictQueryError {
    #[error("Give exactly one of \"repository_id\" or \"container_id\".")]
    OneTarget,
    #[error(transparent)]
    Severity(#[from] UnknownSeverity),
}

impl TryFrom<&GateRequest> for VerdictQuery {
    type Error = VerdictQueryError;

    fn try_from(body: &GateRequest) -> Result<Self, Self::Error> {
        use vectispire_kernel::ids::{ContainerId, RepositoryId};
        let target = match (body.repository_id, body.container_id) {
            (Some(id), None) => ScanTarget::Repository(RepositoryId(id)),
            (None, Some(id)) => ScanTarget::Container(ContainerId(id)),
            _ => return Err(VerdictQueryError::OneTarget),
        };
        let fail_on_severity = body
            .fail_on_severity
            .as_deref()
            .map(SeverityRequest::parse)
            .transpose()?
            .unwrap_or_default();
        // `fail_on_uncovered_languages` is not a pipeline's to ask: the stored rule decides it.
        let flags = [
            (PolicyFlag::FailOnKev, body.fail_on_kev),
            (PolicyFlag::FixableOnly, body.fixable_only),
            (PolicyFlag::IncludeTriaged, body.include_triaged),
            (PolicyFlag::IncludeAiReview, body.include_ai_review),
            (PolicyFlag::IncludePlugins, body.include_plugins),
        ]
        .into_iter()
        .filter_map(|(flag, value)| value.map(|v| (flag, v)))
        .collect();
        Ok(Self {
            target,
            requested: RequestedPolicy {
                fail_on_severity,
                flags,
            },
        })
    }
}

impl PolicySource {
    /// The API's spelling: `built-in`, `target`, `global`.
    #[must_use]
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::BuiltIn => "built-in",
            Self::Target => "target",
            Self::Global => "global",
        }
    }
}

impl From<&Violation> for ViolationView {
    fn from(v: &Violation) -> Self {
        Self {
            rule: v.rule.wire_name().to_lowercase(),
            issue_id: v.issue_id,
            identifier: v.identifier.clone(),
            severity: v.severity.map(Lenient::Known),
            package_name: v.package_name.clone(),
            fix_versions: v.fix_versions.clone(),
            reason: v.reason.clone(),
        }
    }
}

impl From<&ResolvedPolicy> for AppliedPolicy {
    fn from(resolved: &ResolvedPolicy) -> Self {
        let policy = &resolved.policy;
        Self {
            fail_on_severity: policy.fail_on_severity.map(|s| s.wire_name().to_owned()),
            fail_on_kev: policy.fail_on_kev,
            fixable_only: policy.fixable_only,
            include_triaged: policy.include_triaged,
            include_ai_review: policy.include_ai_review,
            include_plugins: policy.include_plugins,
            fail_on_uncovered_languages: policy.fail_on_uncovered_languages,
            source: resolved.source.api_name().to_owned(),
            version: resolved.version,
            description: resolved.describe_source(),
        }
    }
}

impl GateResponse {
    /// The answer a pipeline reads — a CI contract, kept as Java writes it.
    #[must_use]
    pub fn new(verdict: &GateVerdict, resolved: &ResolvedPolicy) -> Self {
        Self {
            passed: verdict.passed,
            evaluated: verdict.evaluated as u64,
            counts_by_severity: verdict
                .counts_by_severity
                .iter()
                .map(|(s, c)| (s.wire_name().to_owned(), *c))
                .collect(),
            violations: verdict.violations.iter().map(ViolationView::from).collect(),
            policy: AppliedPolicy::from(resolved),
            ignored_relaxations: resolved
                .ignored_relaxations
                .iter()
                .map(|r| (*r).to_owned())
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::ScanStatus;

    #[test]
    fn a_policy_s_note_is_bounded_in_utf16_units() {
        assert_eq!(bounded_note(None), Ok(()));
        assert_eq!(bounded_note(Some(&"n".repeat(NOTE_MAX))), Ok(()));
        assert_eq!(
            bounded_note(Some(&"n".repeat(NOTE_MAX + 1))),
            Err(NoteTooLong)
        );
        // An astral character is two units, as Java's `String.length()` counts it.
        assert_eq!(bounded_note(Some(&"😀".repeat(NOTE_MAX / 2))), Ok(()));
        assert_eq!(
            bounded_note(Some(&"😀".repeat(NOTE_MAX / 2 + 1))),
            Err(NoteTooLong)
        );
        assert_eq!(
            NoteTooLong.to_string(),
            "The note is longer than 16000 characters."
        );
    }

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
            resolve(Some(target), Some(global), &none, ResolveFor::Target).describe_source(),
            "the target's policy v3"
        );
        assert_eq!(
            resolve(Some(target), Some(global), &none, ResolveFor::Global).describe_source(),
            "the global policy v7"
        );
        assert_eq!(
            resolve(None, None, &none, ResolveFor::Target).source,
            PolicySource::BuiltIn
        );
    }
}
