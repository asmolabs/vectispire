//! The rules of folding one scan's observation into a target's issues — Java's `IssueSyncService`
//! (`fingerprintOf`, `describe`, `fitToColumns`, `create`, `refresh`, `copyRefreshedFields`, `reopen`,
//! `Reopening`, `IssueEntity.resolveAt`), without the database. `vectispire_storage::backlog` reads
//! the rows, applies these, and writes them back.
//!
//! **The fingerprint is computed from the whole values** ([`fingerprint_of`]); a value is clipped to
//! its column only afterwards ([`Clipped`]). Clipping first would give two findings sharing their
//! first 255 characters one identity, and move the identity of any finding whose value is long — its
//! triage lost.

use crate::issue::{FindingIdentity, FindingType, Fingerprint, IssueState, Severity, TriageStatus};
use crate::observation::{Observation, ObservedFinding};
use crate::target::ScanTarget;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{non_blank, truncate_utf16};
use vectispire_kernel::wire_enum;

/// The ceiling of free text in a `text` column — Java's `BoundedText.TEXT_MAX`: 16,000 UTF-16 units
/// is at most 48,000 bytes, which always fits MySQL's 65,535-byte `TEXT`.
pub const TEXT_MAX: usize = 16_000;

wire_enum! {
    /// What wrote an entry of an issue's triage history (`t_issue_triage_event.origin`).
    pub enum TriageOrigin {
        /// Somebody decided.
        Manual => "manual",
        /// A second person approved a decision that waited for it.
        Approval => "approval",
        /// A deadline passed: nobody decided, and the actor is null.
        Expiry => "expiry",
        /// A periodic review of an exception.
        Review => "review",
        /// A resolved issue was found again and reopened. **Not a decision**: the actor is null.
        Reopening => "reopen",
        /// A standing triage rule settled a new issue (`vectispire_domain_assessment::triage::TriageOrigin`).
        Rule => "rule",
        /// A champion endorsed a developer's exception, which keeps waiting (same enum).
        Endorsement => "endorsement",
    }
}

/// A tool-scoped finding without the key of the tool that made it: a defect upstream. Fingerprinting
/// it anyway would give it the identity of every other tool's finding on the same rule and file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("A {0} finding carries no tool key.")]
pub struct MissingToolKey(pub FindingType);

/// A finding's identity — Java's `IssueSyncService.fingerprintOf`, from the **unclipped** values.
///
/// A tool-scoped type (`plugin`, `imported`) is keyed by its tool in the package's place, as
/// [`crate::issue::tool_fingerprint`] does; the key is taken as the finding carries it, unstripped,
/// as Java's `IssueFingerprint.ofTool` hashes it.
pub fn fingerprint_of(
    target: ScanTarget,
    finding: &ObservedFinding,
) -> Result<Fingerprint, MissingToolKey> {
    let identity = if finding.kind.tool_scoped() {
        // Blank by `String.isBlank` — the stripped text is only tested, the whole key is hashed.
        let tool = finding
            .tool
            .as_deref()
            .filter(|tool| non_blank(Some(tool)).is_some())
            .ok_or(MissingToolKey(finding.kind))?;
        FindingIdentity {
            target,
            kind: finding.kind,
            identifier: finding.identifier.as_deref(),
            purl: None,
            package_name: Some(tool),
            file_path: finding.file_path.as_deref(),
        }
    } else {
        FindingIdentity {
            target,
            kind: finding.kind,
            identifier: finding.identifier.as_deref(),
            purl: finding.purl.as_deref(),
            package_name: finding.package_name.as_deref(),
            file_path: finding.file_path.as_deref(),
        }
    };
    Ok(identity.fingerprint())
}

/// An observation's findings by identity. One finding can repeat within a scan — the same CVE at two
/// places in one package: the issue is one, its occurrences several.
#[derive(Debug, Clone, PartialEq)]
pub struct Grouped<'a> {
    /// The fingerprint of each finding, in the observation's order.
    pub per_finding: Vec<Fingerprint>,
    /// Each identity once, in the order it first appears, with its first finding — the one an issue
    /// is created or refreshed from, as in Java.
    pub distinct: Vec<(Fingerprint, &'a ObservedFinding)>,
    /// Beside each of `distinct`: the first in-source suppression among **all** its occurrences. Two
    /// occurrences share an identity (a rule in a file, at two lines); one waived and one not is still a
    /// waiver the person who triages must see, whichever came first.
    pub suppressed_in_source: Vec<Option<&'a str>>,
}

impl<'a> Grouped<'a> {
    pub fn of(observation: &'a Observation) -> Result<Self, MissingToolKey> {
        Self::of_findings(observation.target, &observation.findings)
    }

    /// `findings` of `target`, a scan's or an import's.
    pub fn of_findings(
        target: ScanTarget,
        findings: &'a [ObservedFinding],
    ) -> Result<Self, MissingToolKey> {
        let per_finding = findings
            .iter()
            .map(|finding| fingerprint_of(target, finding))
            .collect::<Result<Vec<_>, _>>()?;
        let mut first: HashMap<&Fingerprint, usize> = HashMap::new();
        let mut distinct = Vec::new();
        let mut suppressed_in_source: Vec<Option<&'a str>> = Vec::new();
        for (fingerprint, finding) in per_finding.iter().zip(findings) {
            let index = *first.entry(fingerprint).or_insert_with(|| {
                distinct.push((fingerprint.clone(), finding));
                suppressed_in_source.push(None);
                distinct.len() - 1
            });
            if let Some(slot) = suppressed_in_source.get_mut(index)
                && slot.is_none()
            {
                *slot = finding.suppressed_in_source.as_deref();
            }
        }
        Ok(Self {
            per_finding,
            distinct,
            suppressed_in_source,
        })
    }
}

/// What the screen shows under an identifier — Java's `describe`, clipped to [`TEXT_MAX`].
///
/// The advisory looked up by identifier wins where it has something (it says more about a CVE than a
/// scanner's one-line summary); otherwise the scanner's own sentence, which every non-vulnerability
/// relies on. Looked up while the identifier is still whole.
#[must_use]
pub fn describe(
    finding: &ObservedFinding,
    descriptions: &BTreeMap<String, String>,
) -> Option<String> {
    let advisory = descriptions
        .get(finding.identifier.as_deref().unwrap_or(""))
        .map(String::as_str)
        .filter(|text| non_blank(Some(text)).is_some());
    let own = finding
        .description
        .as_deref()
        .filter(|text| non_blank(Some(text)).is_some());
    advisory
        .or(own)
        .map(|text| truncate_utf16(text, TEXT_MAX).to_owned())
}

fn clip(value: Option<&str>, width: usize) -> Option<String> {
    value.map(|v| truncate_utf16(v, width).to_owned())
}

/// A finding's values clipped to the issue's columns — Java's `fitToColumns`, `BoundedText.clip`
/// counting UTF-16 units and never splitting a pair. **After the fingerprint, never before.**
///
/// Every value came from a scanner, and one past its column failed the whole scan's write; refusing
/// is not an option for a value nobody here typed.
#[derive(Debug, Clone, PartialEq)]
pub struct Clipped {
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub purl: Option<String>,
    pub file_path: Option<String>,
    pub source: Option<String>,
    pub owasp_category: Option<String>,
    pub cwes: Option<String>,
    pub asvs_refs: Option<String>,
    pub cvss_vector: Option<String>,
    pub fix_state: Option<String>,
    pub fix_versions: Option<String>,
    pub link: Option<String>,
    pub tool: Option<String>,
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
}

impl From<&ObservedFinding> for Clipped {
    fn from(finding: &ObservedFinding) -> Self {
        Self {
            identifier: clip(finding.identifier.as_deref(), 255),
            package_name: clip(finding.package_name.as_deref(), 255),
            package_version: clip(finding.package_version.as_deref(), 255),
            purl: clip(finding.purl.as_deref(), 255),
            file_path: clip(finding.file_path.as_deref(), 500),
            // Java clips neither of these two, and a long one failed the scan's flush whole; they are
            // clipped here like every other value a scanner reports.
            source: clip(Some(&finding.source), 50),
            owasp_category: clip(finding.owasp_category.as_deref(), 3),
            cwes: clip(finding.cwes.as_deref(), 255),
            asvs_refs: clip(finding.asvs_refs.as_deref(), 255),
            cvss_vector: clip(finding.cvss_vector.as_deref(), 255),
            fix_state: clip(finding.fix_state.as_deref(), 50),
            fix_versions: clip(finding.fix_versions.as_deref(), 255),
            link: clip(finding.link.as_deref(), 500),
            tool: clip(finding.tool.as_deref(), 200),
            tool_name: clip(finding.tool_name.as_deref(), 100),
            tool_version: clip(finding.tool_version.as_deref(), 100),
        }
    }
}

/// The triage an issue carries, as far as the fold reads and writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Triage {
    pub status: TriageStatus,
    pub justification: Option<String>,
    pub triaged_by: Option<String>,
    pub triaged_at: Option<Instant>,
    /// The standing triage rule whose decision the issue carries (`t_issue.triage_rule_id`, decision 0050):
    /// set when the sync created the issue and a rule settled it, with nobody named. The fold never writes
    /// it on an issue it refreshes.
    pub rule_id: Option<i64>,
}

impl Triage {
    /// A new issue's: under review, decided by nobody.
    #[must_use]
    pub const fn under_review() -> Self {
        Self {
            status: TriageStatus::UnderReview,
            justification: None,
            triaged_by: None,
            triaged_at: None,
            rule_id: None,
        }
    }
}

/// An issue as the fold owns it: every column it creates, refreshes, reopens or resolves. Not the
/// whole row — the comment, the expiry, the ticket and the SLA marker are other writers', and the
/// fold never writes them.
#[derive(Debug, Clone, PartialEq)]
pub struct Issue {
    pub target: ScanTarget,
    /// As stored: the identity, never recomputed from the (clipped) columns.
    pub fingerprint: String,
    pub kind: FindingType,
    pub identifier: Option<String>,
    pub purl: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub direct_dependency: Option<bool>,
    pub severity: Severity,
    pub owasp_category: Option<String>,
    pub cwes: Option<String>,
    pub asvs_refs: Option<String>,
    pub source: Option<String>,
    pub epss_score: Option<f64>,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub fix_state: Option<String>,
    pub fix_versions: Option<String>,
    pub link: Option<String>,
    pub kev: bool,
    pub tool: Option<String>,
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
    pub description: Option<String>,
    /// What its author wrote in the source to silence it, at its latest sighting — shown beside the
    /// triage, which it never replaces. Set by [`Issue::waived_in_source`], once per sighting.
    pub suppressed_in_source: Option<String>,
    pub state: IssueState,
    pub first_seen_at: Instant,
    pub last_seen_at: Instant,
    pub resolved_at: Option<Instant>,
    /// How long it lived, written with its resolution; `None` while open.
    pub resolution_seconds: Option<i64>,
    pub first_seen_scan_id: Option<i64>,
    pub last_seen_scan_id: Option<i64>,
    pub times_seen: i32,
    pub triage: Triage,
}

/// An issue with its number — what a notification names.
#[derive(Debug, Clone, PartialEq)]
pub struct Filed {
    pub id: i64,
    pub issue: Issue,
}

/// What a reopening left behind, read before it cleared anything: the triage it left and the
/// resolution it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reopened {
    pub triage_before: TriageStatus,
    /// `None` only on a row resolved before the instant was kept.
    pub resolved_before: Option<Instant>,
}

/// An entry of an issue's triage history (`t_issue_triage_event`), as the fold writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageEntry {
    pub issue_id: i64,
    pub from_status: TriageStatus,
    pub to_status: TriageStatus,
    pub justification: Option<String>,
    pub origin: TriageOrigin,
    pub occurred_at: Instant,
    pub previous_resolved_at: Option<Instant>,
    pub scan_id: Option<i64>,
}

impl Issue {
    /// A new issue — Java's `create`: open, seen once, under review, every value the finding
    /// carries (an absent one is the honest value: there is nothing to erase yet).
    #[must_use]
    pub fn opened(
        target: ScanTarget,
        fingerprint: &Fingerprint,
        finding: &ObservedFinding,
        description: Option<String>,
        scan_id: Option<i64>,
        now: Instant,
    ) -> Self {
        let clipped = Clipped::from(finding);
        Self {
            target,
            fingerprint: fingerprint.as_str().to_owned(),
            kind: finding.kind,
            identifier: clipped.identifier,
            purl: clipped.purl,
            package_name: clipped.package_name,
            package_version: clipped.package_version,
            file_path: clipped.file_path,
            line: finding.line,
            direct_dependency: finding.direct_dependency,
            severity: finding.severity,
            owasp_category: clipped.owasp_category,
            cwes: clipped.cwes,
            asvs_refs: clipped.asvs_refs,
            source: clipped.source,
            epss_score: finding.epss_score,
            cvss_score: finding.cvss_score,
            cvss_vector: clipped.cvss_vector,
            fix_state: clipped.fix_state,
            fix_versions: clipped.fix_versions,
            link: clipped.link,
            kev: finding.kev,
            tool: clipped.tool,
            tool_name: clipped.tool_name,
            tool_version: clipped.tool_version,
            description,
            suppressed_in_source: None,
            state: IssueState::Open,
            first_seen_at: now,
            last_seen_at: now,
            resolved_at: None,
            resolution_seconds: None,
            first_seen_scan_id: scan_id,
            last_seen_scan_id: scan_id,
            times_seen: 1,
            triage: Triage::under_review(),
        }
    }

    /// Seen again by a scan — or by an import, which names no scan (`None`): Java's reopening then
    /// `refresh`. What the reopening left behind when the issue was resolved, `None` when it was open.
    pub fn seen_again(
        &mut self,
        finding: &ObservedFinding,
        description: Option<String>,
        scan_id: Option<i64>,
        now: Instant,
    ) -> Option<Reopened> {
        let reopened = (self.state == IssueState::Resolved).then(|| {
            // Read before the reopening clears them: they are what the history keeps of it.
            let before = Reopened {
                triage_before: self.triage.status,
                resolved_before: self.resolved_at,
            };
            self.clear_contradicted_triage();
            before
        });
        self.refresh(finding, scan_id, now);
        if self.description.is_none() {
            self.description = description;
        }
        reopened
    }

    /// **Only a `fixed` triage is cleared**: the return has just contradicted it, and leaving it
    /// would hide a regression behind a stale decision. A `not_affected` judgement is about the
    /// code's exposure, not the package's presence — it survives.
    fn clear_contradicted_triage(&mut self) {
        if self.triage.status == TriageStatus::Fixed {
            self.triage = Triage::under_review();
        }
    }

    /// Java's `refresh` and `copyRefreshedFields(…, overwriteNulls = false)`.
    ///
    /// An absent value does not erase what an earlier scan established: enrichment (the
    /// exploitation score, the KEV flag) runs after this for a new finding, a container scan does not
    /// tell direct from transitive, and an older agent does not send the OWASP category. The package
    /// version is refreshed although it is not in the fingerprint — one outdated dependency across
    /// three bumps is one issue whose displayed version follows.
    fn refresh(&mut self, finding: &ObservedFinding, scan_id: Option<i64>, now: Instant) {
        let clipped = Clipped::from(finding);
        keep_unless_given(&mut self.package_version, clipped.package_version);
        keep_unless_given(&mut self.line, finding.line);
        keep_unless_given(&mut self.direct_dependency, finding.direct_dependency);
        self.severity = finding.severity;
        keep_unless_given(&mut self.owasp_category, clipped.owasp_category);
        keep_unless_given(&mut self.cwes, clipped.cwes);
        keep_unless_given(&mut self.asvs_refs, clipped.asvs_refs);
        keep_unless_given(&mut self.source, clipped.source);
        keep_unless_given(&mut self.epss_score, finding.epss_score);
        keep_unless_given(&mut self.cvss_score, finding.cvss_score);
        keep_unless_given(&mut self.cvss_vector, clipped.cvss_vector);
        keep_unless_given(&mut self.fix_state, clipped.fix_state);
        keep_unless_given(&mut self.fix_versions, clipped.fix_versions);
        keep_unless_given(&mut self.link, clipped.link);
        keep_unless_given(&mut self.tool_name, clipped.tool_name);
        keep_unless_given(&mut self.tool_version, clipped.tool_version);
        // False must not un-flag an exploited vulnerability: enrichment sets it after the fold, and a
        // second scan arriving before it would stop the gate failing on it.
        self.kev |= finding.kev;
        self.last_seen_at = now;
        // An import names no scan, and Java writes its `null` over the last scan's: the import's own
        // record is the sighting's evidence.
        self.last_seen_scan_id = scan_id;
        self.times_seen = self.times_seen.saturating_add(1);
        self.state = IssueState::Open;
        self.resolved_at = None;
        self.resolution_seconds = None;
    }

    /// The waiver the sighting's occurrences carry ([`Grouped::suppressed_in_source`]), clipped to its
    /// column. **It follows the sighting, absent included**: a comment removed from the source stops
    /// marking the issue, one added marks it — the mark says what the tree says now.
    pub fn waived_in_source(&mut self, mark: Option<&str>) {
        self.suppressed_in_source = clip(mark, 500);
    }

    /// Closes it and records how long it took — the state, the instant and the duration together,
    /// always (Java's `IssueEntity.resolveAt`). The duration is `None` when the resolution does not
    /// follow the discovery: treating that as an instant resolution would flatter every average.
    pub fn resolve_at(&mut self, now: Instant) {
        self.state = IssueState::Resolved;
        self.resolved_at = Some(now);
        self.resolution_seconds = resolution_seconds(self.first_seen_at, now);
    }

    /// A new high secret: what a SOC is told about, once, at the issue's creation (Java's
    /// `IssueSignals.isLeak`).
    #[must_use]
    pub fn is_leak(&self) -> bool {
        self.kind == FindingType::Secret && self.severity.is_at_least(Severity::High)
    }
}

/// Seconds from the first sighting to the resolution, whole (`Duration.toSeconds`); `None` unless
/// the resolution follows the discovery.
#[must_use]
pub fn resolution_seconds(first_seen_at: Instant, resolved_at: Instant) -> Option<i64> {
    (resolved_at > first_seen_at).then(|| (resolved_at - first_seen_at).whole_seconds())
}

fn keep_unless_given<T>(slot: &mut Option<T>, value: Option<T>) {
    if value.is_some() {
        *slot = value;
    }
}

impl Reopened {
    /// The history's entry for this reopening — Java's `Reopening.entry`: the triage it left (a
    /// `fixed`, or a judgement that survives unchanged), the one the issue now carries, the
    /// resolution it ended, and the scan that saw the issue again. Nobody decided: no actor.
    #[must_use]
    pub fn entry(&self, issue: &Filed, scan_id: Option<i64>, now: Instant) -> TriageEntry {
        TriageEntry {
            issue_id: issue.id,
            from_status: self.triage_before,
            to_status: issue.issue.triage.status,
            justification: issue.issue.triage.justification.clone(),
            origin: TriageOrigin::Reopening,
            occurred_at: now,
            previous_resolved_at: self.resolved_before,
            scan_id,
        }
    }
}

/// What a declared source's import observed — Java's `IssueSyncService.syncImport`: **no scan**
/// (the issues it opens name none; the import's own row is the evidence), the source's slug kept on
/// every issue it touches as provenance (`import_source`), and **only its own tools resolved**: an
/// issue of another tool, of a plugin or of a scan is never closed by an import.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportObservation {
    pub target: ScanTarget,
    /// The declared source's slug.
    pub source: String,
    pub findings: Vec<ObservedFinding>,
    /// The tool keys (`import:<source>/<tool>`) whose runs the import carried.
    pub tools: BTreeSet<String>,
}

/// What a scan may resolve when it did not see an issue again (decision 0007): the types it looked
/// at, and the tools that reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionScope<'a> {
    /// Never a tool-scoped type, even if the observation names one: resolving `plugin` as a type
    /// would close every plugin's and every import's issues the first time any one came back clean.
    pub types: Vec<FindingType>,
    /// Non-blank tool keys only.
    pub tools: Vec<&'a str>,
}

impl<'a> ResolutionScope<'a> {
    #[must_use]
    pub fn of(observation: &'a Observation) -> Self {
        Self {
            types: observation
                .scanned_types
                .iter()
                .copied()
                .filter(|kind| !kind.tool_scoped())
                .collect(),
            tools: observation
                .scanned_tools
                .iter()
                .map(String::as_str)
                .filter(|tool| non_blank(Some(tool)).is_some())
                .collect(),
        }
    }

    /// An import's: no type, only the tools whose runs it carried — Java's `syncImport`, which passes
    /// no scanned type at all.
    #[must_use]
    pub fn of_tools(tools: &'a BTreeSet<String>) -> Self {
        Self {
            types: Vec::new(),
            tools: tools
                .iter()
                .map(String::as_str)
                .filter(|tool| non_blank(Some(tool)).is_some())
                .collect(),
        }
    }

    /// Nothing at all when the scan looked at nothing — the guard that makes a malformed call
    /// harmless rather than destructive.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.types.is_empty() && self.tools.is_empty()
    }

    /// The tool-scoped types, which only a tool resolves.
    #[must_use]
    pub fn tool_scoped_types() -> Vec<FindingType> {
        FindingType::ALL
            .iter()
            .copied()
            .filter(|kind| kind.tool_scoped())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issue::{ToolKey, tool_fingerprint};
    use vectispire_kernel::ids::{ContainerId, RepositoryId};

    const REPO: ScanTarget = ScanTarget::Repository(RepositoryId(3));

    fn now() -> Instant {
        Instant::utc(2026, 12, 3, 10, 0, 0).unwrap_or(Instant::EPOCH)
    }

    fn finding(kind: FindingType, identifier: &str) -> ObservedFinding {
        ObservedFinding {
            kind,
            source: "grype".to_owned(),
            identifier: Some(identifier.to_owned()),
            severity: Severity::High,
            package_name: Some("requests".to_owned()),
            package_version: Some("1.0".to_owned()),
            purl: None,
            file_path: None,
            line: None,
            direct_dependency: None,
            owasp_category: None,
            cwes: None,
            asvs_refs: None,
            epss_score: None,
            cvss_score: None,
            cvss_vector: None,
            fix_state: None,
            fix_versions: None,
            link: None,
            kev: false,
            description: None,
            tool: None,
            tool_name: None,
            tool_version: None,
            suppressed_in_source: None,
        }
    }

    fn observation(findings: Vec<ObservedFinding>) -> Observation {
        Observation {
            scan_id: 7,
            target: REPO,
            findings,
            scanned_types: BTreeSet::new(),
            scanned_tools: BTreeSet::new(),
            descriptions: BTreeMap::new(),
        }
    }

    fn opened(f: &ObservedFinding) -> Issue {
        let fingerprint = fingerprint_of(REPO, f).unwrap_or_else(|e| panic!("{e}"));
        Issue::opened(REPO, &fingerprint, f, None, Some(7), now())
    }

    #[test]
    fn a_tool_finding_is_fingerprinted_as_the_proven_tool_formula() {
        let mut plugin = finding(FindingType::Plugin, "ACME001");
        plugin.tool = Some("plugin:acme-lint".to_owned());
        plugin.file_path = Some("src/a.py".to_owned());
        let key = ToolKey::plugin("acme-lint").unwrap_or_else(|e| panic!("{e}"));
        let proven = tool_fingerprint(
            REPO,
            FindingType::Plugin,
            &key,
            Some("ACME001"),
            Some("src/a.py"),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fingerprint_of(REPO, &plugin), Ok(proven));
    }

    #[test]
    fn a_tool_finding_without_its_tool_is_refused() {
        let mut plugin = finding(FindingType::Imported, "R1");
        assert_eq!(
            fingerprint_of(REPO, &plugin),
            Err(MissingToolKey(FindingType::Imported))
        );
        // Blank by Java's `isBlank`: U+001F is whitespace there.
        plugin.tool = Some(" \u{1F}".to_owned());
        assert!(fingerprint_of(REPO, &plugin).is_err());
        // A non-tool type ignores its tool.
        let mut vulnerability = finding(FindingType::Vulnerability, "CVE-1");
        let without = fingerprint_of(REPO, &vulnerability);
        vulnerability.tool = Some("plugin:x".to_owned());
        assert_eq!(fingerprint_of(REPO, &vulnerability), without);
    }

    #[test]
    fn the_fingerprint_is_the_whole_values_and_the_target() {
        let long = "RULE-".to_owned() + &"s".repeat(300);
        let a = finding(FindingType::Vulnerability, &(long.clone() + "-a"));
        let b = finding(FindingType::Vulnerability, &(long + "-b"));
        assert_ne!(fingerprint_of(REPO, &a), fingerprint_of(REPO, &b));
        assert_eq!(Clipped::from(&a).identifier, Clipped::from(&b).identifier);
        let image = ScanTarget::Container(ContainerId(3));
        assert_ne!(fingerprint_of(REPO, &a), fingerprint_of(image, &a));
    }

    #[test]
    fn occurrences_collapse_into_one_identity_in_first_appearance_order() {
        let obs = observation(vec![
            finding(FindingType::Vulnerability, "CVE-2"),
            finding(FindingType::Vulnerability, "CVE-1"),
            finding(FindingType::Vulnerability, "CVE-2"),
        ]);
        let grouped = Grouped::of(&obs).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(grouped.per_finding.len(), 3);
        assert_eq!(grouped.per_finding[0], grouped.per_finding[2]);
        assert_eq!(grouped.distinct.len(), 2);
        assert_eq!(grouped.distinct[0].1.identifier.as_deref(), Some("CVE-2"));
        assert_eq!(grouped.distinct[1].1.identifier.as_deref(), Some("CVE-1"));
    }

    #[test]
    fn a_waiver_on_any_occurrence_marks_the_identity_and_never_moves_it() {
        let waived = |mark: &str| {
            let mut f = finding(FindingType::Sast, "rule");
            f.suppressed_in_source = Some(mark.to_owned());
            f
        };
        let obs = observation(vec![
            finding(FindingType::Sast, "rule"),
            waived("nosemgrep"),
            waived("NOSEMGREP"),
            finding(FindingType::Sast, "other"),
        ]);
        let grouped = Grouped::of(&obs).unwrap_or_else(|e| panic!("{e}"));
        // The waiver is not in the fingerprint: the three occurrences are one identity.
        assert_eq!(grouped.per_finding[0], grouped.per_finding[1]);
        assert_eq!(grouped.distinct.len(), 2);
        assert_eq!(grouped.suppressed_in_source, [Some("nosemgrep"), None]);
        assert_eq!(
            grouped.distinct[0].1.suppressed_in_source, None,
            "the first occurrence is not the waived one"
        );

        let fingerprint = fingerprint_of(REPO, &obs.findings[0]).unwrap_or_else(|e| panic!("{e}"));
        let mut issue = Issue::opened(REPO, &fingerprint, &obs.findings[1], None, None, now());
        assert_eq!(
            issue.suppressed_in_source, None,
            "set per sighting, by the fold"
        );
        issue.waived_in_source(Some(&"x".repeat(600)));
        assert_eq!(issue.suppressed_in_source.map(|m| m.len()), Some(500));
    }

    #[test]
    fn the_advisory_wins_and_the_scanner_sentence_is_the_fallback() {
        let mut secret = finding(FindingType::Secret, "generic-api-key");
        secret.description = Some("Detected a Generic API Key".to_owned());
        let mut advisories = BTreeMap::new();
        assert_eq!(
            describe(&secret, &advisories).as_deref(),
            Some("Detected a Generic API Key")
        );
        advisories.insert("generic-api-key".to_owned(), " \t".to_owned());
        assert_eq!(
            describe(&secret, &advisories).as_deref(),
            Some("Detected a Generic API Key"),
            "a blank advisory is none"
        );
        advisories.insert("generic-api-key".to_owned(), "The advisory".to_owned());
        assert_eq!(
            describe(&secret, &advisories).as_deref(),
            Some("The advisory")
        );
        secret.description = Some("  ".to_owned());
        assert_eq!(describe(&secret, &BTreeMap::new()), None);
        secret.description = Some("x".repeat(TEXT_MAX + 10));
        assert_eq!(
            describe(&secret, &BTreeMap::new()).map(|d| d.len()),
            Some(TEXT_MAX)
        );
    }

    #[test]
    fn values_are_clipped_to_their_columns_counting_utf16() {
        let mut long = finding(FindingType::Vulnerability, &"i".repeat(300));
        long.file_path = Some("d/".repeat(400));
        long.link = Some("l".repeat(600));
        long.owasp_category = Some("A01:2021".to_owned());
        long.tool_name = Some("😀".repeat(60));
        let clipped = Clipped::from(&long);
        assert_eq!(clipped.identifier.as_deref().map(str::len), Some(255));
        assert_eq!(clipped.file_path.map(|p| p.len()), Some(500));
        assert_eq!(clipped.link.map(|p| p.len()), Some(500));
        assert_eq!(clipped.owasp_category.as_deref(), Some("A01"));
        assert_eq!(clipped.tool_name.map(|t| t.chars().count()), Some(50));
    }

    #[test]
    fn an_absent_value_does_not_erase_what_an_earlier_scan_established() {
        let mut first = finding(FindingType::Vulnerability, "CVE-1");
        first.epss_score = Some(0.97);
        first.kev = true;
        first.direct_dependency = Some(true);
        let mut issue = opened(&first);
        let mut again = finding(FindingType::Vulnerability, "CVE-1");
        again.package_version = Some("1.1".to_owned());
        again.severity = Severity::Critical;
        let later = now() + vectispire_kernel::instant::Duration::hours(1);
        assert_eq!(issue.seen_again(&again, None, Some(8), later), None);
        assert_eq!(issue.epss_score, Some(0.97));
        assert!(
            issue.kev,
            "false must not un-flag an exploited vulnerability"
        );
        assert_eq!(issue.direct_dependency, Some(true));
        assert_eq!(issue.package_version.as_deref(), Some("1.1"));
        assert_eq!(issue.severity, Severity::Critical);
        assert_eq!(issue.times_seen, 2);
        assert_eq!(issue.last_seen_scan_id, Some(8));
        assert_eq!(issue.first_seen_scan_id, Some(7));
        assert_eq!(issue.last_seen_at, later);
    }

    #[test]
    fn a_description_is_given_only_to_an_issue_without_one() {
        let f = finding(FindingType::Vulnerability, "CVE-1");
        let mut issue = opened(&f);
        issue.seen_again(&f, Some("first".to_owned()), Some(8), now());
        issue.seen_again(&f, Some("second".to_owned()), Some(9), now());
        assert_eq!(issue.description.as_deref(), Some("first"));
    }

    #[test]
    fn reopening_clears_only_a_fixed_triage() {
        let f = finding(FindingType::Vulnerability, "CVE-1");
        let resolved_at = now() + vectispire_kernel::instant::Duration::days(1);
        let back = now() + vectispire_kernel::instant::Duration::days(2);
        for (status, cleared) in [
            (TriageStatus::Fixed, true),
            (TriageStatus::NotAffected, false),
            (TriageStatus::WillNotFix, false),
            (TriageStatus::Affected, false),
        ] {
            let mut issue = opened(&f);
            issue.triage = Triage {
                status,
                justification: Some("component_not_present".to_owned()),
                triaged_by: Some("alice".to_owned()),
                triaged_at: Some(now()),
                rule_id: None,
            };
            issue.resolve_at(resolved_at);
            let reopened = issue.seen_again(&f, None, Some(9), back);
            assert_eq!(
                reopened,
                Some(Reopened {
                    triage_before: status,
                    resolved_before: Some(resolved_at)
                })
            );
            assert_eq!(issue.state, IssueState::Open);
            assert_eq!(issue.resolved_at, None);
            assert_eq!(issue.resolution_seconds, None);
            if cleared {
                assert_eq!(issue.triage, Triage::under_review());
            } else {
                assert_eq!(issue.triage.status, status);
                assert_eq!(issue.triage.triaged_by.as_deref(), Some("alice"));
            }
            let entry = reopened
                .map(|r| {
                    r.entry(
                        &Filed {
                            id: 41,
                            issue: issue.clone(),
                        },
                        Some(9),
                        back,
                    )
                })
                .unwrap_or_else(|| panic!("reopened"));
            assert_eq!(entry.from_status, status);
            assert_eq!(entry.to_status, issue.triage.status);
            assert_eq!(entry.justification, issue.triage.justification);
            assert_eq!(entry.origin.wire_name(), "reopen");
            assert_eq!(entry.previous_resolved_at, Some(resolved_at));
            assert_eq!(entry.scan_id, Some(9));
        }
    }

    #[test]
    fn a_resolution_records_its_duration_only_after_the_discovery() {
        let f = finding(FindingType::Vulnerability, "CVE-1");
        let mut issue = opened(&f);
        issue.resolve_at(now() + vectispire_kernel::instant::Duration::milliseconds(90_500));
        assert_eq!(issue.state, IssueState::Resolved);
        assert_eq!(issue.resolution_seconds, Some(90));
        issue.resolve_at(now());
        assert_eq!(issue.resolution_seconds, None);
    }

    #[test]
    fn the_scope_never_resolves_a_tool_scoped_type_and_ignores_blank_tools() {
        let mut obs = observation(vec![]);
        assert!(ResolutionScope::of(&obs).is_empty());
        obs.scanned_types = [FindingType::Plugin, FindingType::Imported].into();
        obs.scanned_tools = [" ".to_owned()].into();
        assert!(ResolutionScope::of(&obs).is_empty());
        obs.scanned_types.insert(FindingType::Secret);
        obs.scanned_tools.insert("plugin:acme".to_owned());
        let scope = ResolutionScope::of(&obs);
        assert_eq!(scope.types, vec![FindingType::Secret]);
        assert_eq!(scope.tools, vec!["plugin:acme"]);
        assert_eq!(
            ResolutionScope::tool_scoped_types(),
            vec![FindingType::Plugin, FindingType::Imported]
        );
    }

    #[test]
    fn a_leak_is_a_secret_graded_high_or_above() {
        let mut secret = finding(FindingType::Secret, "aws-access-token");
        assert!(opened(&secret).is_leak());
        secret.severity = Severity::Critical;
        assert!(opened(&secret).is_leak());
        secret.severity = Severity::Medium;
        assert!(!opened(&secret).is_leak());
        let mut critical = finding(FindingType::Vulnerability, "CVE-1");
        critical.severity = Severity::Critical;
        assert!(!opened(&critical).is_leak());
    }

    #[test]
    fn an_import_names_no_scan_and_resolves_only_its_own_tools() {
        let tools: BTreeSet<String> = ["import:ci/semgrep".to_owned(), " ".to_owned()].into();
        let scope = ResolutionScope::of_tools(&tools);
        assert!(scope.types.is_empty());
        assert_eq!(scope.tools, ["import:ci/semgrep"]);
        let mut f = finding(FindingType::Imported, "python.eval");
        f.tool = Some("import:ci/semgrep".to_owned());
        let fingerprint = fingerprint_of(REPO, &f).expect("fingerprint");
        let mut issue = Issue::opened(REPO, &fingerprint, &f, None, None, now());
        assert_eq!(
            (issue.first_seen_scan_id, issue.last_seen_scan_id),
            (None, None)
        );
        let mut scanned = issue.clone();
        scanned.seen_again(&f, None, Some(4), now());
        assert_eq!(scanned.last_seen_scan_id, Some(4));
        scanned.seen_again(&f, None, None, now());
        assert_eq!(
            scanned.last_seen_scan_id, None,
            "an import writes Java's null over the scan"
        );
        issue.resolve_at(now() + vectispire_kernel::instant::Duration::seconds(5));
        let reopened = issue.seen_again(&f, None, None, now()).expect("reopened");
        assert_eq!(
            reopened
                .entry(
                    &Filed {
                        id: 1,
                        issue: issue.clone()
                    },
                    None,
                    now()
                )
                .scan_id,
            None
        );
    }
}
