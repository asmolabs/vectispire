//! The trail that shows a finding was taken into account — Java's `HistoryQueryService`, `TriageHistory`
//! and `TriageHistoryCsv`.
//!
//! Three facts joined that live apart in the schema — a scan carries the version of the tree it read, a
//! finding links that scan to an issue, a triage event carries the decision taken on that issue — make
//! "CVE-2026-1 detected on 2.4.1 the 3rd, accepted the 7th by alice, still absent from 2.5.0".
//!
//! **The decisions are not filtered by the scan**: an acceptance recorded in March still governs the scan
//! that runs in June. **The repository URL is masked at the source**, so the screen and the CSV carry the
//! same safe form.
//!
//! **The CSV's bytes are Java's** (`TriageHistoryCsv.render`, JVM-proven: `parity/History.java`): every
//! cell quoted and neutralised against spreadsheet formulas, `\n` between rows, the instants as
//! `Instant.toString()` writes them. The JSON is a screen's: camelCase, the dossier's scan limit 1 to 200.

use crate::exports::csv::neutralize;
use crate::target::redact_url;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use vectispire_kernel::instant::Instant;

/// The scans a trail reads, at most: a report, not a feed.
pub const MAX_SCANS: u32 = 200;
/// The issues one scan lists in a trail, at most.
pub const MAX_ISSUES_PER_SCAN: usize = 500;
/// The dossier's scans when the screen names no limit.
pub const DEFAULT_SCANS: u32 = 50;

/// A limit outside 1 to [`MAX_SCANS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("The limit is between 1 and 200.")]
pub struct InvalidScanLimit;

/// The dossier's scan count: [`DEFAULT_SCANS`] when absent, refused outside 1 to [`MAX_SCANS`] — where
/// Java clamped it.
///
/// # Errors
/// [`InvalidScanLimit`].
pub fn scan_limit(limit: Option<i64>) -> Result<u32, InvalidScanLimit> {
    limit.map_or(Ok(DEFAULT_SCANS), |l| {
        u32::try_from(l)
            .ok()
            .filter(|l| (1..=MAX_SCANS).contains(l))
            .ok_or(InvalidScanLimit)
    })
}

/// A repository as the trail reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryFacts {
    pub id: i64,
    pub name: Option<String>,
    pub url: String,
    pub branch: Option<String>,
    /// Its scans, newest first, at most [`MAX_SCANS`]: the version and type are the newest that read one.
    pub scans: Vec<ScanFacts>,
    pub open_issues: i64,
    /// The entries of its issues' histories that are decisions — a reopening is not one.
    pub decisions: i64,
}

/// A scan of the trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanFacts {
    pub id: i64,
    pub status: String,
    pub branch: Option<String>,
    pub version: Option<String>,
    pub project_type: Option<String>,
    pub created_at: Instant,
    pub duration_ms: Option<i64>,
    pub findings_count: i32,
    pub new_issues_count: i32,
    pub resolved_issues_count: i32,
    pub error: Option<String>,
}

/// A repository row of the history list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RepositoryHistory {
    pub id: i64,
    pub name: String,
    /// Masked: a URL's credentials never leave in a trail.
    pub url: String,
    pub branch: Option<String>,
    /// The version of the newest scan that read one — a failed clone does not blank it.
    pub version: Option<String>,
    pub project_type: Option<String>,
    pub scan_count: usize,
    pub last_scan_at: Option<Instant>,
    pub open_issues: i64,
    /// The entries of its issues' histories that are decisions — a reopening is not one.
    pub decisions: i64,
}

fn present(value: Option<&String>) -> bool {
    value.is_some_and(|v| !vectispire_kernel::text::java_strip(v).is_empty())
}

impl From<&RepositoryFacts> for RepositoryHistory {
    fn from(facts: &RepositoryFacts) -> Self {
        let url = redact_url(&facts.url).into_owned();
        Self {
            id: facts.id,
            name: facts.name.clone().unwrap_or_else(|| url.clone()),
            url,
            branch: facts.branch.clone(),
            version: facts
                .scans
                .iter()
                .map(|s| s.version.as_ref())
                .find(|v| present(*v))
                .flatten()
                .cloned(),
            project_type: facts
                .scans
                .iter()
                .map(|s| s.project_type.as_ref())
                .find(|v| present(*v))
                .flatten()
                .cloned(),
            scan_count: facts.scans.len(),
            last_scan_at: facts.scans.iter().map(|s| s.created_at).max(),
            open_issues: facts.open_issues,
            decisions: facts.decisions,
        }
    }
}

/// An issue as the trail reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueFacts {
    pub id: i64,
    pub kind: String,
    pub identifier: Option<String>,
    pub severity: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub file_path: Option<String>,
    pub state: String,
    pub triage_status: Option<String>,
    pub first_seen_at: Option<Instant>,
    pub resolved_at: Option<Instant>,
}

/// One entry of an issue's triage history, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFacts {
    pub issue_id: i64,
    pub from_status: Option<String>,
    pub to_status: String,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub actor: Option<String>,
    pub origin: Option<String>,
    pub occurred_at: Instant,
    pub expires_at: Option<Instant>,
    pub scan_id: Option<i64>,
    pub previous_resolved_at: Option<Instant>,
    pub requested_status: Option<String>,
    pub rule_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub from_status: Option<String>,
    pub to_status: String,
    pub justification: Option<String>,
    pub comment: Option<String>,
    /// `None` when nobody decided: an expiry or a reopening (see `origin`).
    pub actor: Option<String>,
    pub origin: Option<String>,
    pub occurred_at: Instant,
    pub expires_at: Option<Instant>,
    pub scan_id: Option<i64>,
    /// The project version that scan read, when it is one of the trail's.
    pub version: Option<String>,
    pub previous_resolved_at: Option<Instant>,
    pub requested_status: Option<String>,
    /// The standing triage rule the entry speaks for (decision 0050): the rule that settled the issue at its
    /// creation (origin `rule`, no actor), or whose decision a revocation (origin `review`) or an expiry took
    /// away. `None` on every other entry.
    #[serde(default)]
    pub rule_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ObservedIssue {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub identifier: Option<String>,
    pub severity: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub file_path: Option<String>,
    /// Where the issue stands **today**: resolved under an old scan means fixed since.
    pub state: String,
    pub triage_status: Option<String>,
    pub first_seen_at: Option<Instant>,
    pub resolved_at: Option<Instant>,
    pub decisions: Vec<Decision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScanHistory {
    pub id: i64,
    pub status: String,
    pub branch: Option<String>,
    pub version: Option<String>,
    pub project_type: Option<String>,
    pub created_at: Instant,
    pub duration_ms: Option<i64>,
    pub findings_count: i32,
    pub new_issues_count: i32,
    pub resolved_issues_count: i32,
    pub error: Option<String>,
    pub issues: Vec<ObservedIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Dossier {
    pub repository: RepositoryHistory,
    pub scans: Vec<ScanHistory>,
    pub generated_at: Instant,
}

/// The scans of a trail with their issues: one line per issue a scan observed (a scan reports an issue once
/// per occurrence, and four lines would read as four decisions to take), at most
/// [`MAX_ISSUES_PER_SCAN`], each with everything ever decided about it.
///
/// `observed` is `(scan, issue)` in the scan's finding order; `events` oldest first.
#[must_use]
pub fn scan_rows(
    scans: &[ScanFacts],
    observed: &[(i64, i64)],
    issues: &[IssueFacts],
    events: &[EventFacts],
) -> Vec<ScanHistory> {
    let issues: HashMap<i64, &IssueFacts> = issues.iter().map(|i| (i.id, i)).collect();
    let mut decisions: HashMap<i64, Vec<&EventFacts>> = HashMap::new();
    for event in events {
        decisions.entry(event.issue_id).or_default().push(event);
    }
    let versions: HashMap<i64, Option<&String>> =
        scans.iter().map(|s| (s.id, s.version.as_ref())).collect();
    scans
        .iter()
        .map(|scan| {
            let mut seen = HashSet::new();
            let lines: Vec<ObservedIssue> = observed
                .iter()
                .filter(|(scan_id, _)| *scan_id == scan.id)
                .filter_map(|(_, issue_id)| issues.get(issue_id))
                .filter(|issue| seen.insert(issue.id))
                .take(MAX_ISSUES_PER_SCAN)
                .map(|issue| ObservedIssue {
                    id: issue.id,
                    kind: issue.kind.clone(),
                    identifier: issue.identifier.clone(),
                    severity: issue.severity.clone(),
                    package_name: issue.package_name.clone(),
                    package_version: issue.package_version.clone(),
                    file_path: issue.file_path.clone(),
                    state: issue.state.clone(),
                    triage_status: issue.triage_status.clone(),
                    first_seen_at: issue.first_seen_at,
                    resolved_at: issue.resolved_at,
                    decisions: decisions
                        .get(&issue.id)
                        .into_iter()
                        .flatten()
                        .map(|event| Decision {
                            from_status: event.from_status.clone(),
                            to_status: event.to_status.clone(),
                            justification: event.justification.clone(),
                            comment: event.comment.clone(),
                            actor: event.actor.clone(),
                            origin: event.origin.clone(),
                            occurred_at: event.occurred_at,
                            expires_at: event.expires_at,
                            scan_id: event.scan_id,
                            version: event
                                .scan_id
                                .and_then(|id| versions.get(&id).copied().flatten().cloned()),
                            previous_resolved_at: event.previous_resolved_at,
                            requested_status: event.requested_status.clone(),
                            rule_id: event.rule_id,
                        })
                        .collect(),
                })
                .collect();
            ScanHistory {
                id: scan.id,
                status: scan.status.clone(),
                branch: scan.branch.clone(),
                version: scan.version.clone(),
                project_type: scan.project_type.clone(),
                created_at: scan.created_at,
                duration_ms: scan.duration_ms,
                findings_count: scan.findings_count,
                new_issues_count: scan.new_issues_count,
                resolved_issues_count: scan.resolved_issues_count,
                error: scan.error.clone(),
                issues: lines,
            }
        })
        .collect()
}

/// The history list's order: most recently scanned first, never-scanned last, ties by id.
pub fn order(rows: &mut [(i64, Option<Instant>)]) {
    rows.sort_by(|(a_id, a_at), (b_id, b_at)| match (a_at, b_at) {
        (Some(a), Some(b)) => b.cmp(a).then(a_id.cmp(b_id)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a_id.cmp(b_id),
    });
}

// ------------------------------------------------------------------------------------------------ the CSV

const HEADER: [&str; 29] = [
    "repository",
    "repository_url",
    "scan_id",
    "scan_at",
    "scan_status",
    "branch",
    "project_type",
    "version",
    "issue_id",
    "issue_type",
    "identifier",
    "severity",
    "component",
    "location",
    "issue_state",
    "current_triage",
    "first_seen_at",
    "resolved_at",
    "decision_at",
    "decision_from",
    "decision_to",
    "decision_justification",
    "decision_actor",
    "decision_origin",
    "decision_expires_at",
    "decision_comment",
    "decision_previous_resolved_at",
    "decision_requested_status",
    // Last again: the standing rule an entry speaks for (decision 0050) — the rule that settled the issue when
    // origin is `rule`, or whose decision a revocation or an expiry took away.
    "decision_rule_id",
];

/// Every field quoted, quotes doubled — **neutralised before**: the spreadsheet strips the quotes and then
/// evaluates, and a triage comment is exactly the free text somebody with triage rights would use.
fn quote(value: Option<&str>) -> String {
    let safe = neutralize(value.unwrap_or_default());
    format!("\"{}\"", safe.replace('"', "\"\""))
}

fn stamp(instant: Option<Instant>) -> Option<String> {
    instant.map(Instant::java_string)
}

fn component(issue: &ObservedIssue) -> String {
    match (&issue.package_name, &issue.package_version) {
        (None, _) => String::new(),
        (Some(name), None) => name.clone(),
        (Some(name), Some(version)) => format!("{name} {version}"),
    }
}

fn line(
    repository: &RepositoryHistory,
    scan: &ScanHistory,
    issue: &ObservedIssue,
    decision: Option<&Decision>,
) -> String {
    let d = |f: &dyn Fn(&Decision) -> Option<String>| quote(decision.and_then(f).as_deref());
    [
        quote(Some(&repository.name)),
        quote(Some(&repository.url)),
        quote(Some(&scan.id.to_string())),
        quote(stamp(Some(scan.created_at)).as_deref()),
        quote(Some(&scan.status)),
        quote(scan.branch.as_deref()),
        quote(scan.project_type.as_deref()),
        quote(scan.version.as_deref()),
        quote(Some(&issue.id.to_string())),
        quote(Some(&issue.kind)),
        quote(issue.identifier.as_deref()),
        quote(issue.severity.as_deref()),
        quote(Some(&component(issue))),
        quote(issue.file_path.as_deref()),
        quote(Some(&issue.state)),
        quote(issue.triage_status.as_deref()),
        quote(stamp(issue.first_seen_at).as_deref()),
        quote(stamp(issue.resolved_at).as_deref()),
        d(&|d| stamp(Some(d.occurred_at))),
        d(&|d| d.from_status.clone()),
        d(&|d| Some(d.to_status.clone())),
        d(&|d| d.justification.clone()),
        d(&|d| d.actor.clone()),
        d(&|d| d.origin.clone()),
        d(&|d| stamp(d.expires_at)),
        d(&|d| d.comment.clone()),
        d(&|d| stamp(d.previous_resolved_at)),
        d(&|d| d.requested_status.clone()),
        d(&|d| d.rule_id.map(|id| id.to_string())),
    ]
    .join(",")
}

/// `TriageHistoryCsv.render`: one row per decision, and one per observation with no decision — "detected
/// and never decided upon" is a finding of the audit, not a gap in the export.
#[must_use]
pub fn csv(repository: &RepositoryHistory, scans: &[ScanHistory]) -> String {
    let mut out = HEADER.join(",");
    out.push('\n');
    for scan in scans {
        for issue in &scan.issues {
            if issue.decisions.is_empty() {
                out.push_str(&line(repository, scan, issue, None));
                out.push('\n');
            }
            for decision in &issue.decisions {
                out.push_str(&line(repository, scan, issue, Some(decision)));
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_newest_first_never_scanned_last_ties_by_id() {
        let at = |s| Instant::utc(2026, 1, 1, 0, 0, s);
        let mut rows = vec![(3, None), (2, at(1)), (1, None), (5, at(1)), (4, at(2))];
        order(&mut rows);
        assert_eq!(
            rows.iter().map(|r| r.0).collect::<Vec<_>>(),
            vec![4, 2, 5, 1, 3]
        );
    }

    #[test]
    fn the_limit_is_refused_rather_than_clamped() {
        assert_eq!(scan_limit(None), Ok(50));
        assert_eq!(scan_limit(Some(200)), Ok(200));
        assert_eq!(scan_limit(Some(0)), Err(InvalidScanLimit));
        assert_eq!(scan_limit(Some(201)), Err(InvalidScanLimit));
    }

    #[test]
    fn the_version_is_the_newest_that_read_one_and_the_url_is_masked() {
        let scan = |id, version: Option<&str>| ScanFacts {
            id,
            status: "completed".into(),
            branch: None,
            version: version.map(str::to_owned),
            project_type: None,
            created_at: Instant::EPOCH,
            duration_ms: None,
            findings_count: 0,
            new_issues_count: 0,
            resolved_issues_count: 0,
            error: None,
        };
        let facts = RepositoryFacts {
            id: 1,
            name: None,
            url: "https://user:secret@git.example/app.git".into(),
            branch: Some("main".into()),
            scans: vec![
                scan(3, Some(" ")),
                scan(2, Some("2.4.1")),
                scan(1, Some("2.4.0")),
            ],
            open_issues: 4,
            decisions: 1,
        };
        let row = RepositoryHistory::from(&facts);
        assert_eq!(row.version.as_deref(), Some("2.4.1"));
        assert_eq!(row.url, "https://***@git.example/app.git");
        assert_eq!(row.name, row.url);
        assert_eq!(row.scan_count, 3);
    }
}
