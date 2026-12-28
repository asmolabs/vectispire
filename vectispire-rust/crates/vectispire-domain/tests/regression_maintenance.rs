//! The gate's coverage rule and the hourly housekeeping against values the JVM computed — never against a
//! re-reading of the formula.
//!
//! `golden/rule_coverage.jsonl`, `sla_breaches.jsonl`, `retention_candidates.jsonl`, `retention_policies.jsonl`
//! and `evidence_cutoffs.jsonl` are written by
//! `java -Duser.language=en -Duser.country=US vectispire-rust/parity/Maintenance.java`, which runs
//! vectispire-common's `RuleCoverage` (with `BundledRules.expected()`), `PolicyGate`'s coverage violation,
//! `RetentionPolicy.prunable` and `EvidenceRetention.cutoff`, and vectispire-core's `IssueSignals.slaBreach`,
//! copied verbatim. The verdict's reason is what `POST /api/v1/gate` answers a pipeline, the breach's message
//! what a SOC reads: both are contracts.
//!
//! **Two uncovered ecosystems come out in an order the JVM salts per start** (`Set.copyOf`, then
//! `List.copyOf`): the cases carry the members sorted, and the sentence of the run that generated them. A
//! single ecosystem is compared byte for byte; several, as the same members in the sentence Java writes
//! around them, Rust's being the sorted order — one of those the JVM writes.

#![expect(clippy::expect_used)]

mod golden;

use serde::Deserialize;
use vectispire_domain::gate::{self, GatePolicy, GateRule, Observation};
use vectispire_domain::issue::Severity;
use vectispire_domain::retention::{Candidate, RetentionPolicy, evidence_cutoff};
use vectispire_domain::rule_set::uncovered_ecosystems;
use vectispire_domain::rules::StoredFile;
use vectispire_domain::siem::{LateIssue, SecurityEventType, sla_breach};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::{Duration, Instant};

const PREFIX: &str = "no installed rule covers ";
const SUFFIX: &str = " \u{2014} this target's code was not examined";

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("an instant")
}

/// The reason `POST /gate` gives under a policy applying the coverage rule, if it fails on it.
fn reason(uncovered: &[String]) -> Option<String> {
    let policy = GatePolicy {
        fail_on_uncovered_languages: true,
        ..GatePolicy::BUILT_IN
    };
    let verdict = gate::evaluate(&[], &policy, uncovered, Some(Observation::Ok));
    assert_eq!(verdict.passed, uncovered.is_empty());
    verdict
        .violations
        .iter()
        .find(|violation| violation.rule == GateRule::Coverage)
        .map(|violation| {
            assert_eq!(violation.issue_id, None, "no issue stands behind it");
            violation.reason.clone()
        })
}

/// `RuleCoverage.assess` over the active rule files and the inventory's package types, and the gate's sentence.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Coverage {
    active_files: Vec<RuleFile>,
    package_types: Vec<String>,
    uncovered_sorted: Vec<String>,
    /// Two members or more come out in the order this JVM start salted.
    reason_as_this_run_wrote_it: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RuleFile {
    path: String,
    original_name: Option<String>,
}

#[test]
fn the_ecosystems_a_verdict_names_are_the_jvms() {
    let ran = golden::run(
        "rule_coverage.jsonl",
        include_str!("golden/rule_coverage.jsonl"),
        |case: &Coverage, _, diffs| {
            let files: Vec<StoredFile> = case
                .active_files
                .iter()
                .map(|file| StoredFile {
                    path: file.path.clone(),
                    original_name: file.original_name.clone(),
                    content: Some(String::new()),
                })
                .collect();
            let uncovered = uncovered_ecosystems(&files, &case.package_types);
            diffs.eq("uncoveredSorted", &uncovered, &case.uncovered_sorted);
            let ours = reason(&uncovered);
            match (&case.reason_as_this_run_wrote_it, &ours) {
                (None, None) => {}
                (Some(java), Some(ours)) if case.uncovered_sorted.len() < 2 => {
                    diffs.text("reason", ours, java)
                }
                (Some(java), Some(ours)) => {
                    let listed = java
                        .strip_prefix(PREFIX)
                        .and_then(|rest| rest.strip_suffix(SUFFIX));
                    let Some(listed) = listed else {
                        return diffs.note(format!(
                            "reason: the JVM's sentence is not around a list: {java:?}"
                        ));
                    };
                    let mut members: Vec<String> = listed.split(", ").map(str::to_owned).collect();
                    members.sort();
                    diffs.eq("the JVM's members", &members, &case.uncovered_sorted);
                    let sorted = format!("{PREFIX}{}{SUFFIX}", case.uncovered_sorted.join(", "));
                    diffs.text("reason, in the order of the names", ours, &sorted);
                }
                (java, ours) => diffs.note(format!("reason: rust {ours:?}, jvm {java:?}")),
            }
        },
    );
    assert_eq!(ran, 13);
}

/// `IssueSignals.slaBreach`: the instant the event is stamped with and the message a SOC reads.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Breach {
    severity: String,
    issue: i64,
    identifier: Option<String>,
    window_days: i64,
    first_seen: String,
    due_at: String,
    message: String,
}

#[test]
fn a_breach_is_stamped_and_told_as_the_jvm_tells_it() {
    let ran = golden::run(
        "sla_breaches.jsonl",
        include_str!("golden/sla_breaches.jsonl"),
        |case: &Breach, _, diffs| {
            let severity = Severity::from_wire(&case.severity.to_lowercase()).expect("a severity");
            let window = Duration::days(case.window_days);
            let first_seen = at(&case.first_seen);
            let issue = LateIssue {
                id: case.issue,
                identifier: case.identifier.clone(),
                package_name: Some("openssl".to_owned()),
                first_seen_at: first_seen,
                target: Some(ScanTarget::Repository(RepositoryId(12))),
            };
            let event = sla_breach(&issue, severity, window, first_seen + window);
            diffs.eq("type", event.event_type(), SecurityEventType::SlaBreached);
            diffs.eq("dueAt", event.timestamp(), at(&case.due_at));
            diffs.eq(
                "dueAt as written",
                event.timestamp().java_string(),
                case.due_at.clone(),
            );
            diffs.eq("message", event.message(), Some(case.message.as_str()));
        },
    );
    assert_eq!(ran, 4);
}

/// A scan whose payload the retention rule may drop, newest first as the query hands them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Scan {
    scan_id: i64,
    target: String,
    created_at: String,
}

/// `RetentionPolicy(keepPerTarget, maxAgeDays).prunable(candidates, now)`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Retention {
    now: String,
    keep_per_target: i64,
    max_age_days: i64,
    prunable: Vec<i64>,
}

#[test]
fn the_payloads_dropped_are_the_jvms() {
    let candidates: Vec<Candidate> = golden::cases::<Scan>(
        "retention_candidates.jsonl",
        include_str!("golden/retention_candidates.jsonl"),
    )
    .into_iter()
    .map(|(_, scan)| Candidate {
        scan_id: scan.scan_id,
        target: match scan.target.split_once(':') {
            Some(("repository", id)) => {
                ScanTarget::Repository(RepositoryId(id.parse().expect("an id")))
            }
            Some(("container", id)) => {
                ScanTarget::Container(ContainerId(id.parse().expect("an id")))
            }
            _ => panic!("a target: {}", scan.target),
        },
        created_at: at(&scan.created_at),
    })
    .collect();
    assert_eq!(candidates.len(), 21);
    let ran = golden::run(
        "retention_policies.jsonl",
        include_str!("golden/retention_policies.jsonl"),
        |case: &Retention, _, diffs| {
            let policy = RetentionPolicy::of(case.keep_per_target, case.max_age_days);
            diffs.eq(
                "prunable",
                policy.prunable(&candidates, at(&case.now)),
                case.prunable.clone(),
            );
        },
    );
    assert_eq!(ran, 6);
}

/// `EvidenceRetention.cutoff(retentionDays, now)`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Evidence {
    now: String,
    retention_days: i64,
    cutoff: Option<String>,
}

#[test]
fn the_evidence_window_is_the_jvms() {
    let ran = golden::run(
        "evidence_cutoffs.jsonl",
        include_str!("golden/evidence_cutoffs.jsonl"),
        |case: &Evidence, _, diffs| {
            let cutoff =
                evidence_cutoff(case.retention_days, at(&case.now)).map(Instant::java_string);
            diffs.eq("cutoff", cutoff, case.cutoff.clone());
        },
    );
    assert_eq!(ran, 4);
}
