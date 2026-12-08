//! The gate's coverage rule and the hourly housekeeping against values the JVM computed — never against a
//! re-reading of the formula.
//!
//! Everything below the test functions is the output of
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

#![allow(clippy::expect_used, clippy::type_complexity)]

use vectispire_domain::gate::{self, GatePolicy, GateRule, Observation};
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::issue::Severity;
use vectispire_domain::retention::{Candidate, RetentionPolicy, evidence_cutoff};
use vectispire_domain::rule_set::uncovered_ecosystems;
use vectispire_domain::rules::StoredFile;
use vectispire_domain::siem::{LateIssue, SecurityEventType, sla_breach};
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget};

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

#[test]
fn the_ecosystems_a_verdict_names_are_the_jvms() {
    for (name, active, purls, expected, java_reason) in COVERAGE {
        let files: Vec<StoredFile> = active
            .iter()
            .map(|(path, original)| StoredFile {
                path: (*path).to_owned(),
                original_name: original.map(str::to_owned),
                content: Some(String::new()),
            })
            .collect();
        let purls: Vec<String> = purls.iter().map(|p| (*p).to_owned()).collect();
        let uncovered = uncovered_ecosystems(&files, &purls);
        assert_eq!(uncovered, *expected, "{name}: the uncovered ecosystems");

        let ours = reason(&uncovered);
        match (java_reason, &ours) {
            (None, None) => {}
            (Some(java), Some(ours)) if expected.len() < 2 => assert_eq!(ours, java, "{name}"),
            (Some(java), Some(ours)) => {
                let members = |sentence: &str| {
                    let listed = sentence
                        .strip_prefix(PREFIX)
                        .and_then(|rest| rest.strip_suffix(SUFFIX))
                        .expect("Java's sentence around the list");
                    let mut members: Vec<String> = listed.split(", ").map(str::to_owned).collect();
                    members.sort();
                    members
                };
                assert_eq!(members(java), *expected, "{name}: the JVM's members");
                assert_eq!(
                    *ours,
                    format!("{PREFIX}{}{SUFFIX}", expected.join(", ")),
                    "{name}: in the order of their names"
                );
            }
            (java, ours) => panic!("{name}: Java {java:?}, Rust {ours:?}"),
        }
    }
}

#[test]
fn a_breach_is_stamped_and_told_as_the_jvm_tells_it() {
    for (severity, id, identifier, days, first_seen, due_at, message) in BREACHES {
        let severity = Severity::from_wire(&severity.to_lowercase()).expect("a severity");
        let window = Duration::days(*days);
        let first_seen = at(first_seen);
        let issue = LateIssue {
            id: *id,
            // The case "null" is an issue with no identifier: Java concatenates the null.
            identifier: (*identifier != "null").then(|| (*identifier).to_owned()),
            package_name: Some("openssl".to_owned()),
            first_seen_at: first_seen,
            target: Some(ScanTarget::Repository(RepositoryId(12))),
        };
        let event = sla_breach(&issue, severity, window, first_seen + window);
        assert_eq!(event.event_type(), SecurityEventType::SlaBreached);
        assert_eq!(
            event.timestamp(),
            at(due_at),
            "{id}: stamped when the window closed"
        );
        assert_eq!(event.timestamp().java_string(), *due_at);
        assert_eq!(event.message(), *message, "{id}");
    }
}

#[test]
fn the_payloads_dropped_are_the_jvms() {
    let now = at("2026-12-08T12:00:00Z");
    let candidates: Vec<Candidate> = CANDIDATES
        .iter()
        .map(|(id, target, created_at)| Candidate {
            scan_id: *id,
            target: match target.split_once(':') {
                Some(("repository", id)) => {
                    ScanTarget::Repository(RepositoryId(id.parse().expect("an id")))
                }
                Some(("container", id)) => {
                    ScanTarget::Container(ContainerId(id.parse().expect("an id")))
                }
                _ => panic!("{target}"),
            },
            created_at: at(created_at),
        })
        .collect();
    for (keep, days, prunable) in POLICIES {
        assert_eq!(
            RetentionPolicy::of(*keep, *days).prunable(&candidates, now),
            *prunable,
            "keep {keep}, {days} days"
        );
    }
}

#[test]
fn the_evidence_window_is_the_jvms() {
    let now = at("2026-12-08T12:00:00Z");
    for (days, cutoff) in EVIDENCE {
        assert_eq!(
            evidence_cutoff(*days, now)
                .map(Instant::java_string)
                .as_deref(),
            *cutoff,
            "{days} days"
        );
    }
}

// ---- java -Duser.language=en -Duser.country=US vectispire-rust/parity/Maintenance.java ----

type CoverageCase = (
    &'static str,
    &'static [(&'static str, Option<&'static str>)],
    &'static [&'static str],
    &'static [&'static str],
    Option<&'static str>,
);

// (case, active files (path, original name), package types, uncovered sorted, reason as this JVM run wrote it)
const COVERAGE: &[CoverageCase] = &[
    ("bundled_only", &[], &["pkg:npm/", "pkg:maven/"], &[], None),
    (
        "no_inventory",
        &[("rule-0001.yaml", Some("java/sqli.yaml"))],
        &[],
        &[],
        None,
    ),
    (
        "one_gap",
        &[("rule-0001.yaml", Some("java/sqli.yaml"))],
        &["pkg:maven/", "pkg:npm/", "pkg:deb/", ""],
        &["npm"],
        Some("no installed rule covers npm \u{2014} this target's code was not examined"),
    ),
    (
        "covered",
        &[("rule-0001.yaml", Some("java/sqli.yaml"))],
        &["pkg:gradle/", "pkg:deb/"],
        &[],
        None,
    ),
    (
        "upper_case_type",
        &[("rule-0001.yaml", Some("java/sqli.yaml"))],
        &["pkg:NPM/"],
        &["npm"],
        Some("no installed rule covers npm \u{2014} this target's code was not examined"),
    ),
    (
        "backslashes_and_case",
        &[("rule-0002.yaml", Some("Go\\net\\ssrf.yaml"))],
        &["pkg:golang/", "pkg:go/", "pkg:maven/"],
        &["maven"],
        Some("no installed rule covers maven \u{2014} this target's code was not examined"),
    ),
    (
        "flat_name_is_no_language",
        &[("rule-0003.yaml", Some("flat.yaml"))],
        &["pkg:npm/"],
        &[],
        None,
    ),
    (
        "nbsp_is_a_language",
        &[("rule-0004.yaml", Some("\u{a0}/x.yaml"))],
        &["pkg:npm/"],
        &["npm"],
        Some("no installed rule covers npm \u{2014} this target's code was not examined"),
    ),
    (
        "em_space_segment_dropped",
        &[("rule-0005.yaml", Some("JAVASCRIPT/\u{2003}/xss.yaml"))],
        &["pkg:npm/", "pkg:pypi/"],
        &[],
        None,
    ),
    (
        "two_segments_read_as_a_language",
        &[("rule-0006.yaml", Some("ruby/x.yaml"))],
        &["pkg:gem/", "pkg:cargo/"],
        &["cargo"],
        Some("no installed rule covers cargo \u{2014} this target's code was not examined"),
    ),
    (
        "blank_first_segment",
        &[("rule-0007.yaml", Some(" /php/x.yaml"))],
        &["pkg:composer/", "pkg:nuget/"],
        &["nuget"],
        Some("no installed rule covers nuget \u{2014} this target's code was not examined"),
    ),
    (
        "slash_first",
        &[("rule-0001.yaml", Some("java/sqli.yaml"))],
        &["pkg:/npm", "pkg:npm", "npm/"],
        &[],
        None,
    ),
    (
        "many",
        &[("rule-0001.yaml", Some("java/sqli.yaml"))],
        &[
            "pkg:npm/",
            "pkg:pypi/",
            "pkg:golang/",
            "pkg:cargo/",
            "pkg:nuget/",
            "pkg:composer/",
            "pkg:gem/",
        ],
        &["cargo", "composer", "gem", "golang", "npm", "nuget"],
        Some(
            "no installed rule covers composer, npm, nuget, cargo, golang, gem \u{2014} this target's code was not examined",
        ),
    ),
];

// (severity name, issue, identifier, window days, first seen, due at, message)
const BREACHES: &[(&str, i64, &str, i64, &str, &str, Option<&str>)] = &[
    (
        "CRITICAL",
        7,
        "CVE-2026-1",
        15,
        "2026-09-19T10:00:00Z",
        "2026-10-04T10:00:00Z",
        Some(
            "CRITICAL issue 7 (CVE-2026-1) passed its 15-day remediation deadline, open since 2026-09-19T10:00:00Z",
        ),
    ),
    (
        "HIGH",
        12,
        "GHSA-xxxx",
        30,
        "2026-08-01T00:00:00.120Z",
        "2026-08-31T00:00:00.120Z",
        Some(
            "HIGH issue 12 (GHSA-xxxx) passed its 30-day remediation deadline, open since 2026-08-01T00:00:00.120Z",
        ),
    ),
    (
        "MEDIUM",
        3,
        "aws-key",
        90,
        "2026-05-02T03:04:05.000006Z",
        "2026-07-31T03:04:05.000006Z",
        Some(
            "MEDIUM issue 3 (aws-key) passed its 90-day remediation deadline, open since 2026-05-02T03:04:05.000006Z",
        ),
    ),
    (
        "LOW",
        99,
        "null",
        180,
        "2026-01-31T23:59:59.999999999Z",
        "2026-07-30T23:59:59.999999999Z",
        Some(
            "LOW issue 99 (null) passed its 180-day remediation deadline, open since 2026-01-31T23:59:59.999999999Z",
        ),
    ),
];

// candidates (id, target, created at), newest first
const CANDIDATES: &[(i64, &str, &str)] = &[
    (100, "repository:1", "2026-12-08T12:00:00Z"),
    (99, "container:1", "2026-12-08T12:00:00Z"),
    (98, "repository:1", "2026-11-28T12:00:00Z"),
    (97, "repository:1", "2026-11-18T12:00:00Z"),
    (96, "container:1", "2026-11-18T12:00:00Z"),
    (95, "repository:1", "2026-11-08T12:00:00Z"),
    (94, "repository:1", "2026-10-29T12:00:00Z"),
    (93, "container:1", "2026-10-29T12:00:00Z"),
    (92, "repository:1", "2026-10-19T12:00:00Z"),
    (91, "repository:1", "2026-10-09T12:00:00Z"),
    (90, "container:1", "2026-10-09T12:00:00Z"),
    (89, "repository:1", "2026-09-29T12:00:00Z"),
    (88, "repository:1", "2026-09-19T12:00:00Z"),
    (87, "container:1", "2026-09-19T12:00:00Z"),
    (86, "repository:1", "2026-09-09T12:00:00Z"),
    (85, "repository:1", "2026-08-30T12:00:00Z"),
    (84, "container:1", "2026-08-30T12:00:00Z"),
    (83, "repository:1", "2026-08-20T12:00:00Z"),
    (82, "repository:1", "2026-08-10T12:00:00Z"),
    (81, "container:1", "2026-08-10T12:00:00Z"),
    (1, "repository:2", "2025-11-03T12:00:00Z"),
];

// (keep per target, max age days, prunable ids)
const POLICIES: &[(i64, i64, &[i64])] = &[
    (10, 90, &[85, 83, 82]),
    (0, 90, &[86, 85, 84, 83, 82, 81, 1]),
    (
        3,
        0,
        &[95, 94, 92, 91, 90, 89, 88, 87, 86, 85, 84, 83, 82, 81],
    ),
    (0, 0, &[]),
    (
        2,
        30,
        &[95, 94, 93, 92, 91, 90, 89, 88, 87, 86, 85, 84, 83, 82, 81],
    ),
    (100, 1, &[]),
];

// (evidence_retention_days, cutoff)
const EVIDENCE: &[(i64, Option<&str>)] = &[
    (400, Some("2025-11-03T12:00:00Z")),
    (1, Some("2026-12-07T12:00:00Z")),
    (0, None),
    (-5, None),
];
