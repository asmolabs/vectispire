//! A project's and a solution's scorecard against values the JVM computed — never against a re-reading of
//! the formula.
//!
//! `golden/scorecards.jsonl` is written by `java vectispire-rust/parity/Scorecards.java`, which runs
//! vectispire-common's `CandidateScore` and `SecurityScorecard` and vectispire-core's
//! `SecurityScorecardService.getScopeScorecard` (its `Terms`, `card`, coverage cap and weakest link), copied
//! verbatim, over 406 scopes — six written by hand (nothing filed, nothing observed, ties at the exploited
//! cap, a cap at the observed share, closed and resolved rows in any case, a null state and severity) and
//! 400 drawn from a fixed seed (`seeded-000`…). The card is the `scorecard` member of
//! `GET /api/v1/projects/{id}/compliance` and `GET /api/v1/solutions/{id}/compliance`, CI/CD contracts: compared
//! to the byte as Jackson writes it.

#![allow(clippy::expect_used)]

mod golden;

use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::scope::{Scope, ScopeKind};
use vectispire_domain::scorecard::{GradingRow, Names, ScopeReads, TargetRow, scope_card};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::lenient::Lenient;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    scope: ScopeIn,
    overdue: i64,
    targets: Vec<Target>,
    /// The scorecard as Jackson writes it, read byte for byte through `golden::Line::raw`.
    #[serde(rename = "card")]
    _card: serde::de::IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeIn {
    kind: String,
    id: i64,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Target {
    kind: String,
    id: i64,
    disallowed_licences: u64,
    completed_scan: bool,
    rows: Vec<Row>,
}

/// A grading row as the issue query groups it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    severity: Option<String>,
    kev: bool,
    state: Option<String>,
    count: u64,
}

#[test]
fn every_scope_card_is_the_jvm_s_to_the_byte() {
    let ran = golden::run(
        "scorecards.jsonl",
        include_str!("golden/scorecards.jsonl"),
        |case: &Case, line, diffs| {
            let mut reads = ScopeReads {
                overdue: case.overdue,
                ..ScopeReads::default()
            };
            let mut names = HashMap::new();
            let mut targets = BTreeSet::new();
            for t in &case.targets {
                let (target, prefix) = match t.kind.as_str() {
                    "container" => (ScanTarget::Container(ContainerId(t.id)), "image"),
                    "repository" => (ScanTarget::Repository(RepositoryId(t.id)), "repo"),
                    other => panic!("a target kind: {other}"),
                };
                targets.insert(target);
                names.insert(target, format!("{prefix}-{}", t.id));
                reads.violations.insert(target, t.disallowed_licences);
                if t.completed_scan {
                    reads.completed.insert(target);
                }
                reads.rows.extend(t.rows.iter().map(|row| TargetRow {
                    target: Some(target),
                    row: GradingRow {
                        severity: row.severity.as_deref().map(Lenient::read),
                        kev: row.kev,
                        state: row.state.as_deref().map(Lenient::read),
                        count: row.count,
                    },
                }));
            }
            reads.names = Names(names);
            let scope = Scope {
                kind: ScopeKind::from_wire(&case.scope.kind).expect("a kind"),
                id: case.scope.id,
                name: case.scope.name.clone(),
                targets,
                partial: false,
            };
            let card = serde_json::to_string(&scope_card(&scope, &reads)).expect("serializes");
            diffs.text("card", &card, line.raw("card"));
        },
    );
    assert_eq!(ran, 406);
}
