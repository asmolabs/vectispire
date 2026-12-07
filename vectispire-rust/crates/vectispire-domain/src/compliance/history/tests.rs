//! `ComplianceHistoryTest`, carried, and the capture's decision.

use super::*;

const ISO: Framework = Framework::Iso27001;

fn snapshot(period: &str, score: i32, targets: i32) -> ComplianceSnapshot {
    ComplianceSnapshot {
        period: period.to_owned(),
        framework: ISO,
        score,
        status: Status::Partial,
        targets,
        observed: targets,
        fresh: targets,
        freshness_days: 30,
        end_of_life_enabled: true,
        code_analysis_reaches: true,
        controls_total: 4,
        controls_declared: 4,
        soa_findings: 0,
        captured_at: Instant::EPOCH,
    }
}

fn last(snapshots: &[ComplianceSnapshot]) -> Step {
    series(ISO, snapshots)
        .steps
        .last()
        .cloned()
        .expect("a step")
}

#[test]
fn growth_is_not_regression_and_shrinking_is_not_progress() {
    let grew = last(&[snapshot("2026-07", 90, 10), snapshot("2026-08", 71, 14)]);
    assert_eq!(grew.delta, -19);
    assert_eq!(grew.movement, Movement::EstateGrew);
    assert!(
        grew.because.contains("4 target(s) more"),
        "{}",
        grew.because
    );
    let shrank = last(&[snapshot("2026-07", 60, 14), snapshot("2026-08", 88, 9)]);
    assert_eq!(shrank.movement, Movement::EstateShrank);
}

#[test]
fn a_rule_change_is_named_rather_than_attributed_to_the_estate() {
    let after = ComplianceSnapshot {
        score: 64,
        fresh: 4,
        freshness_days: 7,
        ..snapshot("2026-08", 64, 10)
    };
    let step = last(&[snapshot("2026-07", 90, 10), after]);
    assert_eq!(step.movement, Movement::RulesChanged);
    assert!(
        step.because.contains("freshness window moved from 30 to 7"),
        "{}",
        step.because
    );
}

#[test]
fn the_work_is_the_work_only_when_nothing_else_moved_and_one_point_is_noise() {
    let improved = last(&[snapshot("2026-07", 60, 10), snapshot("2026-08", 78, 10)]);
    assert_eq!(improved.movement, Movement::Improved);
    assert!(improved.because.contains("This one is the work"));
    assert_eq!(
        last(&[snapshot("2026-07", 74, 10), snapshot("2026-08", 75, 10)]).movement,
        Movement::Steady
    );
    assert_eq!(
        last(&[snapshot("2026-07", 74, 10), snapshot("2026-08", 72, 10)]).because,
        "Same estate, same rules, 2 points down."
    );
}

#[test]
fn the_first_capture_is_named_and_one_point_is_not_a_trend() {
    let one = series(ISO, &[snapshot("2026-07", 74, 10)]);
    assert_eq!(one.steps.len(), 1);
    assert_eq!(one.steps[0].movement, Movement::First);
    assert_eq!(one.steps[0].delta, 0);
    assert!(!one.comparable);
}

#[test]
fn a_moving_shape_is_not_a_trend_and_months_are_ordered() {
    assert!(
        !series(
            ISO,
            &[
                snapshot("2026-06", 90, 8),
                snapshot("2026-07", 80, 10),
                snapshot("2026-08", 75, 12)
            ]
        )
        .comparable
    );
    let steady = series(
        ISO,
        &[
            snapshot("2026-08", 88, 10),
            snapshot("2026-06", 70, 10),
            snapshot("2026-07", 80, 10),
        ],
    );
    assert!(steady.comparable);
    assert_eq!(
        steady
            .steps
            .iter()
            .map(|s| s.snapshot.period.as_str())
            .collect::<Vec<_>>(),
        vec!["2026-06", "2026-07", "2026-08"]
    );
}

#[test]
fn another_framework_s_months_are_dropped_and_the_history_lists_captured_frameworks_only() {
    let other = ComplianceSnapshot {
        framework: Framework::Soc2,
        ..snapshot("2026-08", 10, 10)
    };
    let all = [snapshot("2026-08", 80, 10), other];
    assert_eq!(series(ISO, &all).steps.len(), 1);
    assert_eq!(
        history(&all)
            .iter()
            .map(|s| s.framework)
            .collect::<Vec<_>>(),
        vec![Framework::Iso27001, Framework::Soc2]
    );
}

#[test]
fn code_analysis_reaches_only_the_languages_its_rules_read() {
    let python = BTreeSet::from([Language::Python]);
    let java = BTreeSet::from([Language::Java]);
    let evidence = |detected: &BTreeSet<Language>, rules: &BTreeSet<Language>| RepositoryEvidence {
        examined: true,
        examined_code: true,
        detected: Some(detected.clone()),
        analysed_by_rules: Some(rules.clone()),
    };
    assert!(code_analysis_reaches(true, &[evidence(&java, &java)]));
    assert!(
        !code_analysis_reaches(true, &[evidence(&java, &java), evidence(&java, &python)]),
        "a Java tree read by Python rules is not reached"
    );
    assert!(!code_analysis_reaches(false, &[evidence(&java, &java)]));
    let failed = RepositoryEvidence {
        examined: false,
        ..evidence(&java, &python)
    };
    assert!(
        code_analysis_reaches(true, &[evidence(&java, &java), failed.clone()]),
        "a repository not examined is left out, not counted against the rules"
    );
    assert!(
        !code_analysis_reaches(true, &[failed]),
        "nothing read is not reached"
    );
}
