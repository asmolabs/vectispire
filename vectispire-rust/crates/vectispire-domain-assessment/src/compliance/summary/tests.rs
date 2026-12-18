//! The rule decided on 2026-12-16: a target is observed from its last successful scan within the
//! freshness window, whatever failed or started after it.

use super::*;
use crate::compliance::engine::PasswordAccounts;

const REPOSITORY: ScanTarget = ScanTarget::Repository(RepositoryId(7));
const OTHER: ScanTarget = ScanTarget::Repository(RepositoryId(8));

fn now() -> Instant {
    Instant::utc(2026, 12, 16, 12, 0, 0).expect("instant")
}

fn scan(id: i64, status: ScanStatus, days_ago: i64) -> LatestScan {
    LatestScan {
        id,
        status,
        created_at: now() - Duration::days(days_ago),
    }
}

/// What storage reads for one target whose scans are given oldest first.
fn history(input: &mut OverviewInput, target: ScanTarget, scans: &[LatestScan]) {
    input.targets.push((target, format!("{target:?}")));
    if let Some(newest) = scans.last() {
        input.latest_scans.insert(target, *newest);
    }
    if let Some(finished) = scans.iter().rev().find(|s| !s.status.is_in_flight()) {
        input.latest_finished.insert(target, *finished);
    }
    if let Some(success) = scans
        .iter()
        .rev()
        .find(|s| s.status == ScanStatus::Completed)
    {
        input.last_success.insert(target, *success);
    }
}

fn estate(input: &OverviewInput, freshness_days: i32) -> Estate {
    Estate {
        postures: overview(input).expect("no rule set to read"),
        open: Vec::new(),
        overdue: Vec::new(),
        resolved: Vec::new(),
        with_inventory: BTreeSet::new(),
        freshness_days,
        audit_chain_valid: true,
        platform: Platform {
            encryption_configured: true,
            external_kms: false,
            audit_mirror_configured: false,
            four_eyes_required: true,
            single_sign_on_configured: false,
            password_login_open: true,
            password_accounts: PasswordAccounts::default(),
        },
        now: now(),
    }
}

fn one(scans: &[LatestScan], freshness_days: i32) -> ComplianceSummary {
    let mut input = OverviewInput::default();
    history(&mut input, REPOSITORY, scans);
    estate(&input, freshness_days).summary(SummaryScope::Estate)
}

fn measured(summary: &ComplianceSummary) -> bool {
    summary
        .evaluations
        .iter()
        .any(|e| e.overall_status.measured())
}

#[test]
fn a_failed_scan_after_a_success_does_not_erase_the_observation() {
    let summary = one(
        &[
            scan(1, ScanStatus::Completed, 4),
            scan(2, ScanStatus::Failed, 0),
        ],
        30,
    );
    assert_eq!(summary.observed_targets, 1);
    assert_eq!(summary.fresh_targets, 1);
    // The backlog is the success's and holds under the policy: the target counts as passing, though
    // the gate itself still refuses a verdict on the failed scan.
    assert_eq!(summary.passing_gate_targets, 1);
    assert!(measured(&summary));
    let row = &summary.targets[0];
    assert!(row.observed);
    assert_eq!(row.gate_status, "FAILED");
    assert_ne!(row.overall_status, Status::NoData);
    // The failed attempt is shown beside the measurement, not hidden behind it.
    assert_eq!(row.last_success_at, Some(now() - Duration::days(4)));
    assert_eq!(row.last_scan_status, Some(ScanStatus::Failed));
    assert_eq!(row.last_scan_at, Some(now()));
}

#[test]
fn a_running_scan_after_a_success_does_not_erase_the_observation() {
    for in_flight in [ScanStatus::Pending, ScanStatus::Scanning] {
        let summary = one(
            &[scan(1, ScanStatus::Completed, 4), scan(2, in_flight, 0)],
            30,
        );
        assert_eq!(summary.fresh_targets, 1, "{in_flight:?}");
        assert_eq!(summary.passing_gate_targets, 1, "{in_flight:?}");
        assert!(summary.targets[0].observed, "{in_flight:?}");
        assert_eq!(summary.targets[0].gate_status, "SCANNING");
    }
}

#[test]
fn a_success_older_than_the_window_is_not_an_observation() {
    let summary = one(
        &[
            scan(1, ScanStatus::Completed, 45),
            scan(2, ScanStatus::Failed, 1),
        ],
        30,
    );
    // Scanned once, so not "never scanned" — but nothing within the window measures it.
    assert_eq!(summary.observed_targets, 1);
    assert_eq!(summary.fresh_targets, 0);
    assert_eq!(summary.passing_gate_targets, 0);
    assert!(!measured(&summary));
    let row = &summary.targets[0];
    assert!(!row.observed);
    assert_eq!(row.overall_status, Status::NoData);
    assert!(row.framework_scores.is_empty());
    assert_eq!(row.last_success_at, Some(now() - Duration::days(45)));
    let details = &summary.evaluations[0].controls[0].details;
    assert!(
        details.contains("has a successful scan within the last 30 days"),
        "{details}"
    );
}

#[test]
fn the_window_s_edge_is_inside_and_zero_disables_it() {
    let at_the_edge = one(&[scan(1, ScanStatus::Completed, 30)], 30);
    assert_eq!(at_the_edge.fresh_targets, 1);
    let past_it = one(&[scan(1, ScanStatus::Completed, 31)], 30);
    assert_eq!(past_it.fresh_targets, 0);
    let uncapped = one(
        &[
            scan(1, ScanStatus::Completed, 400),
            scan(2, ScanStatus::Failed, 1),
        ],
        0,
    );
    assert_eq!(uncapped.fresh_targets, 1);
    assert!(uncapped.targets[0].observed);
}

#[test]
fn scans_that_all_failed_or_never_finished_observe_nothing() {
    for scans in [
        &[][..],
        &[
            scan(1, ScanStatus::Failed, 2),
            scan(2, ScanStatus::Failed, 1),
        ],
        &[scan(1, ScanStatus::Scanning, 0)],
    ] {
        // Whatever the window: no success is no observation.
        for window in [30, 0] {
            let summary = one(scans, window);
            assert_eq!(summary.observed_targets, 0, "{scans:?}");
            assert_eq!(summary.fresh_targets, 0, "{scans:?}");
            assert_eq!(summary.passing_gate_targets, 0, "{scans:?}");
            assert!(!summary.targets[0].observed, "{scans:?}");
            assert_eq!(summary.targets[0].last_success_at, None);
            let details = &summary.evaluations[0].controls[0].details;
            assert!(
                details.contains("has ever been scanned successfully"),
                "{details}"
            );
        }
    }
}

#[test]
fn an_observed_target_whose_backlog_breaks_the_policy_does_not_pass() {
    let mut input = OverviewInput::default();
    history(
        &mut input,
        REPOSITORY,
        &[
            scan(1, ScanStatus::Completed, 4),
            scan(2, ScanStatus::Failed, 0),
        ],
    );
    input.open_issues.insert(
        REPOSITORY,
        vec![GateIssue {
            id: 1,
            open: true,
            kind: Some(FindingType::Vulnerability),
            severity: Severity::Critical,
            identifier: Some("CVE-2026-0001".to_owned()),
            package_name: None,
            fix_versions: None,
            kev: false,
            triage: None,
        }],
    );
    let summary = estate(&input, 30).summary(SummaryScope::Estate);
    assert_eq!(summary.fresh_targets, 1);
    assert_eq!(summary.passing_gate_targets, 0);
}

#[test]
fn a_targeted_summary_reads_the_target_s_own_observation_not_the_estate_s() {
    let mut input = OverviewInput::default();
    history(
        &mut input,
        REPOSITORY,
        &[scan(1, ScanStatus::Completed, 45)],
    );
    history(&mut input, OTHER, &[scan(2, ScanStatus::Completed, 1)]);
    let estate = estate(&input, 30);

    let whole = estate.summary(SummaryScope::Estate);
    assert_eq!(whole.observed_targets, 2);
    assert_eq!(whole.fresh_targets, 1);
    let details = &whole.evaluations[0].controls[0].details;
    assert!(
        details.contains(
            "covers 1/2 target(s) observed within 30 days — 1 target(s) were last scanned more than 30 days ago"
        ),
        "{details}"
    );

    // Another target's fresh scan once made this one read as observed.
    let stale = estate.summary(SummaryScope::Target(REPOSITORY));
    assert_eq!(stale.fresh_targets, 0);
    assert!(!measured(&stale));
    let current = estate.summary(SummaryScope::Target(OTHER));
    assert_eq!(current.fresh_targets, 1);
    assert!(measured(&current));
}
