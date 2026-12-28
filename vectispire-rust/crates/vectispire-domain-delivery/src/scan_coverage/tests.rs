#![allow(clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::forges::ForgeEdition;
use crate::forges::ForgeKind;
use crate::forges::discovery::{DiscoveryReason, UnreadableNamespace};
use vectispire_kernel::ids::{ContainerId, RepositoryId};

fn at(day: u8) -> Instant {
    Instant::utc(2026, 12, day, 12, 0, 0).expect("a date")
}

fn now() -> Instant {
    at(31)
}

fn window_start() -> Instant {
    now() - Duration::days(DEFAULT_STALE_AFTER_DAYS)
}

fn seen(success: Option<u8>, failure: Option<u8>) -> ScannerSightings {
    ScannerSightings {
        last_success: success.map(at),
        last_failure: failure.map(at),
    }
}

fn repository(id: i64) -> NamedTarget {
    NamedTarget {
        target: ScanTarget::Repository(RepositoryId(id)),
        name: format!("repo-{id}"),
        location: format!("https://git.example/r{id}.git"),
    }
}

#[test]
fn a_success_in_the_window_is_current_whatever_failed_before() {
    let coverage = scanner_coverage(Scanner::Gitleaks, seen(Some(20), Some(10)), window_start());
    assert_eq!(coverage.state, ScannerState::Current);
    assert_eq!(coverage.last_outcome, Some(Outcome::Succeeded));
}

#[test]
fn a_failure_is_never_read_as_a_success() {
    // The step failed every time: absent, never "ran and found nothing".
    let coverage = scanner_coverage(Scanner::Semgrep, seen(None, Some(30)), window_start());
    assert_eq!(coverage.state, ScannerState::Failing);
    assert_eq!(coverage.last_outcome, Some(Outcome::Failed));
    assert_eq!(coverage.last_success_at, None);
}

#[test]
fn a_scanner_never_run_is_neither_failing_nor_current() {
    let coverage = scanner_coverage(Scanner::Checkov, seen(None, None), window_start());
    assert_eq!(coverage.state, ScannerState::NeverRun);
    assert_eq!(coverage.last_outcome, None);
}

#[test]
fn an_old_success_is_stale_and_a_failure_after_it_is_failing() {
    let window_start = now() - Duration::days(10);
    assert_eq!(
        scanner_coverage(Scanner::Grype, seen(Some(1), None), window_start).state,
        ScannerState::Stale
    );
    assert_eq!(
        scanner_coverage(Scanner::Grype, seen(Some(1), Some(2)), window_start).state,
        ScannerState::Failing
    );
    // A success after the failure, still before the window: stale, the latest attempt succeeded.
    assert_eq!(
        scanner_coverage(Scanner::Grype, seen(Some(3), Some(2)), window_start).state,
        ScannerState::Stale
    );
}

#[test]
fn a_success_and_a_failure_at_one_instant_read_as_a_failure() {
    let coverage = scanner_coverage(Scanner::Syft, seen(Some(5), Some(5)), window_start());
    assert_eq!(coverage.last_outcome, Some(Outcome::Failed));
}

#[test]
fn each_scanner_is_judged_apart() {
    let mut scanners = HashMap::new();
    scanners.insert(Scanner::Syft, seen(Some(30), None));
    scanners.insert(Scanner::Grype, seen(Some(30), None));
    scanners.insert(Scanner::Gitleaks, seen(None, Some(30)));
    scanners.insert(Scanner::Semgrep, seen(Some(30), None));
    let sightings = TargetSightings {
        last_scan: Some(at(30)),
        scanners,
    };
    let coverage = target_coverage(&repository(1), Some(&sightings), window_start());
    let state = |scanner| {
        coverage
            .scanners
            .iter()
            .find(|s| s.scanner == scanner)
            .expect("listed")
            .state
    };
    assert_eq!(state(Scanner::Grype), ScannerState::Current);
    assert_eq!(state(Scanner::Gitleaks), ScannerState::Failing);
    assert_eq!(state(Scanner::Checkov), ScannerState::NeverRun);
    assert_eq!(coverage.flags, vec![Flag::ScannerNeverRun, Flag::Failing]);
}

#[test]
fn a_target_never_scanned_is_flagged_so_and_lists_its_scanners_never_run() {
    let coverage = target_coverage(&repository(2), None, window_start());
    assert_eq!(coverage.flags, vec![Flag::NeverScanned]);
    assert_eq!(coverage.scanners.len(), 5);
    assert!(
        coverage
            .scanners
            .iter()
            .all(|s| s.state == ScannerState::NeverRun)
    );
}

#[test]
fn an_image_is_judged_on_the_cataloguer_and_the_matcher_alone() {
    let image = NamedTarget {
        target: ScanTarget::Container(ContainerId(3)),
        name: "nginx:1".to_owned(),
        location: "nginx:1".to_owned(),
    };
    let mut scanners = HashMap::new();
    scanners.insert(Scanner::Syft, seen(Some(30), None));
    scanners.insert(Scanner::Grype, seen(Some(30), None));
    let coverage = target_coverage(
        &image,
        Some(&TargetSightings {
            last_scan: Some(at(30)),
            scanners,
        }),
        window_start(),
    );
    assert!(coverage.flags.is_empty(), "{:?}", coverage.flags);
    assert_eq!(coverage.scanners.len(), 2);
}

#[test]
fn the_counts_cover_every_target_and_the_filter_only_the_page() {
    let targets = vec![repository(1), repository(2), repository(3)];
    let mut sightings = HashMap::new();
    let mut all_current = HashMap::new();
    for scanner in scanners_of(TargetKind::Repository) {
        all_current.insert(*scanner, seen(Some(30), None));
    }
    sightings.insert(
        targets[0].target,
        TargetSightings {
            last_scan: Some(at(30)),
            scanners: all_current,
        },
    );
    let covered = coverage(&targets, &sightings, now(), DEFAULT_STALE_AFTER_DAYS);
    let window = ListWindow::with_default(None, None, 100).expect("a window");
    let report = report(
        covered,
        Some(StateFilter::NeverScanned),
        window,
        now(),
        DEFAULT_STALE_AFTER_DAYS,
    );
    assert_eq!(report.counts.targets, 3);
    assert_eq!(report.counts.covered, 1);
    assert_eq!(report.counts.never_scanned, 2);
    assert_eq!(report.total, 2);
    assert_eq!(
        report.items.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![2, 3]
    );
}

#[test]
fn the_window_is_read_and_bounded() {
    assert_eq!(stale_after_days(None), Ok(DEFAULT_STALE_AFTER_DAYS));
    assert_eq!(stale_after_days(Some(7)), Ok(7));
    assert!(stale_after_days(Some(0)).is_err());
    assert!(stale_after_days(Some(MAX_STALE_AFTER_DAYS + 1)).is_err());
}

#[test]
fn the_csv_has_a_row_per_scanner_and_neutralises_formulas() {
    let mut named = repository(9);
    named.name = "=HYPERLINK(\"x\")".to_owned();
    let csv = targets_csv(&[target_coverage(&named, None, window_start())]);
    let lines: Vec<&str> = csv.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 6, "{csv}");
    assert!(lines[1].contains("'=HYPERLINK"), "{csv}");
    assert!(lines[1].contains("never_scanned"));
    assert!(lines[1].contains(",syft,never_run,"));
}

fn connection() -> StoredConnection {
    StoredConnection {
        id: uuid::Uuid::nil(),
        name: "forge".to_owned(),
        kind: ForgeKind::Gitlab,
        edition: ForgeEdition::GitlabSelfManaged,
        base_url: "https://gitlab.example".to_owned(),
        owner: None,
        internal_network: false,
        ca_pem: None,
        sealed_token: String::new(),
        credential_kind: "personal".to_owned(),
        scopes: None,
        can_write: None,
        token_expires_at: None,
        forge_version: None,
        probed_at: at(1),
        created_at: at(1),
        created_by: "admin".to_owned(),
        updated_at: at(1),
        updated_by: "admin".to_owned(),
    }
}

fn run(state: DiscoveryState, finished: u8) -> ForgeDiscoveryView {
    ForgeDiscoveryView {
        id: 4,
        connection_id: uuid::Uuid::nil(),
        state,
        reason: None,
        detail: None,
        requested_at: at(finished),
        requested_by: "admin".to_owned(),
        attempts: 1,
        started_at: Some(at(finished)),
        finished_at: Some(at(finished)),
        namespaces_seen: 1,
        repositories_seen: 2,
        repositories_skipped: 0,
        requests_made: 2,
        rate_limit_wait_seconds: 0,
        rate_limit_reset_at: None,
        new_count: None,
        changed_count: None,
        gone_count: None,
        unreadable_namespaces: Vec::new(),
    }
}

fn listed(path: &str) -> ForgeRepositoryView {
    ForgeRepositoryView {
        id: 1,
        connection_id: uuid::Uuid::nil(),
        forge_id: path.to_owned(),
        full_path: path.to_owned(),
        namespace_path: "group".to_owned(),
        personal: false,
        name: path.to_owned(),
        default_branch: Some("main".to_owned()),
        archived: Some(false),
        fork: Some(false),
        visibility: None,
        last_activity_at: None,
        language: None,
        tracked_branches: None,
        branches_asked: None,
        branches_read_activity_at: None,
        size_bytes: None,
        http_url: None,
        ssh_url: None,
        web_url: None,
        first_seen_by: 4,
        first_seen_at: at(1),
        last_seen_by: 4,
        last_seen_at: at(1),
        changed_by: None,
        change_summary: None,
        gone_by: None,
        gone_at: None,
    }
}

#[test]
fn a_completed_listing_names_what_no_target_files() {
    let inventory = inventory(
        ConnectionListing {
            connection: connection(),
            finished: Some(run(DiscoveryState::Completed, 30)),
            in_progress: false,
            repositories: vec![(listed("group/b"), false), (listed("group/a"), true)],
        },
        window_start(),
    );
    assert_eq!(inventory.status, InventoryStatus::Complete);
    assert_eq!(inventory.listed, Some(2));
    let missing = inventory.missing.expect("known");
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].full_path, "group/b");
    assert!(!inventory.listing_stale);
}

#[test]
fn a_forge_that_did_not_answer_is_unknown_never_complete() {
    let mut failed = run(DiscoveryState::Failed, 30);
    failed.reason = Some(DiscoveryReason::ForgeUnavailable);
    failed.detail = Some("connection refused".to_owned());
    let inventory = inventory(
        ConnectionListing {
            connection: connection(),
            finished: Some(failed),
            in_progress: false,
            repositories: Vec::new(),
        },
        window_start(),
    );
    assert_eq!(inventory.status, InventoryStatus::Unknown);
    assert_eq!(inventory.missing, None, "unknown is not an empty list");
    assert_eq!(
        inventory.reason.as_deref(),
        Some("forge_unavailable: connection refused")
    );
    let never = super::inventory(
        ConnectionListing {
            connection: connection(),
            finished: None,
            in_progress: true,
            repositories: Vec::new(),
        },
        window_start(),
    );
    assert_eq!(never.status, InventoryStatus::Unknown);
    assert_eq!(never.missing, None);
    assert!(never.listing_in_progress);
}

#[test]
fn a_listing_short_of_some_namespaces_is_incomplete_and_an_old_one_stale() {
    let mut completed = run(DiscoveryState::Completed, 1);
    completed.unreadable_namespaces = vec![UnreadableNamespace {
        path: Some("secret".to_owned()),
        reason: "403".to_owned(),
    }];
    let inventory = inventory(
        ConnectionListing {
            connection: connection(),
            finished: Some(completed),
            in_progress: false,
            repositories: vec![(listed("group/a"), false)],
        },
        now() - Duration::days(10),
    );
    assert_eq!(inventory.status, InventoryStatus::Incomplete);
    assert!(inventory.listing_stale);
    assert_eq!(inventory.missing.map(|m| m.len()), Some(1));
}

#[test]
fn the_inventory_csv_keeps_a_row_for_an_unknown_forge() {
    let report = ForgeInventoryReport {
        generated_at: now(),
        stale_after_days: 30,
        forges: vec![inventory(
            ConnectionListing {
                connection: connection(),
                finished: None,
                in_progress: false,
                repositories: Vec::new(),
            },
            window_start(),
        )],
    };
    let csv = forges_csv(&report);
    let lines: Vec<&str> = csv.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 2, "{csv}");
    assert!(lines[1].contains(",unknown,"));
}
