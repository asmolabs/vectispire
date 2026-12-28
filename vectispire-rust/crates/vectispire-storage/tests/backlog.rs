//! Folding a scan's observation into the backlog, against a real server — `VECTISPIRE_TEST_DB_URL`,
//! as `tests/database.rs` describes. Carries Java's `IssueSyncServiceTest`, `IssueSyncDatabaseTest`,
//! `IssueDescriptionTest`, `PluginIngestionDatabaseTest` (the fold's part) and
//! `TriageDuringScanIntegrationTest` (the revision), on both engines.
//!
//! **No skip**: without the URL every test fails.

#![expect(clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::backlog::{Filed, TriageOrigin};
use vectispire_domain::issue::{FindingType, IssueState, Severity, TriageStatus};
use vectispire_domain::observation::{Observation, ObservedFinding};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::backlog::{self, Fold, FoldError};
use vectispire_storage::fixtures::{self, PendingScan};
use vectispire_storage::{Database, Pool};

fn server_url() -> String {
    std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one")
}

async fn migrated(name: &str) -> Database {
    fixtures::migrated_database(&server_url(), &format!("vectispire_rust_backlog_{name}"))
        .await
        .expect("a fresh database")
}

/// Two repositories: the one scanned, and a neighbour whose backlog must never move.
async fn estate(name: &str) -> (Database, ScanTarget, ScanTarget) {
    let db = migrated(name).await;
    let one = fixtures::repository(&db, "https://example.invalid/one.git", "one")
        .await
        .expect("repository");
    let two = fixtures::repository(&db, "https://example.invalid/two.git", "two")
        .await
        .expect("repository");
    (
        db,
        ScanTarget::Repository(RepositoryId(one)),
        ScanTarget::Repository(RepositoryId(two)),
    )
}

fn at(minutes: i64) -> Instant {
    Instant::utc(2026, 12, 3, 9, 0, 0).expect("a date") + Duration::minutes(minutes)
}

async fn scan(db: &Database, target: ScanTarget) -> i64 {
    let (repository, container) = match target {
        ScanTarget::Repository(id) => (Some(id.0), None),
        ScanTarget::Container(id) => (None, Some(id.0)),
    };
    fixtures::pending_scan(
        db,
        &PendingScan {
            repository,
            container,
            required_label: None,
            created_at: at(0),
            not_before: None,
        },
    )
    .await
    .expect("scan")
}

fn vulnerability(identifier: &str) -> ObservedFinding {
    ObservedFinding {
        kind: FindingType::Vulnerability,
        source: "grype".to_owned(),
        identifier: Some(identifier.to_owned()),
        severity: Severity::High,
        package_name: Some("openssl".to_owned()),
        package_version: Some("3.0.0".to_owned()),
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

fn secret(rule: &str, path: &str) -> ObservedFinding {
    ObservedFinding {
        kind: FindingType::Secret,
        source: "gitleaks".to_owned(),
        package_name: None,
        package_version: None,
        file_path: Some(path.to_owned()),
        ..vulnerability(rule)
    }
}

fn plugin(id: &str, rule: &str, file: &str, version: &str) -> ObservedFinding {
    ObservedFinding {
        kind: FindingType::Plugin,
        source: id.to_owned(),
        package_name: None,
        package_version: None,
        file_path: Some(file.to_owned()),
        line: Some(3),
        description: Some(format!("message for {rule}")),
        tool: Some(format!("plugin:{id}")),
        tool_name: Some("the tool".to_owned()),
        tool_version: Some(version.to_owned()),
        ..vulnerability(rule)
    }
}

struct Seen {
    findings: Vec<ObservedFinding>,
    types: Vec<FindingType>,
    tools: Vec<String>,
}

fn looked_for(findings: Vec<ObservedFinding>, types: &[FindingType]) -> Seen {
    Seen {
        findings,
        types: types.to_vec(),
        tools: vec![],
    }
}

fn observation(scan_id: i64, target: ScanTarget, seen: Seen) -> Observation {
    Observation {
        scan_id,
        target,
        findings: seen.findings,
        scanned_types: seen.types.into_iter().collect::<BTreeSet<_>>(),
        scanned_tools: seen.tools.into_iter().collect::<BTreeSet<_>>(),
        descriptions: BTreeMap::new(),
    }
}

/// A scan of `target` that saw `seen`, folded and committed at `now`.
async fn reconcile(db: &Database, target: ScanTarget, seen: Seen, now: Instant) -> Fold {
    let scan_id = scan(db, target).await;
    backlog::fold(db, &observation(scan_id, target, seen), now)
        .await
        .expect("the fold")
}

async fn issues(db: &Database, target: ScanTarget) -> Vec<Filed> {
    backlog::of_target(db, target).await.expect("issues")
}

async fn open_identifiers(db: &Database, target: ScanTarget) -> Vec<String> {
    let mut open: Vec<String> = issues(db, target)
        .await
        .into_iter()
        .filter(|filed| filed.issue.state == IssueState::Open)
        .filter_map(|filed| filed.issue.identifier)
        .collect();
    open.sort();
    open
}

async fn only(db: &Database, target: ScanTarget) -> Filed {
    let mut all = issues(db, target).await;
    assert_eq!(all.len(), 1, "one issue on the target");
    all.remove(0)
}

async fn revision(db: &Database, id: i64) -> i64 {
    fixtures::scalar(db, &format!("select revision from t_issue where id = {id}"))
        .await
        .expect("revision")
}

/// `body` inside a transaction of the test's own, on either engine: `$t` is the `sqlx::Transaction`.
macro_rules! in_transaction {
    ($db:expr, |$t:ident| $body:expr) => {
        match $db.pool() {
            Pool::MySql(pool) => {
                #[allow(
                    unused_mut,
                    clippy::allow_attributes,
                    reason = "not every body writes through it, and an `expect` would fail there"
                )]
                let mut $t = pool.begin().await.expect("a transaction");
                $body
            }
            Pool::Postgres(pool) => {
                #[allow(
                    unused_mut,
                    clippy::allow_attributes,
                    reason = "not every body writes through it, and an `expect` would fail there"
                )]
                let mut $t = pool.begin().await.expect("a transaction");
                $body
            }
        }
    };
}

/// Waits until a statement on this database waits for a row lock — the racing writer has read and
/// is now blocked — never more than ten seconds.
async fn until_blocked(db: &Database) {
    for _ in 0..200 {
        if fixtures::lock_waits(db).await.expect("lock waits") > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the fold never waited for the held row");
}

// ---- creation and refresh ------------------------------------------------------------------------

/// **A suppression written in the source keeps the issue open, and is shown on it.** The scanners used to
/// drop such a finding, and a scan that no longer saw it resolved the issue on a commit. Reported with its
/// mark, the finding has the fingerprint it has without the comment: the issue is the same, its triage
/// with it, and the mark follows what the tree says at each sighting.
#[tokio::test]
async fn a_finding_suppressed_in_source_keeps_its_issue_open_and_marked() {
    let (db, repo, _) = estate("suppressed").await;
    let seen = |mark: Option<&str>| {
        let mut finding = secret("aws-access-token", "app/config.py");
        finding.suppressed_in_source = mark.map(str::to_owned);
        looked_for(vec![finding], &[FindingType::Secret])
    };
    let first = reconcile(&db, repo, seen(None), at(1)).await;
    let id = first.reconciliation.issue_ids[0];
    assert_eq!(only(&db, repo).await.issue.suppressed_in_source, None);

    let waived = reconcile(&db, repo, seen(Some("gitleaks:allow")), at(2)).await;
    assert_eq!(
        (
            waived.reconciliation.created,
            waived.reconciliation.resolved
        ),
        (0, 0)
    );
    assert_eq!(waived.reconciliation.issue_ids, [id], "the same issue");
    let issue = only(&db, repo).await.issue;
    assert_eq!(issue.state, IssueState::Open);
    assert_eq!(
        issue.suppressed_in_source.as_deref(),
        Some("gitleaks:allow")
    );

    // A mark longer than the column is clipped, never a failed write.
    let long = "nosemgrep: ".to_owned() + &"x".repeat(600);
    reconcile(&db, repo, seen(Some(&long)), at(3)).await;
    assert_eq!(
        only(&db, repo)
            .await
            .issue
            .suppressed_in_source
            .map(|m| m.chars().count()),
        Some(500)
    );

    // The comment removed, the mark goes with it.
    reconcile(&db, repo, seen(None), at(4)).await;
    let issue = only(&db, repo).await.issue;
    assert_eq!(
        (issue.state, issue.suppressed_in_source),
        (IssueState::Open, None)
    );
}

#[tokio::test]
async fn a_first_scan_opens_an_issue_per_finding() {
    let (db, repo, _) = estate("first").await;
    let scan_id = scan(&db, repo).await;
    let mut kev = vulnerability("CVE-2");
    kev.kev = true;
    kev.epss_score = Some(0.5);
    kev.direct_dependency = Some(false);
    kev.line = Some(12);
    let mut seen = observation(
        scan_id,
        repo,
        looked_for(
            vec![vulnerability("CVE-1"), kev],
            &[FindingType::Vulnerability],
        ),
    );
    seen.descriptions
        .insert("CVE-1".to_owned(), "An advisory".to_owned());

    let fold = backlog::fold(&db, &seen, at(1)).await.expect("fold");

    assert_eq!(fold.reconciliation.created, 2);
    assert_eq!(fold.reconciliation.still_open, 0);
    assert_eq!(fold.reconciliation.resolved, 0);
    assert_eq!(
        fold.reconciliation.issue_ids,
        fold.new_issues.iter().map(|f| f.id).collect::<Vec<_>>()
    );
    assert_eq!(open_identifiers(&db, repo).await, ["CVE-1", "CVE-2"]);
    let stored = issues(&db, repo).await;
    assert_eq!(
        stored, fold.new_issues,
        "what is returned is what was stored"
    );
    let first = &stored[0].issue;
    assert_eq!(first.times_seen, 1);
    assert_eq!(first.first_seen_scan_id, Some(scan_id));
    assert_eq!(first.last_seen_scan_id, Some(scan_id));
    assert_eq!(first.first_seen_at, at(1));
    assert_eq!(first.triage.status, TriageStatus::UnderReview);
    assert_eq!(first.severity, Severity::High);
    assert_eq!(first.source.as_deref(), Some("grype"));
    assert_eq!(first.description.as_deref(), Some("An advisory"));
    let second = &stored[1].issue;
    assert!(second.kev);
    assert_eq!(second.epss_score, Some(0.5));
    assert_eq!(second.direct_dependency, Some(false));
    assert_eq!(second.line, Some(12));
    assert_eq!(second.description, None);
    assert_eq!(revision(&db, stored[0].id).await, 0);
}

#[tokio::test]
async fn seeing_the_same_finding_again_keeps_one_issue_and_refreshes_it() {
    let (db, repo, _) = estate("again").await;
    let mut enriched = vulnerability("CVE-1");
    enriched.epss_score = Some(0.97);
    enriched.kev = true;
    enriched.direct_dependency = Some(true);
    enriched.owasp_category = Some("A06".to_owned());
    let first = reconcile(
        &db,
        repo,
        looked_for(vec![enriched], &[FindingType::Vulnerability]),
        at(1),
    )
    .await;
    let id = first.new_issues[0].id;

    // An agent of an earlier version, or a container scan: no score, no flag, no OWASP category, no
    // direct-or-transitive; a newer package version and a graver severity.
    let mut bare = vulnerability("CVE-1");
    bare.package_version = Some("3.0.1".to_owned());
    bare.severity = Severity::Critical;
    let scan_id = scan(&db, repo).await;
    let second = backlog::fold(
        &db,
        &observation(
            scan_id,
            repo,
            looked_for(vec![bare], &[FindingType::Vulnerability]),
        ),
        at(2),
    )
    .await
    .expect("fold");

    assert_eq!(second.reconciliation.created, 0);
    assert_eq!(second.reconciliation.still_open, 1);
    assert_eq!(second.reconciliation.issue_ids, [id]);
    assert!(second.new_issues.is_empty());
    let issue = only(&db, repo).await;
    assert_eq!(issue.id, id);
    assert_eq!(issue.issue.times_seen, 2);
    assert_eq!(issue.issue.last_seen_scan_id, Some(scan_id));
    assert_eq!(issue.issue.last_seen_at, at(2));
    assert_eq!(issue.issue.first_seen_at, at(1));
    assert_eq!(issue.issue.package_version.as_deref(), Some("3.0.1"));
    assert_eq!(issue.issue.severity, Severity::Critical);
    assert_eq!(
        issue.issue.epss_score,
        Some(0.97),
        "an absent score erases nothing"
    );
    assert!(
        issue.issue.kev,
        "false does not un-flag an exploited vulnerability"
    );
    assert_eq!(issue.issue.direct_dependency, Some(true));
    assert_eq!(issue.issue.owasp_category.as_deref(), Some("A06"));
    assert_eq!(
        revision(&db, id).await,
        1,
        "the fold raises the revision it writes"
    );
}

#[tokio::test]
async fn one_issue_however_many_times_the_scan_saw_it() {
    let (db, repo, _) = estate("twice").await;
    let fold = reconcile(
        &db,
        repo,
        looked_for(
            vec![
                vulnerability("CVE-1"),
                vulnerability("CVE-2"),
                vulnerability("CVE-1"),
            ],
            &[FindingType::Vulnerability],
        ),
        at(1),
    )
    .await;

    assert_eq!(fold.reconciliation.created, 2);
    let [a, b, c] = fold.reconciliation.issue_ids[..] else {
        panic!("one id per finding: {:?}", fold.reconciliation.issue_ids)
    };
    assert_eq!(a, c);
    assert_ne!(a, b);
    assert_eq!(issues(&db, repo).await.len(), 2);
}

#[tokio::test]
async fn the_description_prefers_the_advisory_and_is_only_given_to_an_issue_without_one() {
    let (db, repo, _) = estate("description").await;
    let mut leak = secret("generic-api-key", "a.env");
    leak.description = Some("Detected a Generic API Key".to_owned());
    let mut plain = vulnerability("CVE-1");
    plain.description = None;
    reconcile(&db, repo, looked_for(vec![leak.clone(), plain], &[]), at(1)).await;
    let stored = issues(&db, repo).await;
    assert_eq!(
        stored[0].issue.description.as_deref(),
        Some("Detected a Generic API Key"),
        "the scanner's sentence, when no advisory exists"
    );
    assert_eq!(stored[1].issue.description, None);

    // An advisory arrives: it fills the issue that had nothing, and leaves the one that had text.
    let scan_id = scan(&db, repo).await;
    let mut seen = observation(
        scan_id,
        repo,
        looked_for(vec![leak, vulnerability("CVE-1")], &[]),
    );
    seen.descriptions
        .insert("CVE-1".to_owned(), "The advisory".to_owned());
    seen.descriptions
        .insert("generic-api-key".to_owned(), "Another advisory".to_owned());
    backlog::fold(&db, &seen, at(2)).await.expect("fold");
    let stored = issues(&db, repo).await;
    assert_eq!(
        stored[0].issue.description.as_deref(),
        Some("Detected a Generic API Key")
    );
    assert_eq!(stored[1].issue.description.as_deref(), Some("The advisory"));
}

#[tokio::test]
async fn an_oversized_value_is_stored_clipped_and_the_issue_keeps_the_whole_values_identity() {
    let (db, repo, _) = estate("clipped").await;
    let identifier = format!("RULE-{}", "i".repeat(300));
    let purl = format!("pkg:npm/{}", "p".repeat(600));
    let path = format!("src/{}Main.java", "d/".repeat(400));
    let mut long = vulnerability(&identifier);
    long.purl = Some(purl.clone());
    long.file_path = Some(path.clone());
    long.fix_versions = Some(format!("1.{}", "0".repeat(400)));
    long.link = Some(format!("https://advisories.example/{}", "l".repeat(600)));
    let fold = reconcile(
        &db,
        repo,
        looked_for(vec![long.clone()], &[FindingType::Vulnerability]),
        at(1),
    )
    .await;

    let issue = only(&db, repo).await.issue;
    let whole = vectispire_domain::backlog::fingerprint_of(repo, &long).expect("fingerprint");
    assert_eq!(issue.fingerprint, whole.as_str());
    assert_eq!(issue.identifier.map(|v| v.len()), Some(255));
    assert_eq!(issue.purl.map(|v| v.len()), Some(255));
    assert_eq!(issue.file_path.map(|v| v.len()), Some(500));
    assert_eq!(issue.fix_versions.map(|v| v.len()), Some(255));
    assert_eq!(issue.link.map(|v| v.len()), Some(500));

    let again = reconcile(
        &db,
        repo,
        looked_for(vec![long], &[FindingType::Vulnerability]),
        at(2),
    )
    .await;
    assert_eq!(again.reconciliation.created, 0);
    assert_eq!(
        again.reconciliation.issue_ids,
        fold.reconciliation.issue_ids
    );
    assert_eq!(only(&db, repo).await.issue.times_seen, 2);

    // Two findings that differ only past the column stay two issues.
    let shared = format!("RULE-{}", "s".repeat(300));
    let two = reconcile(
        &db,
        repo,
        looked_for(
            vec![
                vulnerability(&format!("{shared}-a")),
                vulnerability(&format!("{shared}-b")),
            ],
            &[],
        ),
        at(3),
    )
    .await;
    assert_eq!(two.reconciliation.created, 2);
}

// ---- resolution (decision 0007) -------------------------------------------------------------------

#[tokio::test]
async fn a_scan_that_looked_and_did_not_find_resolves_what_it_looked_for() {
    let (db, repo, _) = estate("resolves").await;
    reconcile(
        &db,
        repo,
        looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        at(1),
    )
    .await;

    let fold = reconcile(
        &db,
        repo,
        looked_for(vec![], &[FindingType::Vulnerability]),
        at(91),
    )
    .await;

    assert_eq!(fold.reconciliation.resolved, 1);
    assert!(open_identifiers(&db, repo).await.is_empty());
    let issue = only(&db, repo).await;
    assert_eq!(issue.issue.state, IssueState::Resolved);
    assert_eq!(issue.issue.resolved_at, Some(at(91)));
    assert_eq!(issue.issue.resolution_seconds, Some(90 * 60));
    assert_eq!(revision(&db, issue.id).await, 1);
    assert!(
        backlog::triage_history(&db, issue.id)
            .await
            .expect("history")
            .is_empty(),
        "a resolution leaves no entry: the issue's own instant carries it"
    );
}

#[tokio::test]
async fn a_type_nobody_looked_at_keeps_its_issues() {
    let (db, repo, _) = estate("unscanned").await;
    reconcile(
        &db,
        repo,
        looked_for(
            vec![vulnerability("CVE-1"), secret("aws-access-token", "a.env")],
            &[FindingType::Vulnerability, FindingType::Secret],
        ),
        at(1),
    )
    .await;

    // The whole of decision 0007: a scan whose secrets step failed declares no secret type, and
    // reports no secret — those issues must survive it untouched, while the vulnerability it looked
    // for and did not find is resolved.
    let fold = reconcile(
        &db,
        repo,
        looked_for(vec![], &[FindingType::Vulnerability]),
        at(2),
    )
    .await;
    assert_eq!(fold.reconciliation.resolved, 1);
    assert_eq!(open_identifiers(&db, repo).await, ["aws-access-token"]);

    // A scan that looked at nothing resolves nothing.
    let nothing = reconcile(&db, repo, looked_for(vec![], &[]), at(3)).await;
    assert_eq!(nothing.reconciliation.resolved, 0);
    assert_eq!(open_identifiers(&db, repo).await, ["aws-access-token"]);
}

#[tokio::test]
async fn one_targets_scan_never_resolves_another_targets_backlog() {
    let (db, repo, other) = estate("targets").await;
    let image = ScanTarget::Container(ContainerId(
        fixtures::container(&db, "alpine", "3.20")
            .await
            .expect("container"),
    ));
    for target in [repo, other, image] {
        reconcile(
            &db,
            target,
            looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
            at(1),
        )
        .await;
    }
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_issue")
            .await
            .unwrap(),
        3
    );

    let fold = reconcile(
        &db,
        repo,
        looked_for(vec![], &[FindingType::Vulnerability]),
        at(2),
    )
    .await;
    assert_eq!(fold.reconciliation.resolved, 1);
    assert!(open_identifiers(&db, repo).await.is_empty());
    assert_eq!(open_identifiers(&db, other).await, ["CVE-1"]);
    assert_eq!(open_identifiers(&db, image).await, ["CVE-1"]);

    let fold = reconcile(
        &db,
        image,
        looked_for(vec![], &[FindingType::Vulnerability]),
        at(3),
    )
    .await;
    assert_eq!(fold.reconciliation.resolved, 1);
    assert_eq!(open_identifiers(&db, other).await, ["CVE-1"]);
}

// ---- plugins: resolved by tool, never by type -----------------------------------------------------

fn tools(findings: Vec<ObservedFinding>, reported: &[&str]) -> Seen {
    Seen {
        findings,
        types: vec![],
        tools: reported.iter().map(|id| format!("plugin:{id}")).collect(),
    }
}

async fn open_of_tool(db: &Database, target: ScanTarget, tool: &str) -> usize {
    issues(db, target)
        .await
        .iter()
        .filter(|f| f.issue.tool.as_deref() == Some(tool) && f.issue.state == IssueState::Open)
        .count()
}

#[tokio::test]
async fn an_empty_report_resolves_that_plugins_issues_and_only_that_plugins() {
    let (db, repo, _) = estate("plugin_scope").await;
    let first = reconcile(
        &db,
        repo,
        tools(
            vec![
                plugin("acme-lint", "ACME001", "src/a.py", "1.0"),
                plugin("other", "OTHER1", "src/a.py", "1.0"),
            ],
            &["acme-lint", "other"],
        ),
        at(1),
    )
    .await;
    assert_eq!(first.reconciliation.created, 2);
    let stored = issues(&db, repo).await;
    assert!(stored.iter().all(|f| f.issue.kind == FindingType::Plugin));
    assert_eq!(stored[0].issue.source.as_deref(), Some("acme-lint"));
    assert_eq!(stored[0].issue.tool_name.as_deref(), Some("the tool"));

    let fold = reconcile(
        &db,
        repo,
        tools(
            vec![plugin("other", "OTHER1", "src/a.py", "1.0")],
            &["acme-lint", "other"],
        ),
        at(2),
    )
    .await;
    assert_eq!(fold.reconciliation.resolved, 1);
    assert_eq!(open_of_tool(&db, repo, "plugin:acme-lint").await, 0);
    assert_eq!(open_of_tool(&db, repo, "plugin:other").await, 1);
}

#[tokio::test]
async fn a_plugin_that_did_not_report_and_a_scan_naming_the_plugin_type_resolve_nothing() {
    let (db, repo, _) = estate("plugin_type").await;
    reconcile(
        &db,
        repo,
        tools(
            vec![
                plugin("acme-lint", "ACME001", "src/a.py", "1.0"),
                plugin("flaky", "FLAKY1", "src/b.py", "1.0"),
            ],
            &["acme-lint", "flaky"],
        ),
        at(1),
    )
    .await;

    // Not applicable, or failed: not among the tools that reported.
    let absent = reconcile(&db, repo, tools(vec![], &[]), at(2)).await;
    assert_eq!(absent.reconciliation.resolved, 0);
    // A caller naming the tool-scoped types as scanned: never resolved by type.
    let by_type = reconcile(
        &db,
        repo,
        looked_for(vec![], &[FindingType::Plugin, FindingType::Imported]),
        at(3),
    )
    .await;
    assert_eq!(by_type.reconciliation.resolved, 0);
    // Every scanner ran, no plugin.
    let scanners = reconcile(
        &db,
        repo,
        looked_for(
            vec![],
            &[
                FindingType::Sast,
                FindingType::Secret,
                FindingType::Iac,
                FindingType::Vulnerability,
            ],
        ),
        at(4),
    )
    .await;
    assert_eq!(scanners.reconciliation.resolved, 0);
    assert_eq!(open_of_tool(&db, repo, "plugin:acme-lint").await, 1);
    assert_eq!(open_of_tool(&db, repo, "plugin:flaky").await, 1);
}

#[tokio::test]
async fn a_new_plugin_version_keeps_the_identity_and_the_triage_and_a_rename_is_a_new_identity() {
    let (db, repo, _) = estate("plugin_version").await;
    let first = reconcile(
        &db,
        repo,
        tools(
            vec![plugin("acme-lint", "ACME001", "src/a.py", "1.0")],
            &["acme-lint"],
        ),
        at(1),
    )
    .await;
    let id = first.new_issues[0].id;
    fixtures::triage(
        &db,
        id,
        "not_affected",
        Some("code_not_reachable"),
        "alice",
        at(1),
    )
    .await
    .expect("triage");

    let second = reconcile(
        &db,
        repo,
        tools(
            vec![plugin("acme-lint", "ACME001", "src/a.py", "2.0")],
            &["acme-lint"],
        ),
        at(2),
    )
    .await;
    assert_eq!(second.reconciliation.created, 0);
    assert_eq!(second.reconciliation.resolved, 0);
    let issue = only(&db, repo).await;
    assert_eq!(issue.id, id);
    assert_eq!(issue.issue.triage.status, TriageStatus::NotAffected);
    assert_eq!(issue.issue.tool_version.as_deref(), Some("2.0"));
    assert_eq!(issue.issue.times_seen, 2);

    // Renamed: a new identity; the old one resolves only when the old id reports clean.
    reconcile(
        &db,
        repo,
        tools(
            vec![plugin("acme-lint-2", "ACME001", "src/a.py", "1.0")],
            &["acme-lint-2"],
        ),
        at(3),
    )
    .await;
    assert_eq!(open_of_tool(&db, repo, "plugin:acme-lint").await, 1);
    assert_eq!(open_of_tool(&db, repo, "plugin:acme-lint-2").await, 1);
}

#[tokio::test]
async fn an_import_and_a_plugin_never_touch_each_others_issues() {
    let (db, repo, _) = estate("plugin_import").await;
    let imported = ObservedFinding {
        kind: FindingType::Imported,
        tool: Some("import:ci/acme-lint".to_owned()),
        ..plugin("acme-lint", "ACME001", "src/a.py", "1.0")
    };
    let both = reconcile(
        &db,
        repo,
        tools(
            vec![plugin("acme-lint", "ACME001", "src/a.py", "1.0"), imported],
            &["acme-lint"],
        ),
        at(1),
    )
    .await;
    assert_eq!(
        both.reconciliation.created, 2,
        "same rule and file, two tools: two identities"
    );

    let cleared = reconcile(
        &db,
        repo,
        Seen {
            findings: vec![],
            types: vec![],
            tools: vec!["import:ci/acme-lint".to_owned()],
        },
        at(2),
    )
    .await;
    assert_eq!(cleared.reconciliation.resolved, 1);
    assert_eq!(open_of_tool(&db, repo, "import:ci/acme-lint").await, 0);
    assert_eq!(open_of_tool(&db, repo, "plugin:acme-lint").await, 1);
}

#[tokio::test]
async fn a_tool_scoped_finding_without_its_tool_is_refused_and_nothing_is_written() {
    let (db, repo, _) = estate("no_tool").await;
    let mut orphan = plugin("acme-lint", "ACME001", "src/a.py", "1.0");
    orphan.tool = None;
    let scan_id = scan(&db, repo).await;
    let refused = backlog::fold(
        &db,
        &observation(
            scan_id,
            repo,
            looked_for(vec![vulnerability("CVE-1"), orphan], &[]),
        ),
        at(1),
    )
    .await;
    assert!(matches!(refused, Err(FoldError::Finding(_))), "{refused:?}");
    assert!(issues(&db, repo).await.is_empty());
}

// ---- reopening and the triage history -------------------------------------------------------------

#[tokio::test]
async fn a_fixed_issue_that_comes_back_is_reopened_under_review_and_the_history_says_so() {
    let (db, repo, _) = estate("reopen_fixed").await;
    let first = reconcile(
        &db,
        repo,
        looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        at(1),
    )
    .await;
    let id = first.new_issues[0].id;
    fixtures::triage(&db, id, "fixed", Some("code_not_present"), "alice", at(2))
        .await
        .expect("triage");
    reconcile(
        &db,
        repo,
        looked_for(vec![], &[FindingType::Vulnerability]),
        at(3),
    )
    .await;
    assert_eq!(only(&db, repo).await.issue.resolved_at, Some(at(3)));

    let third_scan = scan(&db, repo).await;
    let back = backlog::fold(
        &db,
        &observation(
            third_scan,
            repo,
            looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        ),
        at(4),
    )
    .await
    .expect("fold");

    assert_eq!(back.reconciliation.reopened, 1);
    assert_eq!(back.reconciliation.still_open, 0);
    assert_eq!(back.reconciliation.created, 0);
    assert_eq!(back.reopened_issues.len(), 1);
    let issue = only(&db, repo).await;
    assert_eq!(back.reopened_issues[0], issue);
    assert_eq!(issue.issue.state, IssueState::Open);
    assert_eq!(issue.issue.resolved_at, None);
    assert_eq!(issue.issue.resolution_seconds, None);
    // The fact just contradicted "fixed": cleared, with who decided it and why.
    assert_eq!(issue.issue.triage.status, TriageStatus::UnderReview);
    assert_eq!(issue.issue.triage.triaged_by, None);
    assert_eq!(issue.issue.triage.triaged_at, None);
    assert_eq!(issue.issue.triage.justification, None);

    let history = backlog::triage_history(&db, id).await.expect("history");
    assert_eq!(history.len(), 1);
    let entry = &history[0];
    assert_eq!(entry.origin, TriageOrigin::Reopening);
    assert_eq!(
        entry.from_status,
        TriageStatus::Fixed,
        "the decision the return contradicted"
    );
    assert_eq!(entry.to_status, TriageStatus::UnderReview);
    assert_eq!(entry.justification, None);
    assert_eq!(
        entry.previous_resolved_at,
        Some(at(3)),
        "the resolution it ended"
    );
    assert_eq!(
        entry.scan_id,
        Some(third_scan),
        "the scan that saw it again"
    );
    assert_eq!(entry.occurred_at, at(4));
    assert_eq!(
        fixtures::scalar(
            &db,
            &format!("select count(*) from t_issue_triage_event where issue_id = {id} and actor is null and comment is null")
        )
        .await
        .unwrap(),
        1,
        "nobody decided"
    );

    // A fold that reopens nothing writes nothing.
    reconcile(
        &db,
        repo,
        looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        at(5),
    )
    .await;
    assert_eq!(backlog::triage_history(&db, id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_judgement_survives_the_return_and_is_recorded_as_kept() {
    let (db, repo, _) = estate("reopen_kept").await;
    let first = reconcile(
        &db,
        repo,
        looked_for(
            vec![vulnerability("CVE-1"), vulnerability("CVE-2")],
            &[FindingType::Vulnerability],
        ),
        at(1),
    )
    .await;
    let (not_affected, will_not_fix) = (first.new_issues[0].id, first.new_issues[1].id);
    fixtures::triage(
        &db,
        not_affected,
        "not_affected",
        Some("component_not_present"),
        "alice",
        at(2),
    )
    .await
    .unwrap();
    fixtures::triage(&db, will_not_fix, "will_not_fix", None, "bob", at(2))
        .await
        .unwrap();
    reconcile(
        &db,
        repo,
        looked_for(vec![], &[FindingType::Vulnerability]),
        at(3),
    )
    .await;

    let back = reconcile(
        &db,
        repo,
        looked_for(
            vec![vulnerability("CVE-1"), vulnerability("CVE-2")],
            &[FindingType::Vulnerability],
        ),
        at(4),
    )
    .await;
    assert_eq!(back.reconciliation.reopened, 2);

    let stored = issues(&db, repo).await;
    assert_eq!(stored[0].issue.triage.status, TriageStatus::NotAffected);
    assert_eq!(
        stored[0].issue.triage.justification.as_deref(),
        Some("component_not_present")
    );
    assert_eq!(stored[0].issue.triage.triaged_by.as_deref(), Some("alice"));
    assert_eq!(stored[1].issue.triage.status, TriageStatus::WillNotFix);
    assert_eq!(stored[1].issue.triage.triaged_by.as_deref(), Some("bob"));

    let history = backlog::triage_history(&db, not_affected).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].from_status, TriageStatus::NotAffected);
    assert_eq!(history[0].to_status, TriageStatus::NotAffected);
    assert_eq!(
        history[0].justification.as_deref(),
        Some("component_not_present")
    );
}

#[tokio::test]
async fn a_triage_on_an_open_issue_is_kept_by_every_scan_that_sees_it() {
    let (db, repo, _) = estate("triage_kept").await;
    let first = reconcile(
        &db,
        repo,
        looked_for(
            vec![vulnerability("CVE-1"), vulnerability("CVE-2")],
            &[FindingType::Vulnerability],
        ),
        at(1),
    )
    .await;
    fixtures::triage(
        &db,
        first.new_issues[0].id,
        "will_not_fix",
        None,
        "alice",
        at(2),
    )
    .await
    .unwrap();
    fixtures::triage(
        &db,
        first.new_issues[1].id,
        "not_affected",
        Some("vulnerable_code_not_present"),
        "bob",
        at(2),
    )
    .await
    .unwrap();

    let again = reconcile(
        &db,
        repo,
        looked_for(
            vec![vulnerability("CVE-1"), vulnerability("CVE-2")],
            &[FindingType::Vulnerability],
        ),
        at(3),
    )
    .await;
    assert_eq!(again.reconciliation.still_open, 2);
    assert_eq!(again.reconciliation.reopened, 0);
    let stored = issues(&db, repo).await;
    assert_eq!(stored[0].issue.triage.status, TriageStatus::WillNotFix);
    assert_eq!(stored[0].issue.triage.triaged_at, Some(at(2)));
    assert_eq!(stored[1].issue.triage.status, TriageStatus::NotAffected);
    assert_eq!(
        stored[1].issue.triage.justification.as_deref(),
        Some("vulnerable_code_not_present")
    );
    for filed in &stored {
        assert!(
            backlog::triage_history(&db, filed.id)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

// ---- leaks: what the caller hands to the SIEM -----------------------------------------------------

#[tokio::test]
async fn a_new_high_secret_is_a_leak_once_and_never_again() {
    let (db, repo, _) = estate("leaks").await;
    let mut minor = secret("generic-api-key", "b.env");
    minor.severity = Severity::Medium;
    let mut critical = vulnerability("CVE-1");
    critical.severity = Severity::Critical;
    let leak = secret("aws-access-token", "config/prod.env");
    let first = reconcile(
        &db,
        repo,
        looked_for(
            vec![leak.clone(), leak.clone(), minor, critical],
            &[FindingType::Secret],
        ),
        at(1),
    )
    .await;
    let leaks: Vec<_> = first.leaks().collect();
    assert_eq!(leaks.len(), 1);
    assert_eq!(
        leaks[0].issue.identifier.as_deref(),
        Some("aws-access-token")
    );
    assert_eq!(leaks[0].issue.file_path.as_deref(), Some("config/prod.env"));

    let again = reconcile(
        &db,
        repo,
        looked_for(vec![leak.clone()], &[FindingType::Secret]),
        at(2),
    )
    .await;
    assert_eq!(again.leaks().count(), 0);
    reconcile(&db, repo, looked_for(vec![], &[FindingType::Secret]), at(3)).await;
    let back = reconcile(
        &db,
        repo,
        looked_for(vec![leak], &[FindingType::Secret]),
        at(4),
    )
    .await;
    assert_eq!(back.reconciliation.reopened, 1);
    assert_eq!(
        back.leaks().count(),
        0,
        "a leak come back reopens its issue, it is not announced again"
    );
}

// ---- size -----------------------------------------------------------------------------------------

#[tokio::test]
async fn two_thousand_five_hundred_findings_fold_in_batches() {
    let (db, repo, _) = estate("batches").await;
    let findings: Vec<ObservedFinding> = (0..2_500)
        .map(|n| vulnerability(&format!("CVE-2026-{n:05}")))
        .collect();

    let first = reconcile(
        &db,
        repo,
        looked_for(findings.clone(), &[FindingType::Vulnerability]),
        at(1),
    )
    .await;
    assert_eq!(first.reconciliation.created, 2_500);
    let ids = first.reconciliation.issue_ids.clone();
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 2_500);

    // Past the first batch of 1,000, every one is found again — not created beside itself.
    let second = reconcile(
        &db,
        repo,
        looked_for(findings.clone(), &[FindingType::Vulnerability]),
        at(2),
    )
    .await;
    assert_eq!(second.reconciliation.created, 0);
    assert_eq!(second.reconciliation.still_open, 2_500);
    assert_eq!(second.reconciliation.issue_ids, ids);

    let third = reconcile(
        &db,
        repo,
        looked_for(findings[..1_250].to_vec(), &[FindingType::Vulnerability]),
        at(3),
    )
    .await;
    assert_eq!(third.reconciliation.still_open, 1_250);
    assert_eq!(third.reconciliation.resolved, 1_250);
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_issue where state = 'open'")
            .await
            .unwrap(),
        1_250
    );
}

// ---- the caller's transaction, and the revision ---------------------------------------------------

#[tokio::test]
async fn a_fold_in_a_transaction_that_rolls_back_writes_nothing() {
    let (db, repo, _) = estate("rollback").await;
    reconcile(
        &db,
        repo,
        looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        at(1),
    )
    .await;
    let before = only(&db, repo).await;
    let scan_id = scan(&db, repo).await;
    let seen = observation(
        scan_id,
        repo,
        looked_for(vec![vulnerability("CVE-2")], &[FindingType::Vulnerability]),
    );

    in_transaction!(db, |transaction| {
        let fold = backlog::fold_in(&mut transaction, &seen, at(2))
            .await
            .expect("fold");
        assert_eq!(fold.reconciliation.created, 1);
        assert_eq!(fold.reconciliation.resolved, 1);
        transaction.rollback().await.expect("rollback");
    });

    assert_eq!(
        only(&db, repo).await,
        before,
        "the scan rolled back: its fold with it"
    );
}

/// The issue's revision moved between the fold's read and its write — a person's triage committed
/// meanwhile: the fold is refused, writes nothing, and the person's decision stands.
#[tokio::test]
async fn a_triage_committed_while_the_fold_writes_refuses_the_fold() {
    let (db, repo, _) = estate("revision").await;
    let first = reconcile(
        &db,
        repo,
        looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        at(1),
    )
    .await;
    let id = first.new_issues[0].id;
    let scan_id = scan(&db, repo).await;
    let seen = observation(
        scan_id,
        repo,
        looked_for(
            vec![vulnerability("CVE-1"), vulnerability("CVE-2")],
            &[FindingType::Vulnerability],
        ),
    );

    let held = fixtures::triage_held(&db, id, "affected", "alice")
        .await
        .expect("held");
    let folding = {
        let (db, seen) = (db.clone(), seen.clone());
        tokio::spawn(async move {
            in_transaction!(db, |transaction| {
                // Reads the issue at revision 0, then waits on the person's row lock to write it.
                let outcome = backlog::fold_in(&mut transaction, &seen, at(2)).await;
                if outcome.is_ok() {
                    transaction.commit().await.expect("commit");
                }
                outcome
            })
        })
    };
    until_blocked(&db).await;
    held.commit().await.expect("the person's triage commits");

    let refused = folding.await.expect("the task");
    assert!(
        matches!(refused, Err(FoldError::IssueChanged { issue_id }) if issue_id == id),
        "{refused:?}"
    );
    assert!(
        refused
            .as_ref()
            .err()
            .is_some_and(FoldError::changed_meanwhile)
    );
    let issue = only(&db, repo).await;
    assert_eq!(
        issue.issue.triage.status,
        TriageStatus::Affected,
        "the person's decision stands"
    );
    assert_eq!(issue.issue.triage.triaged_by.as_deref(), Some("alice"));
    assert_eq!(issue.issue.times_seen, 1, "the fold wrote nothing");
    assert_eq!(revision(&db, id).await, 1);
}

/// The same race through [`backlog::fold`], which folds again from what is committed: the scan
/// completes, and the person's triage is kept.
#[tokio::test]
async fn the_fold_folds_again_after_a_triage_and_keeps_it() {
    let (db, repo, _) = estate("refold").await;
    let first = reconcile(
        &db,
        repo,
        looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        at(1),
    )
    .await;
    let id = first.new_issues[0].id;
    let scan_id = scan(&db, repo).await;
    let seen = observation(
        scan_id,
        repo,
        looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
    );

    let held = fixtures::triage_held(&db, id, "not_affected", "alice")
        .await
        .expect("held");
    let folding = {
        let (db, seen) = (db.clone(), seen.clone());
        tokio::spawn(async move { backlog::fold(&db, &seen, at(2)).await })
    };
    until_blocked(&db).await;
    held.commit().await.expect("the person's triage commits");

    let fold = folding.await.expect("the task").expect("folded again");
    assert_eq!(fold.reconciliation.still_open, 1);
    let issue = only(&db, repo).await;
    assert_eq!(issue.issue.triage.status, TriageStatus::NotAffected);
    assert_eq!(issue.issue.triage.triaged_by.as_deref(), Some("alice"));
    assert_eq!(issue.issue.times_seen, 2);
    assert_eq!(issue.issue.last_seen_scan_id, Some(scan_id));
    assert_eq!(
        revision(&db, id).await,
        2,
        "the person's write, then the fold's"
    );
}

/// Two scans of one target creating the same issue: the second waits on the first's unique key, and
/// is answered a conflict to retry rather than a database failure.
#[tokio::test]
async fn an_issue_created_by_a_concurrent_scan_is_a_conflict_to_retry() {
    let (db, repo, _) = estate("created").await;
    let (first_scan, second_scan) = (scan(&db, repo).await, scan(&db, repo).await);
    let seen = |scan_id| {
        observation(
            scan_id,
            repo,
            looked_for(vec![vulnerability("CVE-1")], &[FindingType::Vulnerability]),
        )
    };
    let (first, second) = (seen(first_scan), seen(second_scan));

    in_transaction!(db, |transaction| {
        let fold = backlog::fold_in(&mut transaction, &first, at(1))
            .await
            .expect("first fold");
        assert_eq!(fold.reconciliation.created, 1);
        let racing = {
            let (db, second) = (db.clone(), second.clone());
            tokio::spawn(async move {
                in_transaction!(db, |other| backlog::fold_in(&mut other, &second, at(2))
                    .await)
            })
        };
        until_blocked(&db).await;
        transaction.commit().await.expect("commit");
        let refused = racing.await.expect("the task");
        assert!(
            matches!(&refused, Err(FoldError::IssueCreated { .. })),
            "{refused:?}"
        );
    });

    let retried = backlog::fold(&db, &second, at(2))
        .await
        .expect("the retry folds");
    assert_eq!(retried.reconciliation.created, 0);
    assert_eq!(retried.reconciliation.still_open, 1);
    assert_eq!(only(&db, repo).await.issue.times_seen, 2);
}

// ---- a declared source's import (`syncImport`) ---------------------------------------------------

fn imported(tool: &str, rule: &str, file: &str, version: &str) -> ObservedFinding {
    ObservedFinding {
        kind: FindingType::Imported,
        source: tool.to_owned(),
        package_name: None,
        package_version: None,
        file_path: Some(file.to_owned()),
        line: Some(3),
        description: Some("from CI".to_owned()),
        tool: Some(format!("import:ci/{}", tool.to_lowercase())),
        tool_name: Some(tool.to_owned()),
        tool_version: Some(version.to_owned()),
        ..vulnerability(rule)
    }
}

fn import(
    target: ScanTarget,
    tools: &[&str],
    findings: Vec<ObservedFinding>,
) -> vectispire_domain::backlog::ImportObservation {
    vectispire_domain::backlog::ImportObservation {
        target,
        source: "ci".to_owned(),
        findings,
        tools: tools.iter().map(|t| format!("import:ci/{t}")).collect(),
    }
}

async fn import_source(db: &Database, id: i64) -> Vec<String> {
    fixtures::texts(
        db,
        &format!("select coalesce(import_source, '-') from t_issue where id = {id}"),
    )
    .await
    .expect("import source")
}

#[tokio::test]
async fn an_import_opens_issues_that_name_no_scan_and_keep_their_source() {
    let (db, repo, neighbour) = estate("import_opens").await;
    let fold = backlog::fold_import(
        &db,
        &import(
            repo,
            &["semgrep"],
            vec![
                imported("Semgrep", "python.eval", "src/app.py", "1.90.0"),
                imported("Semgrep", "python.exec", "src/run.py", "1.90.0"),
            ],
        ),
        at(1),
    )
    .await
    .expect("the import's fold");
    assert_eq!(fold.reconciliation.created, 2);
    for filed in issues(&db, repo).await {
        assert_eq!(filed.issue.kind, FindingType::Imported);
        assert_eq!(filed.issue.tool.as_deref(), Some("import:ci/semgrep"));
        assert_eq!(filed.issue.tool_name.as_deref(), Some("Semgrep"));
        assert_eq!(
            filed.issue.first_seen_scan_id, None,
            "no scan: the import's row is the evidence"
        );
        assert_eq!(filed.issue.last_seen_scan_id, None);
        assert_eq!(import_source(&db, filed.id).await, ["ci"]);
    }
    assert!(issues(&db, neighbour).await.is_empty());
}

/// The tool scope: a later report resolves what its own tool no longer reports, never another tool's,
/// a plugin's or a scan's — even for the same rule and file.
#[tokio::test]
async fn an_import_resolves_only_its_own_tools_issues() {
    let (db, repo, _) = estate("import_scope").await;
    reconcile(
        &db,
        repo,
        Seen {
            findings: vec![
                plugin("semgrep", "python.eval", "src/app.py", "1.0"),
                vulnerability("CVE-1"),
            ],
            types: vec![FindingType::Vulnerability],
            tools: vec!["plugin:semgrep".to_owned()],
        },
        at(1),
    )
    .await;
    backlog::fold_import(
        &db,
        &import(
            repo,
            &["semgrep", "sonarqube"],
            vec![
                imported("Semgrep", "python.eval", "src/app.py", "1.90.0"),
                imported("Semgrep", "python.exec", "src/run.py", "1.90.0"),
                imported("SonarQube", "S2076", "src/app.py", "10.6"),
            ],
        ),
        at(2),
    )
    .await
    .expect("first import");

    // Semgrep again, a version later, one finding fixed: the other keeps its identity.
    let again = backlog::fold_import(
        &db,
        &import(
            repo,
            &["semgrep"],
            vec![imported("semgrep", "python.eval", "src/app.py", "1.91.0")],
        ),
        at(3),
    )
    .await
    .expect("second import");
    assert_eq!(again.reconciliation.resolved, 1);
    assert_eq!(again.reconciliation.created, 0);
    assert_eq!(
        open_identifiers(&db, repo).await,
        ["CVE-1", "S2076", "python.eval", "python.eval"],
        "SonarQube's, the plugin's and the scan's issues are untouched"
    );
    let eval = issues(&db, repo)
        .await
        .into_iter()
        .find(|f| {
            f.issue.tool.as_deref() == Some("import:ci/semgrep")
                && f.issue.identifier.as_deref() == Some("python.eval")
        })
        .expect("the imported python.eval");
    assert_eq!(eval.issue.times_seen, 2);
    assert_eq!(eval.issue.tool_version.as_deref(), Some("1.91.0"));

    // An empty import resolves its own tool, and nothing else.
    let empty = backlog::fold_import(&db, &import(repo, &["sonarqube"], vec![]), at(4))
        .await
        .expect("empty import");
    assert_eq!(empty.reconciliation.resolved, 1);
    assert_eq!(
        open_identifiers(&db, repo).await,
        ["CVE-1", "python.eval", "python.eval"]
    );
}

#[tokio::test]
async fn an_import_reopens_with_no_scan_in_the_history_and_a_scan_leaves_the_source() {
    let (db, repo, _) = estate("import_reopen").await;
    let finding = imported("Semgrep", "python.eval", "src/app.py", "1.0");
    backlog::fold_import(
        &db,
        &import(repo, &["semgrep"], vec![finding.clone()]),
        at(1),
    )
    .await
    .expect("import");
    backlog::fold_import(&db, &import(repo, &["semgrep"], vec![]), at(2))
        .await
        .expect("clean import");
    let back = backlog::fold_import(
        &db,
        &import(repo, &["semgrep"], vec![finding.clone()]),
        at(3),
    )
    .await
    .expect("import again");
    assert_eq!(back.reconciliation.reopened, 1);
    let id = back.reopened_issues[0].id;
    let history = backlog::triage_history(&db, id).await.expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].origin, TriageOrigin::Reopening);
    assert_eq!(history[0].scan_id, None);

    // A scan of a plugin carrying the same key would be a defect upstream; a scan's fold never names a
    // source, and the column keeps the import's.
    let scan_id = scan(&db, repo).await;
    backlog::fold(
        &db,
        &observation(
            scan_id,
            repo,
            Seen {
                findings: vec![finding],
                types: vec![],
                tools: vec![],
            },
        ),
        at(4),
    )
    .await
    .expect("scan fold");
    assert_eq!(import_source(&db, id).await, ["ci"]);
}

/// A person's triage committed while the import writes: the import folds again from what is
/// committed, and the decision stands — `SarifImportDuringTriageRoutesTest`'s race, on the fold.
#[tokio::test]
async fn an_import_folds_again_after_a_triage_and_keeps_it() {
    let (db, repo, _) = estate("import_refold").await;
    let finding = imported("Semgrep", "python.eval", "src/app.py", "1.0");
    let first = backlog::fold_import(
        &db,
        &import(repo, &["semgrep"], vec![finding.clone()]),
        at(1),
    )
    .await
    .expect("import");
    let id = first.new_issues[0].id;

    let held = fixtures::triage_held(&db, id, "affected", "alice")
        .await
        .expect("held");
    let folding = {
        let db = db.clone();
        let again = import(repo, &["semgrep"], vec![finding]);
        tokio::spawn(async move { backlog::fold_import(&db, &again, at(2)).await })
    };
    until_blocked(&db).await;
    held.commit().await.expect("the person's triage commits");

    let fold = folding.await.expect("the task").expect("folded again");
    assert_eq!(fold.reconciliation.created, 0);
    let issue = only(&db, repo).await;
    assert_eq!(
        issue.issue.triage.status,
        TriageStatus::Affected,
        "the person's decision"
    );
    assert_eq!(
        issue.issue.times_seen, 2,
        "counted once, by the fold that committed"
    );
}

/// The EPSS file re-scores the open backlog a page at a time, **one statement a page** — it was one `update`
/// per issue, 20,030 round trips and commits for the load test's backlog. Over three pages (1,203 issues):
/// a known score replaces the stored one, an unchanged one is neither written nor counted, a CVE the file
/// does not score keeps its figure, a resolved issue is not touched.
#[tokio::test]
async fn the_epss_file_rescores_the_open_backlog_a_page_at_a_time() {
    use vectispire_domain::threat_intel::EpssScore;
    use vectispire_storage::threat_feeds;
    let (db, one, _) = estate("epss_rescore").await;
    let generation = 7;
    let mut rows = Vec::new();
    let mut scores = Vec::new();
    for n in 0..1203_i64 {
        // A third already carries the file's score, a third another, a third a CVE the file does not know.
        let (stored, scored) = match n % 3 {
            0 => ("0.5", Some(0.5)),
            1 => ("0.1", Some(0.25)),
            _ => ("0.9", None),
        };
        let state = if n % 10 == 9 { "resolved" } else { "open" };
        rows.push(format!(
            "({}, 'fp-epss-{n}', 'vulnerability', 'cve-2026-{n:05}', '{state}', {stored}, '2026-12-01 00:00:00', '2026-12-01 00:00:00')",
            one.id()
        ));
        if let Some(score) = scored {
            scores.push(EpssScore {
                cve: format!("CVE-2026-{n:05}"),
                score,
                percentile: 0.5,
            });
        }
    }
    fixtures::execute(
        &db,
        &format!(
            "insert into t_issue (repo_id, fingerprint, type, identifier, state, epss_score, first_seen_at, last_seen_at) values {}",
            rows.join(", ")
        ),
    )
    .await
    .expect("issues");
    for batch in scores.chunks(500) {
        threat_feeds::epss_insert(&db, generation, batch)
            .await
            .expect("scores");
    }

    let rescored = threat_feeds::epss_rescore(&db, generation)
        .await
        .expect("rescored");

    // n % 3 == 1 and open: 401 of them, less the resolved ones among them (n % 10 == 9 and n % 3 == 1: 40).
    assert_eq!(rescored, 361);
    assert_eq!(
        fixtures::scalar(
            &db,
            "select count(*) from t_issue where epss_score = 0.25 and state = 'open'"
        )
        .await
        .unwrap(),
        361
    );
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_issue where epss_score = 0.1")
            .await
            .unwrap(),
        40,
        "resolved: untouched"
    );
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_issue where epss_score = 0.9")
            .await
            .unwrap(),
        401,
        "not scored: kept"
    );
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_issue where epss_score = 0.5")
            .await
            .unwrap(),
        401,
        "unchanged"
    );
    assert_eq!(
        threat_feeds::epss_rescore(&db, generation)
            .await
            .expect("again"),
        0,
        "nothing left to change"
    );
}
