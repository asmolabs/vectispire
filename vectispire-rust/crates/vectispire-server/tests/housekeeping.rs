//! The hourly housekeeping against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): Java's
//! `ScanRetentionTask`, `VerdictRetentionTask`, `BuildSbomRetentionTask`, `SessionCleanupTask`,
//! `SlaBreachTask`, `RepositoryIdentityTask` and `OrphanedTargetRowsTask`, and Rust's purge of the decided
//! account requests — each behaviour on real rows, and
//! the composition `main` starts. Fails without the URL: a suite that skips itself reports green having
//! checked nothing.

#![expect(clippy::panic, clippy::expect_used)]

use serde_json::Value;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_server::housekeeping;
use vectispire_storage::fixtures::{self, IssueFixture};
use vectispire_storage::retention::AuthTable;
use vectispire_storage::{Database, settings};

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

/// `'2026-05-02 12:00:00'`: a literal both engines read as that UTC instant.
fn literal(at: Instant) -> String {
    let at = at.offset_date_time();
    format!(
        "'{:04}-{:02}-{:02} {:02}:{:02}:{:02}'",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

struct App {
    db: Database,
    state: AppState,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_housekeeping_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::new(db.clone(), Clock::fixed(now()), Vec::new()).expect("state");
        Self { db, state }
    }

    async fn run(&self, sql: &str) {
        fixtures::execute(&self.db, sql)
            .await
            .unwrap_or_else(|error| panic!("{sql}: {error}"));
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql)
            .await
            .unwrap_or_else(|error| panic!("{sql}: {error}"))
    }

    async fn repository(&self, name: &str) -> i64 {
        fixtures::repository(
            &self.db,
            &format!("https://git.example/team/{name}.git"),
            name,
        )
        .await
        .expect("repository")
    }

    /// A scan of `repository` created at `at`, carrying an SBOM and a CVE list as asked; its id.
    async fn scan(&self, repository: i64, at: Instant, sbom: bool, cves: bool) -> i64 {
        self.run(&format!(
            "insert into t_scan (repo_id, branch, status, created_at, summary, sbom, cves)
             values ({repository}, 'main', 'completed', {}, '{{\"total\":1}}', {}, {})",
            literal(at),
            if sbom {
                "'{\"components\":[]}'"
            } else {
                "null"
            },
            if cves { "'{\"matches\":[]}'" } else { "null" },
        ))
        .await;
        self.count("select max(id) from t_scan").await
    }

    async fn setting(&self, key: &str, value: &str) {
        settings::put(&self.db, key, value).await.expect("setting");
    }

    async fn siem_on(&self) {
        self.run("delete from t_siem_config").await;
        self.run(
            "insert into t_siem_config (id, enabled, protocol, endpoint, min_severity, created_at, updated_at)
             values (1, true, 'WEBHOOK', 'https://siem.example/ingest', 'LOW', '2026-06-01 12:00:00', '2026-06-01 12:00:00')",
        )
        .await;
    }

    async fn siem_events(&self) -> Vec<Value> {
        fixtures::texts(
            &self.db,
            "select payload from t_outbox_message where message_type = 'siem_event' order by created_at, id",
        )
        .await
        .expect("events")
        .iter()
        .map(|payload| serde_json::from_str(payload).expect("a queued event"))
        .collect()
    }

    async fn issue(
        &self,
        repository: i64,
        name: &str,
        severity: &str,
        first_seen: Instant,
        triage: &str,
    ) -> i64 {
        let issue = IssueFixture {
            repository,
            fingerprint: name,
            kind: "vulnerability",
            severity,
            identifier: name,
            kev: false,
            fix_versions: None,
            triage_status: triage,
            state: "open",
        };
        fixtures::issue(&self.db, &issue, first_seen)
            .await
            .expect("issue");
        self.count(&format!(
            "select id from t_issue where fingerprint = '{name}'"
        ))
        .await
    }
}

/// `RetentionPolicy`: a payload goes only outside its target's newest `keep` scans **and** past the age
/// limit; the summary stays, the generated `has_sbom` follows; zero on both dials drops nothing.
#[tokio::test]
async fn a_payload_goes_only_when_both_dials_let_it() {
    let app = App::new("payloads").await;
    app.setting("retention_keep_per_target", "1").await;
    app.setting("retention_max_age_days", "30").await;
    let repository = app.repository("app").await;
    let other = app.repository("other").await;
    let newest = app.scan(repository, now(), true, true).await;
    let recent = app
        .scan(repository, now() - Duration::days(10), true, true)
        .await;
    let old = app
        .scan(repository, now() - Duration::days(60), true, true)
        .await;
    let old_cves = app
        .scan(repository, now() - Duration::days(90), false, true)
        .await;
    // The newest of its own target, however old: the keep window is per target.
    let alone = app
        .scan(other, now() - Duration::days(200), true, false)
        .await;
    let bare = app
        .scan(repository, now() - Duration::days(300), false, false)
        .await;

    assert_eq!(housekeeping::lighten_scans(&app.state).await, 2);
    let bearing = |id: i64| {
        let app = &app;
        async move {
            app.count(&format!(
                "select count(*) from t_scan where id = {id} and (sbom is not null or cves is not null)"
            ))
            .await
        }
    };
    for (id, kept) in [
        (newest, 1),
        (recent, 1),
        (old, 0),
        (old_cves, 0),
        (alone, 1),
        (bare, 0),
    ] {
        assert_eq!(bearing(id).await, kept, "scan {id}");
    }
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_scan where id = {old} and summary is not null and {} = 0",
            app.db.engine().flag("has_sbom")
        ))
        .await,
        1,
        "the summary stays, has_sbom follows the column"
    );
    // A dropped scan is not read again.
    assert_eq!(housekeeping::lighten_scans(&app.state).await, 0);

    // Zero on both dials: the purge is off.
    app.scan(repository, now() - Duration::days(400), true, true)
        .await;
    app.setting("retention_keep_per_target", "0").await;
    app.setting("retention_max_age_days", "0").await;
    assert_eq!(housekeeping::lighten_scans(&app.state).await, 0);
    // An unreadable dial is the catalogue's default (10, 90), never zero.
    app.setting("retention_keep_per_target", "ten").await;
    app.setting("retention_max_age_days", "").await;
    // The newest, the ten-day-old and eight more bearing payloads come before the 400-day-old one, which
    // is eleventh: outside the ten kept, and past ninety days.
    for day in 0..8 {
        app.scan(repository, now() - Duration::days(100 + day), false, true)
            .await;
    }
    assert_eq!(housekeeping::lighten_scans(&app.state).await, 1);
}

/// `evidence_retention_days`: the verdicts and the build SBOMs before the window go, a thousand to a
/// statement and on past the first thousand; the newer stay; zero keeps everything; a scan's inventory
/// keeps what an import gave it.
#[tokio::test]
async fn evidence_past_its_window_goes_in_batches_and_zero_keeps_it() {
    let app = App::new("evidence").await;
    let repository = app.repository("app").await;
    let old = literal(now() - Duration::days(40));
    let insert = |id: usize, at: &str| {
        format!(
            "('00000000-0000-0000-0000-{id:012}', {repository}, false, 5, 1, 0, 0, 0, 0, 'high', 'GLOBAL', 3, false, {at}, null)"
        )
    };
    // 1 001 old verdicts, and one inside the window.
    for chunk in (0..1_001).collect::<Vec<_>>().chunks(250) {
        let values: Vec<String> = chunk.iter().map(|id| insert(*id, &old)).collect();
        app.run(&format!(
            "insert into t_gate_verdict (id, repo_id, passed, evaluated, violations, critical_count, high_count,
                                         medium_count, low_count, fail_on_severity, policy_source, policy_version,
                                         relaxations_ignored, decided_at, decided_by)
             values {}",
            values.join(", ")
        ))
        .await;
    }
    app.run(&format!(
        "insert into t_gate_verdict (id, repo_id, passed, evaluated, violations, critical_count, high_count,
                                     medium_count, low_count, fail_on_severity, policy_source, policy_version,
                                     relaxations_ignored, decided_at, decided_by)
         values {}",
        insert(9_999, &literal(now() - Duration::days(5)))
    ))
    .await;
    let stated = vectispire_domain::inventory::completion::Stated {
        name: "lib".to_owned(),
        version: Some("1.0".to_owned()),
        purl: Some("pkg:maven/org.example/lib@1.0".to_owned()),
        kind: Some("library".to_owned()),
        license: None,
    };
    let aged = fixtures::build_sbom(
        &app.db,
        repository,
        Some("main"),
        std::slice::from_ref(&stated),
        now() - Duration::days(40),
    )
    .await
    .expect("import");
    let fresh = fixtures::build_sbom(
        &app.db,
        repository,
        Some("main"),
        &[stated],
        now() - Duration::days(5),
    )
    .await
    .expect("import");
    let scan = app
        .scan(repository, now() - Duration::days(40), false, false)
        .await;
    app.run(&format!(
        "insert into t_component (scan_id, repo_id, name, version, purl, type, origin, build_sbom_id)
         values ({scan}, {repository}, 'lib', '1.0', 'pkg:maven/org.example/lib@1.0', 'library', 'build', {aged})"
    ))
    .await;

    // Zero: kept for ever.
    app.setting("evidence_retention_days", "0").await;
    assert_eq!(housekeeping::purge_verdicts(&app.state).await, 0);
    assert_eq!(housekeeping::purge_build_sboms(&app.state).await, 0);

    app.setting("evidence_retention_days", "30").await;
    assert_eq!(housekeeping::purge_verdicts(&app.state).await, 1_001);
    assert_eq!(
        app.count("select count(*) from t_gate_verdict").await,
        1,
        "the verdict inside the window stays"
    );
    assert_eq!(housekeeping::purge_build_sboms(&app.state).await, 1);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_build_sbom where id = {fresh}"
        ))
        .await,
        1
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_build_sbom_component where import_id = {aged}"
        ))
        .await,
        0,
        "the import's components go with it"
    );
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_component where build_sbom_id = {aged}"
        ))
        .await,
        1,
        "a scan's inventory keeps what the import gave it"
    );
}

/// `SessionCleanupService`: five tables, each past its own cutoff; what is still live stays.
#[tokio::test]
async fn expired_authentication_rows_go_and_live_ones_stay() {
    let app = App::new("sessions").await;
    let account = vectispire_storage::users::insert(
        &app.db,
        "alice",
        None,
        vectispire_domain::role::Role::User,
        &vectispire_crypto::hash_password_with("a long enough passphrase", 64, 1, 1).expect("hash"),
        false,
        now(),
    )
    .await
    .expect("account");
    let (past, future) = (
        literal(now() - Duration::minutes(1)),
        literal(now() + Duration::minutes(1)),
    );
    for (n, (hash, expires)) in [("expired", &past), ("live", &future)]
        .into_iter()
        .enumerate()
    {
        app.run(&format!(
            "insert into t_session (token_hash, public_id, user_id, created_at, last_seen_at, expires_at)
             values ('{hash}', '{n:032}', {account}, {past}, {past}, {expires})"
        ))
        .await;
        app.run(&format!(
            "insert into t_mfa_challenge (token_hash, user_id, expires_at, attempts) values ('{hash}', {account}, {expires}, 0)"
        ))
        .await;
        app.run(&format!(
            "insert into t_rate_window (window_key, hits, expires_at) values ('{hash}', 1, {expires})"
        ))
        .await;
    }
    // Twice the fifteen-minute window: 31 minutes goes, 29 stays.
    for (id, minutes) in [(1, 31), (2, 29)] {
        app.run(&format!(
            "insert into t_login_attempt (id, counter_key, occurred_at)
             values ('00000000-0000-0000-0000-00000000000{id}', 'user:alice', {})",
            literal(now() - Duration::minutes(minutes))
        ))
        .await;
    }
    // The second factor's day counter is read over twenty-four hours: its rows stay twice that.
    for (id, hours) in [(3, 49), (4, 47)] {
        app.run(&format!(
            "insert into t_login_attempt (id, counter_key, occurred_at)
             values ('00000000-0000-0000-0000-00000000000{id}', 'login:mfa-long:7', {})",
            literal(now() - Duration::hours(hours))
        ))
        .await;
    }
    for (key, days) in [("forgotten", 31), ("known", 29)] {
        app.run(&format!(
            "insert into t_sign_in_client (client_key, account_id, last_signed_in_at) values ('{key}', {account}, {})",
            literal(now() - Duration::days(days))
        ))
        .await;
    }

    let cleaned = housekeeping::clean_sessions(&app.state).await;
    let two_ages = |table| if table == AuthTable::Attempts { 2 } else { 1 };
    assert_eq!(
        cleaned,
        AuthTable::ALL
            .map(|table| (table, two_ages(table)))
            .to_vec()
    );
    for (table, left) in [
        ("t_session", 1),
        ("t_mfa_challenge", 1),
        ("t_rate_window", 1),
        ("t_login_attempt", 2),
        ("t_sign_in_client", 1),
    ] {
        assert_eq!(
            app.count(&format!("select count(*) from {table}")).await,
            left,
            "{table}"
        );
    }
    assert_eq!(
        app.count("select count(*) from t_login_attempt where id like '%2' or id like '%4'")
            .await,
        2,
        "the attempt of 29 minutes ago and the day counter's of 47 hours"
    );
    assert_eq!(
        app.count("select count(*) from t_session where token_hash = 'live'")
            .await,
        1
    );
    assert_eq!(
        housekeeping::clean_sessions(&app.state).await,
        AuthTable::ALL.map(|table| (table, 0)).to_vec()
    );
}

/// `SlaBreachSignals`: a deadline passed within the week is announced once, stamped when it passed and as
/// severe as the issue; older, not yet passed, settled or resolved, never; a status this version does not
/// know counts as undecided; with the export off the crossing is marked and not queued.
#[tokio::test]
async fn a_passed_deadline_is_told_to_the_soc_once() {
    let app = App::new("sla").await;
    app.siem_on().await;
    let repository = app.repository("app").await;
    let first_seen = now() - Duration::days(16);
    let crossed = app
        .issue(
            repository,
            "crossed",
            "critical",
            first_seen,
            "under_review",
        )
        .await;
    let unknown = app
        .issue(repository, "unknown", "critical", first_seen, "untriaged")
        .await;
    let high = app
        .issue(
            repository,
            "high",
            "high",
            now() - Duration::days(31),
            "affected",
        )
        .await;
    app.issue(
        repository,
        "long-late",
        "critical",
        now() - Duration::days(30),
        "under_review",
    )
    .await;
    app.issue(
        repository,
        "on-time",
        "high",
        now() - Duration::days(10),
        "under_review",
    )
    .await;
    app.issue(
        repository,
        "settled",
        "critical",
        first_seen,
        "not_affected",
    )
    .await;
    let resolved = app
        .issue(
            repository,
            "resolved",
            "critical",
            first_seen,
            "under_review",
        )
        .await;
    app.run(&format!(
        "update t_issue set state = 'resolved' where id = {resolved}"
    ))
    .await;

    assert_eq!(housekeeping::signal_sla_breaches(&app.state).await, 3);
    let events = app.siem_events().await;
    assert_eq!(events.len(), 3, "{events:?}");
    let event_of = |id: i64| {
        events
            .iter()
            .find(|event| {
                event["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(&format!(" issue {id} (")))
            })
            .unwrap_or_else(|| panic!("issue {id}'s event in {events:?}"))
    };
    let critical = event_of(crossed);
    assert_eq!(critical["eventType"], "SLA_BREACHED");
    assert_eq!(
        critical["message"],
        format!(
            "CRITICAL issue {crossed} (crossed) passed its 15-day remediation deadline, open since {}",
            first_seen.java_string()
        )
    );
    assert_eq!(
        critical["timestamp"],
        (first_seen + Duration::days(15)).unix_millis(),
        "stamped when the window closed"
    );
    assert_eq!(
        critical["extensions"]["cs1"],
        format!("repository {repository}")
    );
    assert_eq!(critical["cefSeverity"], 8, "as severe as a critical issue");
    assert_eq!(event_of(high)["cefSeverity"], 7);
    event_of(unknown);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_issue where sla_breach_signalled_at is not null and id in ({crossed}, {unknown}, {high})"
        ))
        .await,
        3
    );

    // The next turn finds them marked.
    assert_eq!(housekeeping::signal_sla_breaches(&app.state).await, 0);
    assert_eq!(app.siem_events().await.len(), 3);

    // The export off: marked, not queued — switching it on does not replay the week.
    app.run("update t_siem_config set enabled = false").await;
    let quiet = app
        .issue(repository, "quiet", "critical", first_seen, "under_review")
        .await;
    assert_eq!(housekeeping::signal_sla_breaches(&app.state).await, 1);
    app.run("update t_siem_config set enabled = true").await;
    assert_eq!(housekeeping::signal_sla_breaches(&app.state).await, 0);
    assert_eq!(app.siem_events().await.len(), 3);
    assert_eq!(
        app.count(&format!("select count(*) from t_issue where id = {quiet} and sla_breach_signalled_at is not null"))
            .await,
        1
    );
}

/// A mark is written only over the issue as it was read: a breach another instance announced between this
/// turn's read and its write — its transaction holding the row — is not announced a second time.
#[tokio::test]
async fn a_breach_another_instance_announced_meanwhile_is_not_announced_again() {
    let app = App::new("sla_race").await;
    app.siem_on().await;
    let repository = app.repository("app").await;
    let issue = app
        .issue(
            repository,
            "crossed",
            "critical",
            now() - Duration::days(16),
            "under_review",
        )
        .await;
    let sla = vectispire_storage::issues::remediation_sla(&app.db)
        .await
        .expect("sla");
    let other = fixtures::held_statement(
        &app.db,
        &format!(
            "update t_issue set sla_breach_signalled_at = '2026-06-01 11:00:00', revision = revision + 1 where id = {issue}"
        ),
    )
    .await
    .expect("the other instance's mark");
    let racing = tokio::spawn({
        let db = app.db.clone();
        async move { vectispire_storage::sla_breaches::signal_crossings(&db, &sla, now()).await }
    });
    // This turn has read the row as unmarked, and waits on the other's lock to write.
    let mut waiting = false;
    for _ in 0..200 {
        if fixtures::lock_waits(&app.db).await.expect("lock waits") > 0 {
            waiting = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(waiting, "the turn never waited on the other instance's row");
    other.commit().await.expect("commit");
    assert_eq!(racing.await.expect("the turn").expect("signals"), 0);
    assert!(app.siem_events().await.is_empty(), "announced twice");
}

/// `RepositoryIdentityService.keyUnkeyed`: the older of two rows filing one target takes the guard, the
/// younger keeps none; a URL naming no host is left; a second turn finds nothing to key.
#[tokio::test]
async fn unkeyed_repositories_take_their_identity_oldest_first() {
    let app = App::new("identities").await;
    let older = app.repository("app").await;
    let younger = app.repository("app").await;
    let distinct = app.repository("other").await;
    app.run("insert into t_repository (url, branch, name) values ('not a url', 'main', 'broken')")
        .await;

    let keyed = housekeeping::key_repositories(&app.state).await;
    assert_eq!((keyed.keyed, keyed.twins), (2, 1));
    let guarded = |id: i64| {
        let app = &app;
        async move {
            app.count(&format!(
                "select count(*) from t_repository where id = {id} and identity_guard is not null"
            ))
            .await
        }
    };
    assert_eq!(guarded(older).await, 1);
    assert_eq!(guarded(younger).await, 0);
    assert_eq!(guarded(distinct).await, 1);
    assert_eq!(
        app.count(&format!(
            "select count(*) from t_repository where id = {younger} and url_identity = 'git.example/team/app'"
        ))
        .await,
        1,
        "the twin knows its identity"
    );
    let again = housekeeping::key_repositories(&app.state).await;
    assert_eq!((again.keyed, again.twins), (0, 1));
}

/// `TargetDeletionService.purgeOrphanedTargetData`: every row of a target that went without its purge is
/// swept, children before parents; a living target's rows are untouched.
#[tokio::test]
async fn the_rows_of_a_deleted_target_are_swept_and_a_living_one_s_kept() {
    let app = App::new("orphans").await;
    let gone = app.repository("gone").await;
    let survivor = app.repository("survivor").await;
    for repository in [gone, survivor] {
        let scan = app.scan(repository, now(), true, false).await;
        let issue = app
            .issue(
                repository,
                &format!("issue-{repository}"),
                "high",
                now(),
                "under_review",
            )
            .await;
        fixtures::finding(&app.db, scan, Some(issue), "high", "CVE-1", now())
            .await
            .expect("finding");
        app.run(&format!(
            "insert into t_component (scan_id, repo_id, name, version, type) values ({scan}, {repository}, 'lib', '1.0', 'library')"
        ))
        .await;
        fixtures::triage_event(&app.db, issue, "manual", "affected", now(), None)
            .await
            .expect("triage event");
        app.run(&format!(
            "insert into t_owasp_weekly_coverage (week_start, target_kind, target_id, category, state, open_count, settled_count, captured_at)
             values ('2026-05-25 00:00:00', 'repository', {repository}, 'A01', 'covered', 0, 0, '2026-06-01 12:00:00')"
        ))
        .await;
    }
    let rows_naming = |repository: i64| {
        let app = &app;
        async move {
            let mut counts = Vec::new();
            for sql in [
                format!("select count(*) from t_scan where repo_id = {repository}"),
                format!("select count(*) from t_issue where repo_id = {repository}"),
                format!(
                    "select count(*) from t_finding where issue_id in (select id from t_issue where repo_id = {repository})"
                ),
                format!("select count(*) from t_component where repo_id = {repository}"),
                format!(
                    "select count(*) from t_issue_triage_event where issue_id in (select id from t_issue where repo_id = {repository})"
                ),
                format!(
                    "select count(*) from t_owasp_weekly_coverage where target_id = {repository}"
                ),
            ] {
                counts.push(app.count(&sql).await);
            }
            counts
        }
    };
    let before = rows_naming(survivor).await;
    assert_eq!(before, [1; 6]);
    // A deletion from before the keys were enforced: the target went, its rows stayed.
    fixtures::delete_bypassing_keys(&app.db, "t_repository", gone)
        .await
        .expect("an orphaning deletion");
    assert_eq!(rows_naming(gone).await, [1; 6]);

    let swept = housekeeping::sweep_orphans(&app.state).await;
    assert_eq!((swept.issues, swept.scans, swept.owasp_weeks), (1, 1, 1));
    assert_eq!(rows_naming(gone).await, [0; 6]);
    assert_eq!(
        rows_naming(survivor).await,
        before,
        "a target that exists is not an orphan"
    );
    assert_eq!(
        housekeeping::sweep_orphans(&app.state).await,
        Default::default()
    );
}

/// A decided account request past the evidence window goes — its username, address and display name with it
/// — a decided one inside the window and a pending one of any age stay, and zero keeps them all.
#[tokio::test]
async fn decided_account_requests_go_past_the_evidence_window() {
    let app = App::new("account_requests").await;
    let administrator = vectispire_storage::users::insert(
        &app.db,
        "root",
        None,
        vectispire_domain::role::Role::Admin,
        &vectispire_crypto::hash_password_with("a long enough passphrase", 64, 1, 1).expect("hash"),
        false,
        now(),
    )
    .await
    .expect("account");
    let old = literal(now() - Duration::days(40));
    let recent = literal(now() - Duration::days(5));
    for (name, status, decided) in [
        ("old-approved", "approved", Some(old.as_str())),
        ("old-rejected", "rejected", Some(old.as_str())),
        ("recent", "approved", Some(recent.as_str())),
        ("waiting", "pending", None),
    ] {
        app.run(&format!(
            "insert into t_account_request (kind, status, username, email, display_name, requested_by_id,
                                            requested_by, requested_at, decided_by, decided_at)
             values ('create', '{status}', '{name}', '{name}@example.org', 'Somebody', {administrator},
                     'root', {old}, {}, {})",
            decided.map_or("null", |_| "'other'"),
            decided.unwrap_or("null"),
        ))
        .await;
    }

    app.setting("evidence_retention_days", "0").await;
    assert_eq!(housekeeping::purge_account_requests(&app.state).await, 0);

    app.setting("evidence_retention_days", "30").await;
    assert_eq!(housekeeping::purge_account_requests(&app.state).await, 2);
    assert_eq!(
        app.count("select count(*) from t_account_request where username in ('recent', 'waiting')")
            .await,
        2
    );
    assert_eq!(app.count("select count(*) from t_account_request").await, 2);
}
/// The composition, not the functions: what `main` starts drops an old payload, purges an expired session,
/// announces a passed deadline and sweeps an orphan — Java's `MaintenanceJobsTest`, the only level at which
/// a task nobody calls is visible.
#[tokio::test]
async fn the_maintenance_the_binary_starts_does_the_housekeeping() {
    let app = App::new("composition").await;
    app.setting("retention_keep_per_target", "1").await;
    app.setting("retention_max_age_days", "1").await;
    let repository = app.repository("app").await;
    app.scan(repository, now(), true, true).await;
    let old = app
        .scan(repository, now() - Duration::days(30), true, true)
        .await;
    let account = vectispire_storage::users::insert(
        &app.db,
        "alice",
        None,
        vectispire_domain::role::Role::User,
        &vectispire_crypto::hash_password_with("a long enough passphrase", 64, 1, 1).expect("hash"),
        false,
        now(),
    )
    .await
    .expect("account");
    app.run(&format!(
        "insert into t_session (token_hash, public_id, user_id, created_at, last_seen_at, expires_at)
         values ('expired', '{:032}', {account}, '2026-05-01 00:00:00', '2026-05-01 00:00:00', '2026-05-02 00:00:00')",
        0
    ))
    .await;
    // A decided account request past the evidence window (`purge_account_requests`).
    app.setting("evidence_retention_days", "30").await;
    app.run(&format!(
        "insert into t_account_request (kind, status, username, requested_by_id, requested_by, requested_at,
                                        decided_by, decided_at)
         values ('create', 'rejected', 'bob', {account}, 'alice', {old_day}, 'carol', {old_day})",
        old_day = literal(now() - Duration::days(40))
    ))
    .await;
    let late = app
        .issue(
            repository,
            "late",
            "critical",
            now() - Duration::days(16),
            "under_review",
        )
        .await;
    let gone = app.repository("gone").await;
    app.scan(gone, now(), false, false).await;
    fixtures::delete_bypassing_keys(&app.db, "t_repository", gone)
        .await
        .expect("an orphaning deletion");

    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let mut done = false;
    for _ in 0..200 {
        let state = (
            app.count(&format!("select count(*) from t_scan where id = {old} and sbom is null and cves is null"))
                .await,
            app.count("select count(*) from t_session").await,
            app.count(&format!(
                "select count(*) from t_issue where id = {late} and sla_breach_signalled_at is not null"
            ))
            .await,
            app.count(&format!("select count(*) from t_scan where repo_id = {gone}")).await,
            app.count("select count(*) from t_account_request").await,
        );
        if state == (1, 0, 1, 0, 0) {
            done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert!(done, "the started tasks never did the housekeeping");
}
