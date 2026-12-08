//! The storage against a real server — `VECTISPIRE_TEST_DB_URL`, `mysql://…` or `postgres://…`,
//! naming a database this suite may create siblings of (`vectispire_rust_<test>`). The same tests
//! run on both engines; the quality gate runs them on each.
//!
//! **No skip.** Without the URL every test fails: a suite that skips itself reports green without
//! having checked anything.
//!
//! The migration tests compare against `flyway_oracle`, a database on the same server migrated by
//! the real Flyway 12.4.0 (the version Spring Boot ships to the Java control plane) with the
//! engine's placeholders — `MigrationDialect`'s:
//!
//! ```text
//! docker run --rm --network container:<server> -v <java>/db/migration:/m:ro flyway/flyway:12.4.0 \
//!   -url=jdbc:<mysql|postgresql>://127.0.0.1:<port>/flyway_oracle -user=… -password=… \
//!   -locations=filesystem:/m/common,filesystem:/m/<mysql|postgresql> -placeholders.ts=… … migrate
//! ```
//!
//! MySQL: `ts=datetime(6) id='bigint auto_increment primary key' bool=bit(1) true=b'1' false=b'0'
//! text=longtext double=double bytes=longblob`. PostgreSQL: `ts='timestamp with time zone'
//! id='bigint generated always as identity primary key' bool=boolean true=true false=false text=text
//! double='double precision' bytes=bytea`.

// Test code outside `#[test]` functions, which the workspace lint does not recognise as such: a
// failed setup must stop the test loudly, which is what `expect` does.
#![allow(clippy::expect_used)]

use std::sync::Arc;
use vectispire_domain::audit::{AuditOperation, verify_chain};
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::role::Role;
use vectispire_domain::target::{RepositoryId, ScanTarget};
use vectispire_domain::visibility::Visibility;
use vectispire_storage::fixtures::{self, sibling};
use vectispire_storage::{
    Database, Engine, audit, migrate, sessions, settings, targets, users, visibility,
};

fn name(value: &str) -> vectispire_domain::account::Username {
    vectispire_domain::account::Username::try_from(value).expect("a well-formed name")
}

fn server_url() -> String {
    std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one")
}

async fn fresh(name: &str) -> Database {
    fixtures::fresh_database(&server_url(), &format!("vectispire_rust_{name}"))
        .await
        .expect("a fresh database")
}

async fn migrated(name: &str) -> Database {
    // A copy of the migrated template: the tests that check the migrations themselves start from
    // `fresh` and migrate it.
    fixtures::migrated_database(&server_url(), &format!("vectispire_rust_{name}"))
        .await
        .expect("a migrated database")
}

async fn oracle() -> Database {
    Database::connect(&sibling(&server_url(), "flyway_oracle"), 2)
        .await
        .expect("flyway_oracle exists — see the module doc")
}

/// An expression as text, on either engine.
fn text(engine: Engine, expression: &str) -> String {
    match engine {
        // MySQL answers some of these as VARBINARY; `char` is its text.
        Engine::MySql => format!("cast({expression} as char)"),
        Engine::Postgres => format!("({expression})::text"),
    }
}

#[tokio::test]
async fn the_history_is_the_one_flyway_writes() {
    let db = fresh("history").await;
    let report = migrate::migrate(&db).await.expect("migrations apply");
    assert_eq!(report.applied.len(), 100);

    let history = |db: Database| async move {
        let line = text(
            db.engine(),
            "concat_ws(' ', installed_rank, version, description, type, script, checksum, success)",
        );
        fixtures::texts(
            &db,
            &format!("select {line} from flyway_schema_history order by installed_rank"),
        )
        .await
        .expect("history")
    };
    let ours = history(db.clone()).await;
    assert_eq!(ours.len(), 100);
    assert_eq!(ours, history(oracle().await).await);

    // A second start applies nothing.
    assert_eq!(
        migrate::migrate(&db).await.expect("idempotent").applied,
        Vec::<u32>::new()
    );
}

/// Every column, index and constraint, one text line each, read from inside the database:
/// PostgreSQL's catalogue describes the database it is connected to only.
async fn describe(db: &Database) -> Vec<Vec<String>> {
    let queries: Vec<String> = match db.engine() {
        Engine::MySql => vec![
            format!(
                "select {} from information_schema.columns where table_schema = database() and table_name <> 'flyway_schema_history'
                 order by table_name, ordinal_position",
                text(Engine::MySql, "concat_ws(' ', table_name, column_name, ordinal_position, column_type, is_nullable, coalesce(column_default, '<null>'), extra)")
            ),
            format!(
                "select {} from information_schema.statistics where table_schema = database() and table_name <> 'flyway_schema_history'
                 order by table_name, index_name, seq_in_index",
                text(Engine::MySql, "concat_ws(' ', table_name, index_name, seq_in_index, coalesce(column_name, '<expr>'), non_unique)")
            ),
            format!(
                "select {} from information_schema.key_column_usage where table_schema = database() and table_name <> 'flyway_schema_history'
                 order by table_name, constraint_name, ordinal_position",
                text(Engine::MySql, "concat_ws(' ', table_name, constraint_name, column_name, coalesce(referenced_table_name, ''), coalesce(referenced_column_name, ''))")
            ),
        ],
        Engine::Postgres => vec![
            "select concat_ws(' ', table_name, column_name, ordinal_position, data_type, character_maximum_length, numeric_precision,
                    is_nullable, coalesce(column_default, '<null>'), is_identity, identity_generation)
               from information_schema.columns where table_schema = current_schema() and table_name <> 'flyway_schema_history'
              order by table_name, ordinal_position"
                .to_owned(),
            "select concat_ws(' ', tablename, indexname, indexdef) from pg_indexes
              where schemaname = current_schema() and tablename <> 'flyway_schema_history' order by tablename, indexname"
                .to_owned(),
            "select concat_ws(' ', conrelid::regclass::text, conname, pg_get_constraintdef(oid)) from pg_constraint
              where connamespace = current_schema()::regnamespace and conrelid::regclass::text <> 'flyway_schema_history'
              order by 1"
                .to_owned(),
        ],
    };
    let mut out = Vec::new();
    for query in queries {
        out.push(fixtures::texts(db, &query).await.expect("describe"));
    }
    out
}

#[tokio::test]
async fn the_schema_is_the_one_flyway_builds() {
    let db = migrated("schema").await;
    let (ours, theirs) = (describe(&db).await, describe(&oracle().await).await);
    assert!(
        ours[0].len() > 500,
        "the schema is not empty: {} columns",
        ours[0].len()
    );
    assert_eq!(ours[0], theirs[0], "columns");
    assert_eq!(ours[1], theirs[1], "indexes");
    assert_eq!(ours[2], theirs[2], "constraints");
}

#[tokio::test]
async fn a_database_flyway_migrated_opens_unchanged() {
    let report = migrate::migrate(&oracle().await).await.expect("validates");
    assert!(report.applied.is_empty() && report.future.is_empty());
}

#[tokio::test]
async fn a_changed_migration_is_refused() {
    let db = migrated("changed").await;
    fixtures::execute(
        &db,
        "update flyway_schema_history set checksum = checksum + 1 where version = '7'",
    )
    .await
    .expect("tamper");
    let refusal = migrate::migrate(&db).await.expect_err("refused");
    assert!(refusal.to_string().contains("V7__"), "{refusal}");
}

#[tokio::test]
async fn the_audit_chain_holds_under_concurrent_writers() {
    let db = migrated("audit").await;
    // Two writers, as two instances would be, with clocks thirty seconds apart, on tasks of their own.
    let writers = [
        Arc::new(audit::AuditWriter::new()),
        Arc::new(audit::AuditWriter::new()),
    ];
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..20_usize {
        let (db, writer) = (db.clone(), writers[i % 2].clone());
        let at = if i % 2 == 0 {
            now
        } else {
            now - Duration::seconds(30)
        };
        tasks.spawn(async move {
            let record = audit::Record::new(
                AuditOperation::SettingUpdated,
                i.to_string(),
                format!("entry {i} — é😀"),
            )
            .by("tester");
            writer.append(&db, &record, at).await
        });
    }
    while let Some(outcome) = tasks.join_next().await {
        outcome.expect("task").expect("appended");
    }
    let entries = audit::all_in_chain_order(&db).await.expect("read");
    assert_eq!(entries.len(), 20);
    let verifiable: Vec<_> = entries.iter().map(audit::StoredEntry::verifiable).collect();
    assert_eq!(verify_chain(&verifiable).broken, None);
    // One chain, no fork: every entry but the first points at its predecessor.
    for pair in entries.windows(2) {
        assert_eq!(pair[1].previous_hash, pair[0].entry_hash);
        assert!(pair[1].timestamp > pair[0].timestamp);
    }

    // Deleting an entry in the middle is caught.
    fixtures::execute(
        &db,
        &format!("delete from t_audit_log where id = '{}'", entries[7].id),
    )
    .await
    .expect("delete");
    let after: Vec<_> = audit::all_in_chain_order(&db)
        .await
        .expect("read")
        .iter()
        .map(audit::StoredEntry::verifiable)
        .collect();
    assert!(verify_chain(&after).broken.is_some());
}

#[tokio::test]
async fn users_sessions_and_settings() {
    let db = migrated("access").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let id = users::insert(
        &db,
        "Alice",
        Some("Alice A."),
        Role::User,
        "$argon2id$x",
        true,
        now,
    )
    .await
    .expect("insert");
    let found = users::find_by_username(&db, &name("Alice"))
        .await
        .expect("query")
        .expect("found");
    assert_eq!(
        (
            found.id,
            found.role,
            found.active,
            found.must_change_password,
            found.mfa_enabled
        ),
        (id, Role::User, true, true, false)
    );
    // The column's comparison, as on the Java side: MySQL's collation folds case, PostgreSQL does not.
    let folded = users::find_by_username(&db, &name("alice"))
        .await
        .expect("query")
        .map(|a| a.id);
    match db.engine() {
        Engine::MySql => assert_eq!(folded, Some(id)),
        Engine::Postgres => assert_eq!(folded, None),
    }

    let session = sessions::Session {
        token_hash: "h".repeat(64),
        user_id: id,
        created_at: now,
        last_seen_at: now,
        expires_at: now + Duration::hours(12),
    };
    sessions::insert(
        &db,
        &session,
        sessions::Origin {
            user_agent: Some("ua"),
            ip_address: Some("10.0.0.1"),
        },
    )
    .await
    .expect("session");
    assert_eq!(
        sessions::find(&db, &session.token_hash)
            .await
            .expect("find"),
        Some(session.clone())
    );
    assert_eq!(
        sessions::delete_others(&db, id, Some(&session.token_hash))
            .await
            .expect("others"),
        0
    );
    assert_eq!(
        sessions::delete_others(&db, id, None).await.expect("all"),
        1
    );

    // Absent is the default; cleared is empty.
    assert_eq!(
        settings::get(&db, "target_visibility").await.expect("get"),
        None
    );
    settings::put(&db, "target_visibility", "")
        .await
        .expect("put");
    assert_eq!(
        settings::get(&db, "target_visibility")
            .await
            .expect("get")
            .as_deref(),
        Some("")
    );
    settings::put(&db, "target_visibility", "assigned")
        .await
        .expect("upsert");
    assert_eq!(
        settings::get(&db, "target_visibility")
            .await
            .expect("get")
            .as_deref(),
        Some("assigned")
    );

    // The first account is created once, and seeds the partitioned mode — only on an empty table.
    let empty = migrated("bootstrap").await;
    assert!(
        users::create_first(&empty, &name("admin"), "$argon2id$x", now)
            .await
            .expect("first")
    );
    assert!(
        !users::create_first(&empty, &name("admin2"), "$argon2id$x", now)
            .await
            .expect("second")
    );
    assert_eq!(
        settings::get(&empty, "target_visibility")
            .await
            .expect("get")
            .as_deref(),
        Some("assigned")
    );
}

#[tokio::test]
async fn visibility_follows_grants_teams_and_projects() {
    let db = migrated("visibility").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let user = users::insert(&db, "bob", None, Role::User, "x", false, now)
        .await
        .expect("user");
    let mut repositories = Vec::new();
    for i in 0..4 {
        repositories.push(
            fixtures::repository(
                &db,
                &format!("https://git.example/r{i}.git"),
                &format!("r{i}"),
            )
            .await
            .expect("repository"),
        );
    }

    // No row: `everyone`, the upgrade's default.
    assert_eq!(
        visibility::allowance(&db, user, Role::User)
            .await
            .expect("allowance")
            .visibility,
        Visibility::Everything
    );

    settings::put(&db, "target_visibility", "assigned")
        .await
        .expect("partition");
    let nothing = visibility::allowance(&db, user, Role::User)
        .await
        .expect("allowance");
    assert!(
        nothing.visibility.is_empty(),
        "an account in no team, with no grant and no project, sees nothing"
    );
    assert!(
        targets::list_repositories(&db, &nothing.visibility, None)
            .await
            .expect("list")
            .is_empty()
    );
    assert_eq!(
        visibility::allowance(&db, user, Role::Auditor)
            .await
            .expect("auditor")
            .visibility,
        Visibility::Everything
    );

    fixtures::grant(&db, Some(user), None, "repository", repositories[0])
        .await
        .expect("grant");
    let team = fixtures::team(&db, "t", now).await.expect("team");
    fixtures::member(&db, team, user).await.expect("member");
    fixtures::grant(&db, None, Some(team), "repository", repositories[2])
        .await
        .expect("team grant");

    let some = visibility::allowance(&db, user, Role::User)
        .await
        .expect("allowance")
        .visibility;
    assert!(some.permits(ScanTarget::Repository(RepositoryId(repositories[0]))));
    assert!(
        some.permits(ScanTarget::Repository(RepositoryId(repositories[2]))),
        "through the team"
    );
    assert!(!some.permits(ScanTarget::Repository(RepositoryId(repositories[1]))));
    let listed: Vec<i64> = targets::list_repositories(&db, &some, None)
        .await
        .expect("list")
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(listed, vec![repositories[0], repositories[2]]);
}

#[tokio::test]
async fn gate_policies_version_and_the_backlog_reads_as_the_gate_reads_it() {
    use vectispire_domain::gate::GatePolicy;
    use vectispire_domain::gate::PolicyScope;
    use vectispire_domain::issue::{Severity, TriageStatus};
    use vectispire_domain::scan::ScanStatus;
    use vectispire_storage::gate;

    let db = migrated("gate").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let repository = fixtures::repository(&db, "https://git.example/org/app.git", "")
        .await
        .expect("repository");
    let target = ScanTarget::Repository(RepositoryId(repository));

    // Versions: saving again supersedes; one active per scope; clearing leaves none.
    let strict = GatePolicy {
        fail_on_severity: Some(Severity::Medium),
        ..GatePolicy::BUILT_IN
    };
    assert_eq!(
        gate::store(
            &db,
            PolicyScope::Global,
            &strict,
            Some("  first  "),
            "ciso",
            now
        )
        .await
        .expect("v1")
        .stored
        .version,
        1
    );
    let second = gate::store(
        &db,
        PolicyScope::Global,
        &GatePolicy {
            fail_on_severity: None,
            ..strict
        },
        None,
        "ciso",
        now,
    )
    .await
    .expect("v2");
    assert_eq!(
        (
            second.stored.version,
            second.stored.policy.fail_on_severity,
            second.note
        ),
        (2, None, None)
    );
    gate::store(&db, PolicyScope::Target(target), &strict, None, "ciso", now)
        .await
        .expect("target");
    let active = gate::active_policies(&db).await.expect("active");
    assert_eq!(active.len(), 2, "one active version per scope");
    assert!(
        gate::clear(&db, PolicyScope::Target(target))
            .await
            .expect("clear")
    );
    assert!(
        !gate::clear(&db, PolicyScope::Target(target))
            .await
            .expect("clear again"),
        "only once"
    );

    // The backlog: open issues only, an unreadable triage status read as under review.
    let base = fixtures::IssueFixture {
        repository,
        fingerprint: "f1",
        kind: "vulnerability",
        severity: "HIGH",
        identifier: "CVE-1",
        kev: true,
        fix_versions: Some("1.2.3"),
        triage_status: "not_affected",
        state: "open",
    };
    fixtures::issue(&db, &base, now).await.expect("issue");
    fixtures::issue(
        &db,
        &fixtures::IssueFixture {
            fingerprint: "f2",
            state: "resolved",
            ..base.clone()
        },
        now,
    )
    .await
    .expect("resolved");
    fixtures::issue(
        &db,
        &fixtures::IssueFixture {
            fingerprint: "f3",
            triage_status: "???",
            kev: false,
            ..base.clone()
        },
        now,
    )
    .await
    .expect("odd triage");
    let issues = gate::open_issues(&db, target).await.expect("issues");
    assert_eq!(issues.len(), 2);
    assert_eq!(
        (issues[0].severity, issues[0].kev, issues[0].triage),
        (Severity::High, true, Some(TriageStatus::NotAffected))
    );
    assert_eq!(issues[1].triage, Some(TriageStatus::UnderReview));

    // The newest *finished* scan: an in-flight one after it does not count.
    assert_eq!(
        gate::latest_finished_scan(&db, target).await.expect("none"),
        None
    );
    fixtures::scan(&db, repository, "failed", now)
        .await
        .expect("scan");
    fixtures::scan(&db, repository, "completed", now)
        .await
        .expect("scan");
    fixtures::scan(&db, repository, "scanning", now)
        .await
        .expect("scan");
    assert_eq!(
        gate::latest_finished_scan(&db, target)
            .await
            .expect("latest"),
        Some(ScanStatus::Completed)
    );

    // Names: a blank chosen name falls back to the URL's last two segments.
    assert_eq!(
        gate::target_names(&db)
            .await
            .expect("names")
            .get(&target)
            .map(String::as_str),
        Some("org/app")
    );
}

/// The queue's writes repeat their condition: between the agent's report being read and applied, the
/// lease may lapse and the scan be taken again — by another worker, or by this one at the next attempt.
#[tokio::test]
async fn a_released_attempt_is_the_one_still_held() {
    let db = migrated("queue_release").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let repository = fixtures::repository(&db, "https://git.example/q.git", "q")
        .await
        .expect("repository");
    let scan = fixtures::claimed_scan(
        &db,
        repository,
        "worker-a",
        2,
        now + Duration::minutes(5),
        now,
    )
    .await
    .expect("scan");
    let failed = vectispire_domain::scan::ScanStatus::Failed;

    assert!(
        !vectispire_storage::queue::renew_lease(&db, scan, "worker-b", now)
            .await
            .expect("renew")
    );
    assert_eq!(
        vectispire_storage::queue::held_attempt(&db, scan, "worker-b")
            .await
            .expect("held"),
        None
    );
    assert_eq!(
        vectispire_storage::queue::held_attempt(&db, scan, "worker-a")
            .await
            .expect("held"),
        Some(2)
    );
    // A report for the first attempt, arriving while the second runs, changes nothing.
    assert!(
        !vectispire_storage::queue::release_attempt(&db, scan, "worker-a", 1, failed, "late", None)
            .await
            .expect("release")
    );
    assert!(
        !vectispire_storage::queue::release_attempt(
            &db, scan, "worker-b", 2, failed, "not mine", None
        )
        .await
        .expect("release")
    );
    assert!(
        vectispire_storage::queue::release_attempt(&db, scan, "worker-a", 2, failed, "now", None)
            .await
            .expect("release")
    );
    assert!(
        !vectispire_storage::queue::release_attempt(
            &db, scan, "worker-a", 2, failed, "twice", None
        )
        .await
        .expect("release")
    );
    let stored = fixtures::pairs(
        &db,
        &format!("select status, error from t_scan where id = {scan} and claimed_by is null"),
    )
    .await
    .expect("scan");
    assert_eq!(stored, [("failed".to_owned(), "now".to_owned())]);
}

/// Two polls of one agent — two processes sharing its key, two control planes — race behind the
/// agent's row: under a limit of one, one takes and the other is told it is full, whatever rows they
/// read. And one scan offered to two agents goes to one of them.
#[tokio::test]
async fn the_claim_holds_the_limit_and_hands_a_scan_once_under_concurrent_polls() {
    let db = migrated("queue_claim_race").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let mut agents = Vec::new();
    for n in 1..=2 {
        let id = format!("00000000-0000-4000-8000-00000000000{n}");
        let key = format!("00000000-0000-4000-8000-0000000000k{n}");
        fixtures::api_key(&db, &key, "zsk_abcdefgh", "hash", "agent", None, now)
            .await
            .expect("key");
        let agent = fixtures::AgentFixture {
            id: &id,
            name: "racer",
            key_id: &key,
            enabled: true,
            max_concurrent: Some(1),
            signing_public_key: None,
        };
        fixtures::agent(&db, &agent, now).await.expect("agent");
        agents.push(vectispire_domain::agent::AgentId(id.parse().expect("uuid")));
    }
    let mut scans = Vec::new();
    for n in 0..8 {
        let container = fixtures::container(&db, &format!("img/{n}"), "1")
            .await
            .expect("container");
        let scan = fixtures::PendingScan {
            repository: None,
            container: Some(container),
            required_label: None,
            created_at: now,
            not_before: None,
        };
        scans.push(fixtures::pending_scan(&db, &scan).await.expect("scan"));
    }
    let lease = now + Duration::minutes(20);

    // Eight polls of the first agent, each reading a different candidate.
    let polls = scans.iter().map(|&scan| {
        let db = db.clone();
        let agent = agents[0];
        tokio::spawn(async move {
            vectispire_storage::queue::take_within_limit(&db, agent, 1, &[scan], now, lease).await
        })
    });
    let taken = futures_taken(polls).await;
    assert_eq!(taken, 1, "an agent with a limit of one holds one scan");
    assert_eq!(
        vectispire_storage::queue::count_held(&db, &agents[0].to_string(), now)
            .await
            .expect("held"),
        1
    );

    // One scan, both agents (the second has room): taken once.
    let contested = *scans.last().expect("scan");
    let race = (0..2).flat_map(|_| agents.clone()).map(|agent| {
        let db = db.clone();
        tokio::spawn(async move {
            vectispire_storage::queue::take_within_limit(&db, agent, 4, &[contested], now, lease)
                .await
        })
    });
    let _ = futures_taken(race).await;
    let holders = fixtures::scalar(&db, &format!("select count(*) from t_scan where id = {contested} and status = 'scanning' and attempts = 1")).await.expect("count");
    assert_eq!(holders, 1);
}

async fn futures_taken(
    handles: impl Iterator<
        Item = tokio::task::JoinHandle<
            vectispire_storage::Result<vectispire_storage::queue::Taken>,
        >,
    >,
) -> usize {
    let mut taken = 0;
    for handle in handles {
        if let vectispire_storage::queue::Taken::Scan { .. } =
            handle.await.expect("join").expect("take")
        {
            taken += 1;
        }
    }
    taken
}

/// Enrichment reads the stored feeds, keyed as the scan spelled each identifier; a feed never
/// synchronised gives nothing — never a zero score, never "exploited by nobody".
#[tokio::test]
async fn enrichment_reads_the_current_generation_and_the_kev_catalogue() {
    let db = migrated("threat_intel").await;
    let ids = [
        "CVE-2024-0001",
        " cve-2024-0001",
        "CVE-2024-0002",
        "GHSA-xxxx",
        "generic-api-key",
    ]
    .map(str::to_owned);
    let nothing = vectispire_storage::threat_intel::enrichment(&db, &ids)
        .await
        .expect("enrichment");
    assert!(nothing.epss_scores.is_empty() && nothing.exploited.is_empty());

    for statement in [
        // The migrations seed the singleton row, never synchronised: that is the case asserted above.
        "update t_threat_intel_sync set last_synced_at = '2026-06-01 00:00:00', epss_generation = 2 where id = 1",
        "insert into t_epss_score (generation, cve_id, score, percentile) values (1, 'CVE-2024-0001', 0.9, 0.99)",
        "insert into t_epss_score (generation, cve_id, score, percentile) values (2, 'CVE-2024-0001', 0.25, 0.8)",
        "insert into t_epss_score (generation, cve_id, score, percentile) values (2, 'CVE-2024-0003', 0.5, 0.9)",
        "insert into t_threat_intel_feed (cve_id, is_kev, updated_at) values ('CVE-2024-0001', true, '2026-06-01 00:00:00')",
        "insert into t_threat_intel_feed (cve_id, is_kev, updated_at) values ('CVE-2024-0002', false, '2026-06-01 00:00:00')",
    ] {
        fixtures::execute(&db, statement).await.expect(statement);
    }
    let found = vectispire_storage::threat_intel::enrichment(&db, &ids)
        .await
        .expect("enrichment");
    // The current generation's score, under both spellings the scan used; none for an unscored CVE.
    assert_eq!(
        found.epss_scores,
        [
            ("CVE-2024-0001".to_owned(), 0.25),
            (" cve-2024-0001".to_owned(), 0.25)
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        found.exploited,
        ["CVE-2024-0001".to_owned(), " cve-2024-0001".to_owned()]
            .into_iter()
            .collect()
    );
}

/// Two instances reading the same due message: one claim takes it, the other is turned away until the
/// claim lapses — or each of them would deliver every webhook, card and mail.
#[tokio::test]
async fn an_outbox_message_is_claimed_by_one_relay_at_a_time() {
    let db = migrated("outbox_claim").await;
    let at = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    fixtures::execute(
        &db,
        "insert into t_outbox_message (id, message_type, payload, status, attempts, created_at)
         values ('00000000-0000-4000-8000-000000000001', 'agent_result_audit', '{}', 'pending', 0, '2026-06-01 11:00:00')",
    )
    .await
    .expect("message");
    let id = "00000000-0000-4000-8000-000000000001";
    let until = at + vectispire_domain::outbox::CLAIM_WINDOW;
    assert!(
        vectispire_storage::outbox::claim(&db, id, at, until)
            .await
            .expect("claim")
    );
    assert!(
        !vectispire_storage::outbox::claim(&db, id, at, until)
            .await
            .expect("claim")
    );
    assert!(
        vectispire_storage::outbox::due(&db, &["agent_result_audit"], at, 20)
            .await
            .expect("due")
            .is_empty()
    );
    // Lapsed: another relay may take it.
    assert!(
        vectispire_storage::outbox::claim(&db, id, until, until + Duration::minutes(5))
            .await
            .expect("claim")
    );
}

/// A lease renewed between the sweep's read and its release is not reclaimed: the statement checks the
/// lapse again.
#[tokio::test]
async fn a_lease_renewed_meanwhile_is_not_reclaimed() {
    let db = migrated("lapsed_release").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let repository = fixtures::repository(&db, "https://git.example/r.git", "r")
        .await
        .expect("repository");
    let scan = fixtures::claimed_scan(&db, repository, "agent", 1, now + Duration::minutes(5), now)
        .await
        .expect("scan");
    let pending = vectispire_domain::scan::ScanStatus::Pending;
    assert!(
        !vectispire_storage::queue::release_lapsed(&db, scan, now, pending, None, None)
            .await
            .expect("release")
    );
    let later = now + Duration::minutes(6);
    assert!(
        vectispire_storage::queue::release_lapsed(&db, scan, later, pending, None, None)
            .await
            .expect("release")
    );
}

/// The change-review reading's claim (`ForgeReviewReadingRepository.claim`): the condition the statement holds is
/// what keeps two instances from reading one forge project at once, and a fresh reading from being read again.
#[tokio::test]
async fn a_change_review_reading_is_claimed_once_while_held_and_only_when_due() {
    use vectispire_domain::forges::reviews::ReviewState;
    use vectispire_storage::forge_reviews::{self as store, Written};
    let db = migrated("forge_review_claim").await;
    let now = Instant::utc(2026, 12, 8, 12, 0, 0).expect("instant");
    let id = store::row(&db, 7, "", 30)
        .await
        .expect("row")
        .expect("created");
    assert_eq!(
        store::row(&db, 7, "", 30).await.expect("row"),
        Some(id),
        "one row per repository and branch"
    );
    let claim = |at: Instant, window: i64| {
        let db = db.clone();
        async move {
            store::claim(
                &db,
                id,
                at,
                at + Duration::minutes(15),
                at - Duration::hours(6),
                window,
            )
            .await
            .expect("claim")
        }
    };
    assert!(claim(now, 30).await, "never read: due and free");
    assert!(!claim(now, 30).await, "held by the first claimant");
    assert!(
        claim(now + Duration::minutes(16), 30).await,
        "a claim that lapsed is free again"
    );
    store::write(
        &db,
        id,
        &Written {
            state: ReviewState::Unlinked,
            link: None,
            window_days: 30,
            read_at: now,
            reason: Some(&"x".repeat(1_200)),
            evidence: None,
        },
    )
    .await
    .expect("written");
    let stored = store::all(&db).await.expect("rows");
    assert_eq!(stored[0].claimed_until, None, "the write lets the claim go");
    assert_eq!(stored[0].reason.as_deref().map(str::len), Some(1_000));
    assert!(
        !claim(now + Duration::hours(1), 30).await,
        "read an hour ago"
    );
    assert!(
        claim(now + Duration::hours(1), 90).await,
        "a wider window than the one read is due"
    );
    store::release(&db, id).await.expect("released");
    assert!(
        claim(now + Duration::hours(7), 30).await,
        "past the refresh: due again"
    );
}

/// The built-in worker's take (`ScanQueue.claim`): conditional on the scan still pending and due, so two
/// instances take it once, and the attempt it counts is the one it reports against.
#[tokio::test]
async fn a_scan_is_taken_once_for_the_built_in_worker_and_its_attempt_counted() {
    let db = migrated("worker_take").await;
    let now = Instant::utc(2026, 12, 8, 12, 0, 0).expect("instant");
    let repository = fixtures::repository(&db, "https://git.example/a.git", "a")
        .await
        .expect("repository");
    let pending = |not_before: Option<Instant>| fixtures::PendingScan {
        repository: Some(repository),
        container: None,
        required_label: None,
        created_at: now,
        not_before,
    };
    let scan = fixtures::pending_scan(&db, &pending(None))
        .await
        .expect("scan");
    let lease = now + Duration::minutes(20);
    let take = |worker: &'static str, scan: i64| {
        let db = db.clone();
        async move {
            vectispire_storage::queue::take(&db, scan, worker, now, lease)
                .await
                .expect("take")
        }
    };
    assert_eq!(take("host/aaaaaaaa", scan).await, Some(1));
    assert_eq!(take("host/bbbbbbbb", scan).await, None, "taken already");
    let waiting = fixtures::pending_scan(&db, &pending(Some(now + Duration::minutes(1))))
        .await
        .expect("waiting");
    assert_eq!(
        take("host/aaaaaaaa", waiting).await,
        None,
        "not due: serving out its retry delay"
    );
    assert_eq!(
        vectispire_storage::queue::count_held(&db, "host/aaaaaaaa", now)
            .await
            .expect("held"),
        1
    );
}
