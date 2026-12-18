//! `vectispire migrate` on one server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): a Java installation
//! converted into a Rust one and every promise of the switch checked on it, the Java version older than the
//! baseline converted through Java's own migrations, and each refusal — on the guard it names, the source
//! otherwise convertible. Fails without the URL: a suite that skips itself reports green having checked
//! nothing. MySQL ↔ PostgreSQL: `tests/java_migration_cross.rs`.

#![allow(clippy::panic, clippy::expect_used, clippy::too_many_lines)]

mod switch;

use switch::{
    App, assert_converted, convert, convert_keyed, convert_with, empty_target, java_installation,
    server_url,
};
use vectispire_server::migration::{MigrationError, Options};
use vectispire_storage::{fixtures, migrate};

fn name(case: &str, side: &str) -> String {
    format!("vectispire_rust_switch_{case}_{side}")
}

/// Evidence as the Java control plane stored it (V105) for the installation's scan: a cataloguer's run
/// without output and a matcher's with its gzip member. The scan's id and the member.
async fn java_evidence(db: &vectispire_storage::Database) -> (i64, Vec<u8>) {
    use vectispire_domain::scan_evidence::{DEFAULT_RAW_CAP_BYTES, EvidenceTool, keep};
    let scan = fixtures::scalar(db, "select max(id) from t_scan")
        .await
        .expect("the scan");
    let report = "NAME VERSION VULNERABILITY\nopenssl 3.0.1 CVE-2026-0001\n";
    let kept = keep(EvidenceTool::Grype, report, DEFAULT_RAW_CAP_BYTES);
    let member = kept.gzip.expect("kept");
    let hex: String = member.iter().map(|b| format!("{b:02x}")).collect();
    let (bytes, yes) = match db.engine() {
        vectispire_storage::Engine::MySql => (format!("unhex('{hex}')"), "1"),
        vectispire_storage::Engine::Postgres => (format!("decode('{hex}', 'hex')"), "true"),
    };
    fixtures::execute(
        db,
        &format!(
            "update t_scan set scanned_commit = '0123456789abcdef0123456789abcdef01234567', evidence_reported = {yes}
              where id = {scan}"
        ),
    )
    .await
    .expect("the scan's side");
    fixtures::execute(
        db,
        &format!(
            "insert into t_scan_evidence (scan_id, tool, image_ref, image_digest, tool_version, started_at, ended_at,
                                          exit_code, details, raw, raw_sha256, raw_bytes, raw_absent_reason)
             values ({scan}, 'syft', 'anchore/syft:v1.18.1', null, '1.18.1', '2026-05-01 10:00:00', '2026-05-01 10:00:05',
                     0, '{{}}', null, null, null, 'Kept as the scan''s SBOM, not stored twice.'),
                    ({scan}, 'grype', 'anchore/grype:v0.87.0', 'sha256:{}', '0.87.0', '2026-05-01 10:00:05.123456',
                     '2026-05-01 10:00:09', 0, '{{\"databaseGeneration\":\"v6\"}}', {bytes}, '{}', {}, null)",
            "c".repeat(64),
            kept.sha256.expect("digest"),
            kept.bytes.expect("size")
        ),
    )
    .await
    .expect("Java's evidence");
    (scan, member)
}

async fn tables(db: &vectispire_storage::Database) -> i64 {
    migrate::count_tables(db).await.expect("count")
}

#[tokio::test]
async fn a_java_installation_becomes_a_rust_one() {
    let url = server_url();
    let source = java_installation(&url, &name("whole", "java")).await;
    let (scan, output) = java_evidence(&source.db).await;
    let (target, target_url) = empty_target(&url, &name("whole", "rust")).await;
    let (outcome, log) = convert(&source.url, &target_url).await;
    let summary = outcome.unwrap_or_else(|e| panic!("{e}\n{}", log.join("\n")));
    assert_eq!(summary.java_version, migrate::BASELINE_JAVA_VERSION);
    assert!(summary.rows > 30, "{summary:?}");
    // Every Rust migration after the baseline, as embedded — not a list to keep up by hand.
    let after_baseline: Vec<u32> = migrate::migrations(target.engine())
        .expect("migrations")
        .iter()
        .map(|m| m.version)
        .filter(|version| *version > migrate::BASELINE)
        .collect();
    assert_eq!(summary.rust_migrations, after_baseline);
    assert!(
        log.iter().any(|l| l.starts_with("verified:"))
            && log.iter().any(|l| l.starts_with("done"))
            // The sealed values were counted on the source and compared: a census that cannot be read is said.
            && !log.iter().any(|l| l.contains("NOT compared") || l.contains("could not be counted")),
        "{log:#?}"
    );
    assert!(
        log.iter()
            .any(|l| l.starts_with("repositories cloned over git://") && l.contains("legacy (#")),
        "the git:// repository is named: {log:#?}"
    );
    assert!(
        !log.iter().any(|l| l.contains("rust-test")),
        "no password on the log: {log:#?}"
    );
    assert_converted(&source, &target).await;
    // A scan's evidence, as Java's V105 kept it, is the Rust one's: the output byte for byte, served again.
    let read = vectispire_storage::scan_evidence::read(&target, scan, true)
        .await
        .expect("read")
        .expect("the scan");
    assert!(read.examined.evidence_reported);
    assert_eq!(
        read.examined.scanned_commit.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    let tools: Vec<&str> = read.records.iter().map(|r| r.tool.as_str()).collect();
    assert_eq!(tools, ["syft", "grype"]);
    assert_eq!(read.records[1].raw.as_deref(), Some(output.as_slice()));
    assert_eq!(
        read.records[0].raw_absent_reason.as_deref(),
        Some("Kept as the scan's SBOM, not stored twice.")
    );
    assert!(
        vectispire_domain::scan_evidence_bundle::parts(None, &read.records).is_ok(),
        "the converted output still matches its digest"
    );
    // The source is left as it was: a Java database, still Flyway's.
    assert_eq!(
        vectispire_storage::java_schema::installed(&source.db)
            .await
            .expect("still Java")
            .version,
        migrate::BASELINE_JAVA_VERSION
    );
}

/// A Java database two versions behind the baseline: its schema rebuilt from Java's files, the rows copied,
/// then V101 and V102 played on them as the Java control plane would have — and the database a Rust one.
#[tokio::test]
async fn an_older_java_version_is_converted_through_javas_own_migrations() {
    let url = server_url();
    let source = fixtures::java_database_at(&url, &name("older", "java"), 100)
        .await
        .expect("a Java database at V100");
    let hash = vectispire_crypto::hash_password_with(switch::PASSWORD, 64, 1, 1).expect("hash");
    // V100's `t_user`, without V102's `scim_managed`: written by hand, as storage writes V102's.
    fixtures::execute_bound(
        &source,
        "insert into t_user (username, password, role, is_active, must_change_password, created_at, updated_at)
         values ('admin', ?, 'ADMIN', true, false, '2026-08-01 10:00:00', '2026-08-01 10:00:00')",
        &[&hash],
    )
    .await
    .expect("an account at V100");
    let (target, target_url) = empty_target(&url, &name("older", "rust")).await;
    let (outcome, log) = convert(
        &fixtures::database_url(&url, &name("older", "java")).expect("url"),
        &target_url,
    )
    .await;
    let summary = outcome.unwrap_or_else(|e| panic!("{e}\n{}", log.join("\n")));
    assert_eq!(summary.java_version, 100);
    assert!(
        log.iter()
            .any(|l| l.contains("[101, 102, 103, 104, 105, 106] played")),
        "{log:#?}"
    );
    let reached = fixtures::texts(
        &target,
        "select kind from vectispire_schema_history order by installed_rank",
    )
    .await
    .expect("history");
    // The import, the baseline reached by Java's own files, then every Rust migration after it — read from
    // the embedded ones, so that a new migration is not a new number here.
    let after_baseline = migrate::migrations(target.engine())
        .expect("migrations")
        .iter()
        .filter(|m| m.version > migrate::BASELINE)
        .count();
    assert!(after_baseline >= 1);
    let mut expected = vec!["JAVA_IMPORT", "BASELINE_REACHED"];
    expected.extend(std::iter::repeat_n("SQL", after_baseline));
    assert_eq!(reached, expected);
    assert_eq!(
        App::on(&target).login("admin").await.status,
        axum::http::StatusCode::OK,
        "the account signs in on the converted database"
    );
    assert!(
        migrate::migrate(&target)
            .await
            .expect("a start")
            .applied
            .is_empty()
    );
}

fn refused(outcome: Result<vectispire_server::migration::Summary, MigrationError>) -> String {
    match outcome {
        Err(error @ MigrationError::Refused(_)) => {
            assert_eq!(error.exit_code(), 2);
            error.to_string()
        }
        other => panic!("not refused: {other:?}"),
    }
}

#[tokio::test]
async fn a_newer_java_version_is_refused_and_nothing_written() {
    let url = server_url();
    let source = fixtures::java_database(&url, &name("newer", "java"))
        .await
        .expect("a Java database");
    // The version after the newest this build carries, whichever that is.
    let future = migrate::BASELINE_JAVA_VERSION + 1;
    fixtures::execute(
        &source,
        &format!(
            "insert into flyway_schema_history (installed_rank, version, description, type, script, checksum, installed_by, execution_time, success)
             values (1000, '{future}', 'from the future', 'SQL', 'V{future}__from_the_future.sql', 1, 'java', 1, true)"
        ),
    )
    .await
    .expect("a newer version");
    let (target, target_url) = empty_target(&url, &name("newer", "rust")).await;
    let (outcome, _) = convert(
        &fixtures::database_url(&url, &name("newer", "java")).expect("url"),
        &target_url,
    )
    .await;
    let refusal = refused(outcome);
    assert!(
        refusal.contains(&format!(
            "Java V{future}, newer than V{}",
            migrate::BASELINE_JAVA_VERSION
        )),
        "{refusal}"
    );
    assert_eq!(tables(&target).await, 0, "nothing was written");
}

/// **Dates the Java control plane wrote in local time are refused, the offset named, nothing written.**
/// `datetime(6)` holds no zone and Rust reads UTC: an installation whose Java container had `TZ` set would
/// convert with every date moved by an hour or two, and before this check it converted *successfully* —
/// the audit chain, the only witness, read "broken on the source already". Here every audit entry of a
/// Java installation is moved two hours, as such a control plane stored them: the refusal names
/// `UTC+02:00`, and no option lifts it.
#[tokio::test]
async fn dates_written_in_local_time_are_refused_and_nothing_written() {
    let url = server_url();
    let source = java_installation(&url, &name("zone", "java")).await;
    let moved = match source.db.engine() {
        vectispire_storage::Engine::MySql => {
            "update t_audit_log set `timestamp` = `timestamp` + interval 2 hour"
        }
        vectispire_storage::Engine::Postgres => {
            "update t_audit_log set \"timestamp\" = \"timestamp\" + interval '2 hours'"
        }
    };
    fixtures::execute(&source.db, moved).await.expect("moved");
    let (target, target_url) = empty_target(&url, &name("zone", "rust")).await;
    for options in [
        Options::default(),
        Options {
            accept_broken_audit_chain: true,
            ..Options::default()
        },
    ] {
        let (outcome, log) = convert_with(&source.url, &target_url, options).await;
        let refusal = refused(outcome);
        assert!(
            refusal.contains("not written in UTC") && refusal.contains("UTC+02:00"),
            "{refusal}\n{log:#?}"
        );
        assert_eq!(tables(&target).await, 0, "nothing was written");
    }
}

/// **A source whose audit chain is broken is refused before anything is written**, the entry named — and
/// carried as it is only when the command line says so. One entry's description is rewritten by hand, as
/// an administrator with database access could have: that is the installation's history, not a time zone,
/// and the conversion must neither hide it behind a success nor invent a zone for it.
#[tokio::test]
async fn a_broken_audit_chain_is_refused_until_accepted() {
    let url = server_url();
    let source = java_installation(&url, &name("broken", "java")).await;
    // The derived table is MySQL's condition for naming, in a subquery, the table being updated.
    let rewritten = fixtures::execute(
        &source.db,
        "update t_audit_log set description = 'rewritten'
          where id = (select id from (select min(id) as id from t_audit_log where entry_hash is not null) chained)",
    )
    .await
    .expect("rewritten");
    assert_eq!(rewritten, 1, "the installation wrote chained entries");
    let (target, target_url) = empty_target(&url, &name("broken", "rust")).await;
    let (outcome, _) = convert(&source.url, &target_url).await;
    let refusal = refused(outcome);
    assert!(
        refusal.contains("audit chain does not verify")
            && refusal.contains("--accept-broken-audit-chain")
            && !refusal.contains("UTC"),
        "{refusal}"
    );
    assert_eq!(tables(&target).await, 0, "nothing was written");

    let (outcome, log) = convert_with(
        &source.url,
        &target_url,
        Options {
            accept_broken_audit_chain: true,
            ..Options::default()
        },
    )
    .await;
    outcome.unwrap_or_else(|e| panic!("{e}\n{}", log.join("\n")));
    assert!(
        log.iter()
            .any(|l| l.contains("accepted as it is (--accept-broken-audit-chain)"))
            && log
                .iter()
                .any(|l| l.contains("broken on the source already, and carried as it was")),
        "{log:#?}"
    );
}

/// **Sealed values no configured key opens are refused before anything is written** — with no
/// `ENCRYPTION_KEY`, and with one that is not the Java control plane's. Both sides would count every value
/// unreadable, equal, and the comparison that proves the tokens and second factors open after the switch
/// would pass having proven nothing. Carried only when the command line says so, the stores named.
#[tokio::test]
async fn sealed_values_no_key_opens_are_refused_until_accepted() {
    let url = server_url();
    let source = java_installation(&url, &name("keyless", "java")).await;
    let (target, target_url) = empty_target(&url, &name("keyless", "rust")).await;
    let other = vectispire_crypto::EncryptionKey::derive(&base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        [9_u8; 32],
    ))
    .expect("key");
    for (keys, why) in [
        (
            vectispire_server::kms::Kms::default(),
            "ENCRYPTION_KEY is not set",
        ),
        (
            vec![other.clone()].into(),
            "is not the one they were sealed under",
        ),
    ] {
        let (outcome, _) = convert_keyed(&source.url, &target_url, Options::default(), keys).await;
        let refusal = refused(outcome);
        assert!(
            refusal.contains(why)
                && refusal.contains("SSH deploy keys (1)")
                && refusal.contains("TOTP secrets (1)")
                && refusal.contains("--accept-unreadable-sealed-values"),
            "{refusal}"
        );
        assert_eq!(tables(&target).await, 0, "nothing was written");
    }
    let (outcome, log) = convert_keyed(
        &source.url,
        &target_url,
        Options {
            accept_unreadable_sealed_values: true,
            ..Options::default()
        },
        vec![other].into(),
    )
    .await;
    outcome.unwrap_or_else(|e| panic!("{e}\n{}", log.join("\n")));
    assert!(
        log.iter()
            .any(|l| l.contains("accepted as they are (--accept-unreadable-sealed-values)")),
        "{log:#?}"
    );
}

/// **What V14 does to Java's gate policies is said, and what it cannot do is refused before writing.**
/// Java's schema had no key against two active policies of one scope, nor against a version held twice —
/// two saves at once left both. V14 switches every active policy but the latest off, in silence, and
/// fails its unique key on a version held twice *after* the copy. Here a repository has three policies:
/// versions 1 and 2 active, and a second version 2. Refused with the two named and nothing written; the
/// number corrected, the conversion names the policy it switches off and leaves the latest active.
#[tokio::test]
async fn javas_gate_policies_are_named_or_refused_before_anything_is_written() {
    let url = server_url();
    let source = java_installation(&url, &name("gate", "java")).await;
    let policy = |version: u32, active: &str, severity: &str| {
        format!(
            "insert into t_gate_policy (target_kind, target_id, version, is_active, fail_on_severity, fail_on_kev,
                                        fixable_only, include_triaged, include_ai_review, created_by, created_at)
             values ('repository', 4242, {version}, {active}, '{severity}', true, false, false, false, 'admin',
                     '2026-08-0{version} 10:00:00')"
        )
    };
    let mut ids = Vec::new();
    for statement in [
        policy(1, "true", "critical"),
        policy(2, "true", "high"),
        policy(2, "null", "medium"),
    ] {
        fixtures::execute(&source.db, &statement)
            .await
            .expect("a policy");
        ids.push(
            fixtures::scalar(&source.db, "select max(id) from t_gate_policy")
                .await
                .expect("id"),
        );
    }
    let (target, target_url) = empty_target(&url, &name("gate", "rust")).await;
    let (outcome, _) = convert(&source.url, &target_url).await;
    let refusal = refused(outcome);
    assert!(
        refusal.contains("share a version number")
            && refusal.contains(&format!("#{} (repository 4242, version 2)", ids[1]))
            && refusal.contains(&format!("#{} (repository 4242, version 2)", ids[2]))
            && !refusal.contains(&format!("#{} ", ids[0])),
        "{refusal}"
    );
    assert_eq!(tables(&target).await, 0, "nothing was written");

    fixtures::execute(
        &source.db,
        &format!("update t_gate_policy set version = 3 where id = {}", ids[2]),
    )
    .await
    .expect("a number of its own");
    let (outcome, log) = convert(&source.url, &target_url).await;
    outcome.unwrap_or_else(|e| panic!("{e}\n{}", log.join("\n")));
    let named = log
        .iter()
        .find(|l| l.starts_with("gate policies: active alongside a later one"))
        .unwrap_or_else(|| panic!("the policy switched off is named: {log:#?}"));
    assert!(
        named.contains(&format!("#{} (repository 4242, version 1)", ids[0]))
            && !named.contains(&format!("#{} ", ids[1])),
        "{named}"
    );
    assert_eq!(
        fixtures::scalar(
            &target,
            "select max(id) from t_gate_policy where target_kind = 'repository' and target_id = 4242 and is_active = true"
        )
        .await
        .expect("the active one"),
        ids[1],
        "the latest stays active, as Java applied it"
    );
    assert_eq!(
        fixtures::scalar(
            &target,
            "select count(*) from t_gate_policy where target_kind = 'repository' and target_id = 4242"
        )
        .await
        .expect("kept"),
        3,
        "no policy is dropped: a past verdict's rules stay readable"
    );
}

/// **A source that changes while it is copied fails the conversion.** A Java control plane left running —
/// or a second replica nobody stopped — keeps writing: a row changed after its page was read is in the
/// target as it was, the counts agree, the target reads back to what was written, and the last triage or
/// the last password is gone without a sign. Here a writer renames one team again and again for as long
/// as the conversion runs, never adding or removing a row: the source read a second time differs, and the
/// conversion stops with the target left unfinished.
#[tokio::test]
async fn a_source_changed_while_it_is_copied_fails_the_conversion() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let url = server_url();
    let source = java_installation(&url, &name("moving", "java")).await;
    fixtures::execute(
        &source.db,
        "insert into t_team (name, description, created_at) values ('Platform', 'v0', '2026-08-01 10:00:00')",
    )
    .await
    .expect("a team");
    let (_target, target_url) = empty_target(&url, &name("moving", "rust")).await;

    let running = Arc::new(AtomicBool::new(true));
    let writer = {
        let (db, running) = (source.db.clone(), Arc::clone(&running));
        tokio::spawn(async move {
            let mut turn = 0_u64;
            while running.load(Ordering::Relaxed) {
                turn += 1;
                fixtures::execute(
                    &db,
                    &format!("update t_team set description = 'v{turn}' where name = 'Platform'"),
                )
                .await
                .expect("renamed");
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            turn
        })
    };
    let (outcome, log) = convert(&source.url, &target_url).await;
    running.store(false, Ordering::Relaxed);
    let turns = writer.await.expect("the writer");
    assert!(turns > 1, "the writer wrote while the conversion ran");
    match outcome {
        Err(error @ MigrationError::Failed(_)) => {
            assert_eq!(error.exit_code(), 1);
            let said = error.to_string();
            assert!(
                said.contains("t_team") && said.contains("changed while they were being copied"),
                "{said}"
            );
        }
        other => panic!("not failed: {other:?}\n{}", log.join("\n")),
    }
    assert!(
        !log.iter()
            .any(|l| l.starts_with("verified:") || l.starts_with("done")),
        "{log:#?}"
    );
}

#[tokio::test]
async fn a_failed_flyway_migration_is_refused() {
    let url = server_url();
    let source = fixtures::java_database(&url, &name("failed", "java"))
        .await
        .expect("a Java database");
    let newest = vectispire_storage::java_schema::migrations(source.engine())
        .expect("embedded")
        .pop()
        .expect("at least one");
    fixtures::execute(
        &source,
        &format!(
            "update flyway_schema_history set success = false where version = '{}'",
            newest.version
        ),
    )
    .await
    .expect("a failed version");
    let (target, target_url) = empty_target(&url, &name("failed", "rust")).await;
    let (outcome, _) = convert(
        &fixtures::database_url(&url, &name("failed", "java")).expect("url"),
        &target_url,
    )
    .await;
    let refusal = refused(outcome);
    assert!(
        refusal.contains(&format!("{} failed", newest.script)),
        "{refusal}"
    );
    assert_eq!(tables(&target).await, 0, "nothing was written");
}

#[tokio::test]
async fn a_target_that_is_not_empty_is_refused() {
    let url = server_url();
    fixtures::java_database(&url, &name("occupied", "java"))
        .await
        .expect("a Java database");
    let source = fixtures::database_url(&url, &name("occupied", "java")).expect("url");
    let occupied = fixtures::migrated_database(&url, &name("occupied", "rust"))
        .await
        .expect("a Rust database");
    let before = tables(&occupied).await;
    let (outcome, _) = convert(
        &source,
        &fixtures::database_url(&url, &name("occupied", "rust")).expect("url"),
    )
    .await;
    let refusal = refused(outcome);
    assert!(
        refusal.contains(&format!("the target holds {before} tables")),
        "{refusal}"
    );
    assert_eq!(tables(&occupied).await, before);
    // Nor the Java database onto itself.
    let (outcome, _) = convert(&source, &source).await;
    assert!(refused(outcome).contains("the target holds"));
}

/// A conversion that stops after it began writing leaves a target every start refuses — never one that
/// looks converted. Here the source holds a column its version does not: found once the target exists.
#[tokio::test]
async fn a_conversion_that_stops_leaves_a_target_every_start_refuses() {
    let url = server_url();
    let source = fixtures::java_database(&url, &name("stopped", "java"))
        .await
        .expect("a Java database");
    fixtures::execute(&source, "alter table t_team add column added_by_hand int")
        .await
        .expect("altered");
    let (target, target_url) = empty_target(&url, &name("stopped", "rust")).await;
    let (outcome, _) = convert(
        &fixtures::database_url(&url, &name("stopped", "java")).expect("url"),
        &target_url,
    )
    .await;
    match outcome {
        Err(error @ MigrationError::Failed(_)) => {
            assert_eq!(error.exit_code(), 1);
            assert!(
                error.to_string().contains("t_team's columns differ"),
                "{error}"
            );
        }
        other => panic!("not a failure: {other:?}"),
    }
    let refusal = migrate::migrate(&target)
        .await
        .expect_err("a start refuses it");
    assert!(refusal.to_string().contains("did not finish"), "{refusal}");
}
