//! The storage against a real server — `VECTISPIRE_TEST_DB_URL`, `mysql://…` or `postgres://…`,
//! naming a database this suite may create siblings of (`vectispire_rust_<test>`). The same tests
//! run on both engines; the quality gate runs them on each.
//!
//! **No skip.** Without the URL every test fails: a suite that skips itself reports green without
//! having checked anything.
//!
//! The migration tests compare against `flyway_oracle`, a database on the same server migrated by
//! the real Flyway 12.4.0 (the version Spring Boot ships to the Java control plane) from Java's files —
//! what a Java database is, and what Rust's baseline must equal — with the engine's placeholders,
//! `MigrationDialect`'s:
//!
//! ```text
//! docker run --rm --network container:<server> -v <vectispire-rust>/crates/vectispire-storage/java-flyway:/m:ro flyway/flyway:12.4.0 \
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
#![expect(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use vectispire_domain::audit::{AuditOperation, verify_chain};
use vectispire_domain::role::Role;
use vectispire_domain::session::Assurance;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{RepositoryId, SessionId, UserId};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_storage::accounts;
use vectispire_storage::api_key_admin as accounts_keys;
use vectispire_storage::fixtures::{self, sibling};
use vectispire_storage::{
    Database, Engine, audit, java_schema, migrate, posture, sessions, settings, targets, users,
    visibility,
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
    // Java's migrations as `vectispire migrate` reads them, and as the tests build a Java database.
    let db = fresh("history").await;
    let report = java_schema::flyway_migrate(&db)
        .await
        .expect("migrations apply");
    assert_eq!(
        report.applied.len(),
        java_schema::migrations(db.engine())
            .expect("embedded")
            .len()
    );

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
    assert_eq!(ours.len(), report.applied.len());
    assert_eq!(ours, history(oracle().await).await);

    // A second start applies nothing.
    assert_eq!(
        java_schema::flyway_migrate(&db)
            .await
            .expect("idempotent")
            .applied,
        Vec::<u32>::new()
    );
}

/// The tables no schema comparison looks at: the migrators' own, and what Rust's migrations after the
/// baseline add.
const NOT_JAVAS: &str = "('flyway_schema_history', 'vectispire_schema_history', 't_schema_milestone', 't_administrator_removal')";

/// Every column, index and constraint, one text line each, read from inside the database:
/// PostgreSQL's catalogue describes the database it is connected to only.
async fn describe(db: &Database) -> Vec<Vec<String>> {
    let queries: Vec<String> = match db.engine() {
        Engine::MySql => vec![
            format!(
                "select {} from information_schema.columns where table_schema = database() and table_name not in {NOT_JAVAS}
                 order by table_name, ordinal_position",
                text(Engine::MySql, "concat_ws(' ', table_name, column_name, ordinal_position, column_type, is_nullable, coalesce(column_default, '<null>'), extra, coalesce(generation_expression, ''), coalesce(collation_name, ''))")
            ),
            format!(
                "select {} from information_schema.statistics where table_schema = database() and table_name not in {NOT_JAVAS}
                 order by table_name, index_name, seq_in_index",
                text(Engine::MySql, "concat_ws(' ', table_name, index_name, seq_in_index, coalesce(column_name, '<expr>'), non_unique)")
            ),
            format!(
                "select {} from information_schema.key_column_usage where table_schema = database() and table_name not in {NOT_JAVAS}
                 order by table_name, constraint_name, ordinal_position",
                text(Engine::MySql, "concat_ws(' ', table_name, constraint_name, column_name, coalesce(referenced_table_name, ''), coalesce(referenced_column_name, ''))")
            ),
            format!(
                "select {} from information_schema.table_constraints t
                   left join information_schema.check_constraints c
                     on c.constraint_schema = t.constraint_schema and c.constraint_name = t.constraint_name
                  where t.table_schema = database() and t.table_name not in {NOT_JAVAS}
                  order by 1",
                text(Engine::MySql, "concat_ws(' ', t.table_name, t.constraint_name, t.constraint_type, coalesce(c.check_clause, ''))")
            ),
        ],
        Engine::Postgres => vec![
            // The rank, not `ordinal_position`: PostgreSQL keeps a dropped column's number, so a schema
            // Java's migrations built has gaps the same schema written at once has not.
            format!("select concat_ws(' ', table_name, column_name,
                    row_number() over (partition by table_name order by ordinal_position), data_type, character_maximum_length,
                    numeric_precision, is_nullable, coalesce(column_default, '<null>'), is_identity, identity_generation,
                    is_generated, coalesce(generation_expression, ''))
               from information_schema.columns where table_schema = current_schema() and table_name not in {NOT_JAVAS}
              order by table_name, ordinal_position"),
            format!("select concat_ws(' ', tablename, indexname, indexdef) from pg_indexes
              where schemaname = current_schema() and tablename not in {NOT_JAVAS} order by tablename, indexname"),
            format!("select concat_ws(' ', conrelid::regclass::text, conname, pg_get_constraintdef(oid)) from pg_constraint
              where connamespace = current_schema()::regnamespace and conrelid::regclass::text not in {NOT_JAVAS}
              order by 1"),
            // Identities' and `bigserial`s' sequences: a column whose sequence is missing cannot insert.
            "select concat_ws(' ', sequencename, data_type, start_value, increment_by, max_value) from pg_sequences
              where schemaname = current_schema() order by sequencename"
                .to_owned(),
        ],
    };
    let mut out = Vec::new();
    for query in queries {
        out.push(fixtures::texts(db, &query).await.expect("describe"));
    }
    out
}

fn assert_same_schema(ours: &[Vec<String>], theirs: &[Vec<String>]) {
    assert!(
        ours[0].len() > 500,
        "the schema is not empty: {} columns",
        ours[0].len()
    );
    for (aspect, (ours, theirs)) in [
        "columns",
        "indexes",
        "keys or constraints",
        "constraints or sequences",
    ]
    .iter()
    .zip(ours.iter().zip(theirs))
    {
        let only_ours: Vec<_> = ours.iter().filter(|l| !theirs.contains(l)).collect();
        let only_theirs: Vec<_> = theirs.iter().filter(|l| !ours.contains(l)).collect();
        assert_eq!(
            ours, theirs,
            "{aspect}: only here {only_ours:#?}, only in Flyway's {only_theirs:#?}"
        );
    }
}

#[tokio::test]
async fn javas_migrations_build_the_schema_flyway_builds() {
    let db = fixtures::java_database(&server_url(), "vectispire_rust_java_schema")
        .await
        .expect("a Java database");
    assert_same_schema(&describe(&db).await, &describe(&oracle().await).await);
}

/// **Rust's baseline is Java's schema**, on every server: its tables, columns, defaults, indexes and
/// constraints are those the real Flyway builds from Java's files, and its seeded rows the same.
///
/// `VECTISPIRE_WRITE_BASELINE=1` first regenerates `schema/<engine>/V1__baseline.sql` from a database
/// Java's migrations built on this server — after a Java migration is added, with
/// `BASELINE_JAVA_VERSION` raised. Generate MySQL's on 9.4 and PostgreSQL's on 19 (which names its
/// not-null constraints), then run this test on every server.
#[tokio::test]
async fn the_baseline_is_the_schema_java_builds() {
    if std::env::var("VECTISPIRE_WRITE_BASELINE").as_deref() == Ok("1") {
        let java = fixtures::java_database(&server_url(), "vectispire_rust_baseline_source")
            .await
            .expect("a Java database");
        let script = vectispire_storage::schema_dump::baseline(&java)
            .await
            .expect("dumped");
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("schema")
            .join(java.engine().vendor())
            .join("V1__baseline.sql");
        std::fs::write(&path, script).expect("written");
        panic!(
            "{} regenerated: rebuild and run again without VECTISPIRE_WRITE_BASELINE",
            path.display()
        );
    }
    let db = fresh("baseline").await;
    migrate::migrate_until(&db, migrate::BASELINE)
        .await
        .expect("the baseline applies");
    let oracle = oracle().await;
    assert_same_schema(&describe(&db).await, &describe(&oracle).await);
    assert_eq!(
        vectispire_storage::schema_dump::seeds(&db)
            .await
            .expect("seeds"),
        vectispire_storage::schema_dump::seeds(&oracle)
            .await
            .expect("seeds"),
        "the rows the migrations seed"
    );
}

/// **The catalogue the repository holds is the one the migrations build**, on every server:
/// `catalogue/<engine>.txt` is what `tests/engine_parity.rs` compares between the engines, and a
/// file nothing held to a server would compare two descriptions, not two schemas.
///
/// `VECTISPIRE_WRITE_CATALOGUE=1` rewrites the file after a migration is added — on both engines, then
/// `engine_parity` says whether they still agree.
#[tokio::test]
async fn the_catalogue_is_the_one_the_repository_holds() {
    let db = fresh("catalogue").await;
    migrate::migrate(&db).await.expect("migrations apply");
    let found = vectispire_storage::schema_dump::catalogue(&db)
        .await
        .expect("read");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("catalogue")
        .join(format!("{}.txt", db.engine().vendor()));
    if std::env::var("VECTISPIRE_WRITE_CATALOGUE").as_deref() == Ok("1") {
        std::fs::write(&path, found.join("\n") + "\n").expect("written");
        panic!(
            "{} rewritten: run again without VECTISPIRE_WRITE_CATALOGUE, then `cargo test -p vectispire-storage --test engine_parity`",
            path.display()
        );
    }
    let held = std::fs::read_to_string(&path).expect("the catalogue file exists");
    let held: Vec<&str> = held.lines().collect();
    let only_here: Vec<_> = found
        .iter()
        .filter(|l| !held.contains(&l.as_str()))
        .collect();
    let only_held: Vec<_> = held
        .iter()
        .filter(|l| !found.iter().any(|f| f == *l))
        .collect();
    assert!(
        only_here.is_empty() && only_held.is_empty(),
        "{} is not what the migrations build here — VECTISPIRE_WRITE_CATALOGUE=1 rewrites it.\nonly on this server: {only_here:#?}\nonly in the file: {only_held:#?}",
        path.display()
    );
    assert_eq!(found.len(), held.len(), "a line held twice");
}

/// Every table and text column that is not in MySQL's `utf8mb4` / `utf8mb4_0900_ai_ci` — but the one
/// column that is `utf8mb4_bin` on purpose — as
/// `table[.column] collation`. PostgreSQL has no character set per table: the database's is the only
/// one, and it is asked for instead.
async fn outside_our_character_set(db: &Database) -> Vec<String> {
    match db.engine() {
        Engine::MySql => fixtures::texts(
            db,
            &format!(
                "select {} from information_schema.tables
                 where table_schema = database() and table_collation <> 'utf8mb4_0900_ai_ci'
                 union all
                 select {} from information_schema.columns
                 where table_schema = database() and collation_name <> 'utf8mb4_0900_ai_ci'
                 order by 1",
                text(Engine::MySql, "concat(table_name, ' ', table_collation)"),
                text(
                    Engine::MySql,
                    "concat(table_name, '.', column_name, ' ', collation_name)"
                ),
            ),
        )
        .await
        .expect("read")
        .into_iter()
        // The one column compared by its bytes, on purpose: a Git branch (`V16`).
        .filter(|line| line != "t_forge_review_reading.wanted_branch utf8mb4_bin")
        .collect(),
        Engine::Postgres => fixtures::texts(
            db,
            "select 'database ' || pg_encoding_to_char(encoding) from pg_database
             where datname = current_database() and pg_encoding_to_char(encoding) <> 'UTF8'",
        )
        .await
        .expect("read"),
    }
}

/// **No table takes the database's character set**: the common migrations' `create table` write no
/// MySQL option, and in a database created as `latin1` — or under any collation but ours — MySQL gave
/// those tables the database's. An ASVS decision's comment then refused what a triage comment keeps,
/// and a join between a table of each kind was an "illegal mix of collations". The migrator writes the
/// options itself; this migrates into the database such an installation has.
#[tokio::test]
async fn a_table_is_in_our_character_set_whatever_the_database_was_created_with() {
    let db = fresh("foreign_charset").await;
    if db.engine() == Engine::MySql {
        let name = fixtures::texts(&db, "select database()")
            .await
            .expect("name");
        fixtures::execute(
            &db,
            &format!(
                "alter database `{}` character set latin1 collate latin1_swedish_ci",
                name[0]
            ),
        )
        .await
        .expect("the database's defaults changed");
    }
    migrate::migrate(&db).await.expect("migrations apply");
    assert_eq!(outside_our_character_set(&db).await, Vec::<String>::new());

    // What a character set is for, on both engines: a decision's comment outside Latin-1 comes back.
    fixtures::execute(
        &db,
        "insert into t_project_asvs_entry (project_id, req_id, status, comment, decided_by, decided_at)
         values (1, 'V1.2.4', 'PASS', 'vérifié — 検証済み', 'Zoë', current_timestamp)",
    )
    .await
    .expect("kept");
    assert_eq!(
        fixtures::texts(&db, "select comment from t_project_asvs_entry")
            .await
            .expect("read"),
        ["vérifié — 検証済み"]
    );
}

/// **An installation migrated before that is brought back by `V16`**, its rows kept: the five tables
/// the common migrations had created in the database's character set are converted, what they hold
/// read as the characters it was, not as its bytes.
#[tokio::test]
async fn v16_converts_the_tables_an_earlier_migrator_left_in_the_databases_character_set() {
    let db = fresh("charset_repair").await;
    migrate::migrate(&db).await.expect("migrations apply");
    if db.engine() == Engine::MySql {
        // As the migrator left them before it wrote the options, in a `latin1` database.
        for table in [
            "t_schema_milestone",
            "t_administrator_removal",
            "t_audit_anchor",
            "t_project_asvs_config",
            "t_project_asvs_entry",
        ] {
            fixtures::execute(
                &db,
                &format!("alter table {table} convert to character set latin1"),
            )
            .await
            .expect("as it was");
        }
        let left = outside_our_character_set(&db).await;
        assert!(
            left.contains(&"t_project_asvs_entry latin1_swedish_ci".to_owned())
                && left.contains(&"t_project_asvs_entry.comment latin1_swedish_ci".to_owned()),
            "{left:#?}"
        );
    }
    fixtures::execute(
        &db,
        "insert into t_project_asvs_entry (project_id, req_id, status, comment, decided_by, decided_at)
         values (1, 'V1.2.4', 'PASS', 'vérifié à la main', 'Zoë', current_timestamp)",
    )
    .await
    .expect("Latin-1 holds this one");
    assert_eq!(
        fixtures::execute(
            &db,
            "delete from vectispire_schema_history where version >= 16"
        )
        .await
        .expect("history"),
        4
    );
    // The history is applied in order, so what came after V16 is forgotten with it and applied again behind
    // it: V17's and V18's columns and V19's table are taken out first, or their `add column` and `create table`
    // would meet what they add.
    fixtures::execute(&db, "alter table t_user drop column view_mode")
        .await
        .expect("as before V17");
    fixtures::execute(&db, "alter table t_user drop column interface_language")
        .await
        .expect("as before V18");
    fixtures::execute(&db, "drop table t_audit_held")
        .await
        .expect("as before V19");

    assert_eq!(
        migrate::migrate(&db).await.expect("V16 applies").applied,
        [16, 17, 18, 19]
    );
    assert_eq!(outside_our_character_set(&db).await, Vec::<String>::new());
    assert_eq!(
        fixtures::pairs(&db, "select comment, decided_by from t_project_asvs_entry")
            .await
            .expect("read"),
        [("vérifié à la main".to_owned(), "Zoë".to_owned())]
    );
}

#[tokio::test]
async fn rusts_history_is_its_own_and_a_second_start_applies_nothing() {
    let db = fresh("rust_history").await;
    let report = migrate::migrate(&db).await.expect("migrations apply");
    let all = migrate::migrations(db.engine()).expect("embedded");
    assert_eq!(
        report.applied,
        all.iter().map(|m| m.version).collect::<Vec<_>>()
    );
    assert_eq!(report.applied[0], migrate::BASELINE);
    let rows = fixtures::texts(
        &db,
        &format!(
            "select {} from vectispire_schema_history order by installed_rank",
            text(
                db.engine(),
                "concat_ws(' ', installed_rank, version, kind, script, checksum)"
            )
        ),
    )
    .await
    .expect("history");
    assert_eq!(rows.len(), all.len());
    assert!(
        rows[0].starts_with(&format!("1 1 SQL V1__baseline.sql {}", all[0].checksum)),
        "{rows:?}"
    );
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from flyway_schema_history")
            .await
            .ok(),
        None,
        "no Flyway history in a Rust database"
    );
    assert_eq!(
        migrate::migrate(&db).await.expect("idempotent").applied,
        Vec::<u32>::new()
    );
}

/// The schema owner and the application's account are two accounts (docs/*/SWITCH_TO_RUST*, "Database
/// accounts"): a new version started by mistake under the application's account has its first statement
/// refused. That changed nothing, so it is not recorded and the owner's next start applies it — where a
/// failure recorded there would make that start demand a restore. A script refused *after* a statement took
/// effect is still recorded failed on MySQL, whose DDL commits as it goes; PostgreSQL rolls it back whole.
/// The refusals are staged with an object already there rather than an account, which a fixture cannot make.
#[tokio::test]
async fn a_migration_refused_before_any_effect_is_retried() {
    let failed_rows = |db: &Database| {
        let db = db.clone();
        async move {
            fixtures::scalar(
                &db,
                "select count(*) from vectispire_schema_history where version is not null and version > 2",
            )
            .await
            .expect("history")
        }
    };

    // V4 begins with `create table t_administrator_removal`: refused at its first statement.
    let db = fresh("first_statement_refused").await;
    migrate::migrate_until(&db, 3).await.expect("up to V3");
    fixtures::execute(&db, "create table t_administrator_removal (id bigint)")
        .await
        .expect("staged");
    migrate::migrate(&db).await.expect_err("V4 refused");
    assert_eq!(
        failed_rows(&db).await,
        1,
        "only V3 recorded: V4 changed nothing"
    );
    fixtures::execute(&db, "drop table t_administrator_removal")
        .await
        .expect("unstaged");
    assert_eq!(
        migrate::migrate_until(&db, 4)
            .await
            .expect("V4 retried")
            .applied,
        vec![4]
    );

    // V3 adds a column to t_finding, then to t_issue: refused at its second statement.
    let db = fresh("later_statement_refused").await;
    migrate::migrate_until(&db, 2).await.expect("up to V2");
    fixtures::execute(
        &db,
        "alter table t_issue add column suppressed_in_source varchar(500)",
    )
    .await
    .expect("staged");
    migrate::migrate(&db).await.expect_err("V3 refused");
    match db.engine() {
        Engine::MySql => {
            assert_eq!(
                failed_rows(&db).await,
                1,
                "V3 half applied, recorded failed"
            );
            let refusal = migrate::migrate(&db).await.expect_err("refused");
            assert!(refusal.to_string().contains("half-migrated"), "{refusal}");
        }
        Engine::Postgres => {
            assert_eq!(failed_rows(&db).await, 0, "rolled back whole");
            fixtures::execute(&db, "alter table t_issue drop column suppressed_in_source")
                .await
                .expect("unstaged");
            assert_eq!(
                migrate::migrate_until(&db, 4)
                    .await
                    .expect("V3 retried")
                    .applied,
                vec![3, 4]
            );
        }
    }
}

#[tokio::test]
async fn a_database_flyway_migrated_is_read_and_never_opened_in_place() {
    let oracle = oracle().await;
    // The Flyway reading of a database the real Flyway migrated: valid, at the newest version.
    let report = java_schema::flyway_migrate(&oracle)
        .await
        .expect("validates");
    assert!(report.applied.is_empty() && report.future.is_empty());
    let installed = java_schema::installed(&oracle).await.expect("read");
    assert_eq!(installed.version, migrate::BASELINE_JAVA_VERSION);
    assert!(installed.reopenings_recorded_since.is_some());
    // And the Rust start refuses it, naming the command that converts it — before writing anything.
    let refusal = migrate::migrate(&oracle).await.expect_err("refused");
    assert!(
        refusal.to_string().contains("vectispire migrate --from"),
        "{refusal}"
    );
    assert_eq!(
        fixtures::scalar(
            &oracle,
            &format!(
                "select count(*) from information_schema.tables where table_name = 'vectispire_schema_history' and table_schema = {}",
                match oracle.engine() {
                    Engine::MySql => "database()",
                    Engine::Postgres => "current_schema()",
                }
            )
        )
        .await
        .expect("count"),
        0
    );
}

#[tokio::test]
async fn a_changed_migration_is_refused() {
    let java = fixtures::java_database(&server_url(), "vectispire_rust_changed_java")
        .await
        .expect("a Java database");
    fixtures::execute(
        &java,
        "update flyway_schema_history set checksum = checksum + 1 where version = '7'",
    )
    .await
    .expect("tamper");
    let refusal = java_schema::flyway_migrate(&java)
        .await
        .expect_err("refused");
    assert!(refusal.to_string().contains("V7__"), "{refusal}");

    let db = migrated("changed").await;
    fixtures::execute(
        &db,
        "update vectispire_schema_history set checksum = 'x' where version = 2",
    )
    .await
    .expect("tamper");
    let refusal = migrate::migrate(&db).await.expect_err("refused");
    assert!(refusal.to_string().contains("V2__"), "{refusal}");
}

/// The copy's own check: what was written reads back to the digest taken as it was written, and a row
/// changed afterwards does not — nor does a row added to the source (the Java control plane still running).
#[tokio::test]
async fn a_copied_table_reads_back_to_its_digest_and_a_changed_row_does_not() {
    use vectispire_storage::java_import::{self, Pair};
    let url = server_url();
    let source = fixtures::java_database(&url, "vectispire_rust_digest_java")
        .await
        .expect("a Java database");
    fixtures::execute(
        &source,
        "insert into t_team (name, description, created_at) values ('Platform', 'été ☃', '2026-08-01 10:00:00.123456'), ('Web', null, '2026-08-02 10:00:00')",
    )
    .await
    .expect("teams");
    let target = fresh("digest_rust").await;
    migrate::migrate_until(&target, migrate::BASELINE)
        .await
        .expect("baseline");
    let theirs = java_import::catalogue(&source).await.expect("catalogue");
    let ours = java_import::catalogue(&target).await.expect("catalogue");
    java_import::compare(&theirs, &ours).expect("the same schema");
    let pick = |c: &java_import::Catalogue| {
        c.tables
            .iter()
            .find(|t| t.name == "t_team")
            .cloned()
            .expect("t_team")
    };
    let (from, to) = (pick(&theirs), pick(&ours));
    let copied = java_import::copy_table(
        &source,
        &target,
        Pair {
            source: &from,
            target: &to,
        },
        &mut |_| {},
    )
    .await
    .expect("copied");
    assert_eq!(copied.rows, 2);
    assert_eq!(
        java_import::digest(&target, &to).await.expect("read back"),
        copied
    );
    fixtures::execute(
        &target,
        "update t_team set description = 'ete' where name = 'Platform'",
    )
    .await
    .expect("changed");
    assert_ne!(
        java_import::digest(&target, &to).await.expect("read back"),
        copied
    );
    // The source read a second time gives what was written — until a row changes behind the copy. A count
    // sees neither case below: the same two rows, then two rows again.
    let pair = Pair {
        source: &from,
        target: &to,
    };
    assert_eq!(
        java_import::source_digest(&source, pair)
            .await
            .expect("read again"),
        copied
    );
    fixtures::execute(
        &source,
        "update t_team set description = 'renamed meanwhile' where name = 'Web'",
    )
    .await
    .expect("a row changed after it was copied");
    let changed = java_import::source_digest(&source, pair)
        .await
        .expect("read again");
    assert_eq!(changed.rows, copied.rows);
    assert_ne!(changed, copied, "a changed row is seen");
    fixtures::execute(
        &source,
        "update t_team set description = null where name = 'Web'",
    )
    .await
    .expect("as it was");
    assert_eq!(
        java_import::source_digest(&source, pair)
            .await
            .expect("read again"),
        copied
    );
    fixtures::execute(&source, "delete from t_team where name = 'Web'")
        .await
        .expect("a row gone");
    fixtures::execute(
        &source,
        "insert into t_team (name, created_at) values ('Late', '2026-08-03 10:00:00')",
    )
    .await
    .expect("and another come");
    assert_eq!(java_import::count(&source, &from).await.expect("count"), 2);
    assert_ne!(
        java_import::source_digest(&source, pair)
            .await
            .expect("read again"),
        copied,
        "a deletion made up for by an insertion is seen"
    );
}

/// Tables that reference each other, and one referencing itself: copied with those keys dropped, which
/// are added back after — and a row that breaks one is refused then, not carried.
#[tokio::test]
async fn tables_in_a_cycle_are_copied_with_their_keys_deferred_then_checked() {
    use vectispire_storage::java_import::{self, Pair};
    let ddl = [
        "create table cyc_a (id bigint not null primary key, b_id bigint)",
        "create table cyc_b (id bigint not null primary key, a_id bigint not null)",
        "create table cyc_c (id bigint not null primary key, parent_id bigint)",
        "alter table cyc_a add constraint fk_cyc_a_b foreign key (b_id) references cyc_b (id)",
        "alter table cyc_b add constraint fk_cyc_b_a foreign key (a_id) references cyc_a (id) on delete cascade",
        "alter table cyc_c add constraint fk_cyc_c_parent foreign key (parent_id) references cyc_c (id)",
    ];
    let source = fresh("cycle_source").await;
    let target = fresh("cycle_target").await;
    for db in [&source, &target] {
        for statement in ddl {
            fixtures::execute(db, statement).await.expect("ddl");
        }
    }
    for statement in [
        "insert into cyc_a (id, b_id) values (1, null)",
        "insert into cyc_b (id, a_id) values (10, 1)",
        "update cyc_a set b_id = 10 where id = 1",
        "insert into cyc_c (id, parent_id) values (5, null)",
        "insert into cyc_c (id, parent_id) values (2, 5)",
    ] {
        fixtures::execute(&source, statement).await.expect("rows");
    }
    let theirs = java_import::catalogue(&source).await.expect("catalogue");
    let ours = java_import::catalogue(&target).await.expect("catalogue");
    let plan = java_import::plan(&ours);
    let mut deferred: Vec<&str> = plan.deferred.iter().map(|k| k.name.as_str()).collect();
    deferred.sort_unstable();
    assert_eq!(deferred, ["fk_cyc_a_b", "fk_cyc_b_a", "fk_cyc_c_parent"]);

    let copy_all = async |target: &Database| {
        let definitions = java_import::drop_foreign_keys(target, &plan.deferred)
            .await
            .expect("dropped");
        java_import::clear(target, &plan).await.expect("cleared");
        for table in &plan.order {
            let from = theirs
                .tables
                .iter()
                .find(|t| t.name == table.name)
                .expect("same tables");
            java_import::copy_table(
                &source,
                target,
                Pair {
                    source: from,
                    target: table,
                },
                &mut |_| {},
            )
            .await
            .expect("copied");
        }
        definitions
    };
    let definitions = copy_all(&target).await;
    java_import::restore_foreign_keys(&target, &definitions)
        .await
        .expect("every copied row holds");
    assert_eq!(
        java_import::catalogue(&target)
            .await
            .expect("catalogue")
            .foreign_keys
            .len(),
        3,
        "the keys are back"
    );
    // `on delete cascade` came back with its key.
    fixtures::execute(&target, "update cyc_a set b_id = null")
        .await
        .expect("unlink");
    fixtures::execute(&target, "delete from cyc_a")
        .await
        .expect("delete");
    assert_eq!(
        fixtures::scalar(&target, "select count(*) from cyc_b")
            .await
            .expect("count"),
        0
    );

    // A row that breaks a deferred key is refused when the key comes back.
    let definitions = copy_all(&target).await;
    fixtures::execute(&target, "insert into cyc_c (id, parent_id) values (9, 404)")
        .await
        .expect("a dangling row");
    let refusal = java_import::restore_foreign_keys(&target, &definitions)
        .await
        .expect_err("refused");
    assert!(refusal.to_string().contains("fk_cyc_c_parent"), "{refusal}");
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

/// **An action and its audit entry commit together** (A-4, V19): the entry is held in the action's transaction,
/// chained once after the commit whoever moves it, and what a stopped process left is chained by the job's
/// pass once its grace is over — the chain intact, the entry the action wrote.
#[tokio::test]
async fn a_held_audit_entry_commits_with_its_action_and_is_chained_once() {
    let db = migrated("audit_held").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let bob = users::insert(&db, "bob", None, Role::User, "x", false, now)
        .await
        .expect("bob");
    let count = |table: &'static str| {
        let db = db.clone();
        async move {
            fixtures::scalar(&db, &format!("select count(*) from {table}"))
                .await
                .expect("count")
        }
    };
    let record = |what: &str| {
        audit::Record::new(AuditOperation::UserUpdated, bob.to_string(), what)
            .by("admin")
            .signalling(vectispire_domain::siem::SecurityEventType::TriageSettled)
    };

    // An action that writes nothing holds nothing: the key is not there, the transaction is rolled back.
    assert!(
        accounts_keys::delete(&db, uuid::Uuid::new_v4(), &[record("no key")], now)
            .await
            .expect("delete")
            .is_none()
    );
    assert_eq!(count("t_audit_held").await, 0);

    // Committed with the reset, not chained yet.
    let held = accounts::reset_second_factor(&db, bob, None, now, &[record("reset")])
        .await
        .expect("reset");
    assert_eq!(held.len(), 1);
    assert_eq!(
        (count("t_audit_held").await, count("t_audit_log").await),
        (1, 0)
    );

    // Two instances move it at once: one entry.
    let writers = [audit::AuditWriter::new(), audit::AuditWriter::new()];
    let (first, second) = tokio::join!(
        writers[0].chain_held(&db, held[0], now),
        writers[1].chain_held(&db, held[0], now),
    );
    assert_eq!(
        [first, second].iter().flatten().collect::<Vec<_>>(),
        [&held[0].0],
        "chained once, under the id it was held with"
    );
    assert_eq!(
        (count("t_audit_held").await, count("t_audit_log").await),
        (0, 1)
    );
    assert_eq!(writers[0].chain_held(&db, held[0], now).await, None);

    // A process stopped after its commit: the job leaves the entry to its request for the grace, then takes it.
    let left =
        accounts::reset_second_factor(&db, bob, None, now, &[record("left by a stopped process")])
            .await
            .expect("reset");
    let grace = Duration::seconds(30);
    assert_eq!(
        writers[1]
            .chain_waiting(&db, now + Duration::seconds(10), grace, 100)
            .await
            .expect("pass"),
        0
    );
    assert_eq!(audit::held_waiting(&db).await.expect("waiting").0, 1);
    assert_eq!(
        writers[1]
            .chain_waiting(&db, now + Duration::minutes(2), grace, 100)
            .await
            .expect("pass"),
        1
    );
    assert_eq!(audit::held_waiting(&db).await.expect("waiting"), (0, None));

    let entries = audit::all_in_chain_order(&db).await.expect("read");
    let verifiable: Vec<_> = entries.iter().map(audit::StoredEntry::verifiable).collect();
    assert_eq!(verify_chain(&verifiable).broken, None);
    let last = entries.last().expect("an entry");
    assert_eq!(last.id, left[0].0.to_string());
    assert_eq!(last.description, "left by a stopped process");
    assert_eq!(last.operation_type, AuditOperation::UserUpdated.wire_name());
    assert_eq!(last.user_id.as_deref(), Some("admin"));
}

/// An erasure reaches the entries still held: the chain never takes in the name of a person erased before
/// their entry was moved into it.
#[tokio::test]
async fn an_erasure_rewrites_the_held_entries_that_name_the_person() {
    let db = migrated("audit_held_erasure").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let keeper = users::insert(&db, "keeper", None, Role::Admin, "x", false, now)
        .await
        .expect("keeper");
    let alice = users::insert(&db, "alice", None, Role::User, "x", false, now)
        .await
        .expect("alice");
    let record = audit::Record::new(
        AuditOperation::UserUpdated,
        alice.to_string(),
        "Account alice: second factor reset",
    )
    .by("alice");
    let held = accounts::reset_second_factor(&db, alice, None, now, &[record])
        .await
        .expect("reset");
    let deleted = match accounts::delete(
        &db,
        alice,
        accounts::Removal {
            by: Some(keeper),
            at: now,
            erasure: uuid::Uuid::new_v4(),
        },
        |_, _| Ok::<_, ()>(()),
    )
    .await
    .expect("delete alice")
    {
        accounts::Locked::Done(deleted) => deleted,
        other => panic!("expected Done, got {other:?}"),
    };
    audit::AuditWriter::new()
        .chain_held(&db, held[0], now)
        .await
        .expect("chained");
    let entry = audit::all_in_chain_order(&db)
        .await
        .expect("read")
        .pop()
        .expect("the entry");
    assert_eq!(entry.user_id.as_deref(), Some(deleted.pseudonym().as_str()));
    assert!(
        !entry.description.contains("alice"),
        "{}",
        entry.description
    );
}

/// A person's live sessions (ASVS V7.5.2): theirs only, the newest first, neither expired nor idle nor a
/// hand-off; ended by the id the screen holds and only by their owner; the assurance read back as written.
#[tokio::test]
async fn an_accounts_live_sessions_are_listed_and_ended_by_their_owner() {
    let db = migrated("live_sessions").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let alice = users::insert(&db, "alice", None, Role::User, "x", false, now)
        .await
        .expect("alice");
    let bob = users::insert(&db, "bob", None, Role::User, "x", false, now)
        .await
        .expect("bob");
    let open = |hash: &str, n: u8, user: i64, created: Instant, seen: Instant, ends: Instant| {
        let db = db.clone();
        let session = sessions::Session {
            token_hash: hash.to_owned(),
            id: SessionId::from_random([n; 16]),
            user_id: user,
            created_at: created,
            last_seen_at: seen,
            expires_at: ends,
            assurance: if n == 1 {
                Assurance::SecondFactor
            } else {
                Assurance::Password
            },
        };
        async move {
            sessions::insert(
                &db,
                &session,
                sessions::Origin {
                    user_agent: Some("Firefox"),
                    ip_address: Some("192.0.2.1"),
                },
            )
            .await
            .expect("session");
            session
        }
    };
    let later = now + Duration::hours(1);
    let older = open(
        "a".repeat(64).as_str(),
        1,
        alice,
        now - Duration::hours(2),
        now,
        later,
    )
    .await;
    let newer = open(
        "b".repeat(64).as_str(),
        2,
        alice,
        now - Duration::hours(1),
        now,
        later,
    )
    .await;
    // Expired, idle past the bound, another account's, a hand-off: none listed.
    open(
        "c".repeat(64).as_str(),
        3,
        alice,
        now - Duration::hours(13),
        now,
        now,
    )
    .await;
    open(
        "d".repeat(64).as_str(),
        4,
        alice,
        now - Duration::hours(3),
        now - Duration::hours(2),
        later,
    )
    .await;
    let bobs = open("e".repeat(64).as_str(), 5, bob, now, now, later).await;
    open("handoff:xyz", 6, alice, now, now, later).await;

    let idle_since = now - Duration::minutes(60);
    let listed = sessions::live(&db, UserId(alice), now, idle_since)
        .await
        .expect("listed");
    assert_eq!(
        listed.iter().map(|s| s.id.clone()).collect::<Vec<_>>(),
        [newer.id.clone(), older.id.clone()],
        "the newest first, nothing else"
    );
    assert_eq!(listed[0].user_agent.as_deref(), Some("Firefox"));
    assert_eq!(listed[0].client_address.as_deref(), Some("192.0.2.1"));
    assert_eq!(
        sessions::find(&db, &older.token_hash).await.expect("find"),
        Some(older.clone()),
        "the id and the assurance read back"
    );
    assert_eq!(
        sessions::find(&db, &newer.token_hash)
            .await
            .expect("find")
            .map(|s| s.assurance),
        Some(Assurance::Password)
    );

    // Another account's id ends nothing; the owner's ends exactly that one.
    assert!(
        !sessions::end(&db, UserId(alice), &bobs.id)
            .await
            .expect("end")
    );
    assert!(
        sessions::find(&db, &bobs.token_hash)
            .await
            .expect("find")
            .is_some()
    );
    assert!(
        !sessions::end(&db, UserId(alice), &SessionId::from_random([6; 16]))
            .await
            .expect("end"),
        "a hand-off is no session to end"
    );
    assert!(
        sessions::end(&db, UserId(alice), &newer.id)
            .await
            .expect("end")
    );
    assert!(
        !sessions::end(&db, UserId(alice), &newer.id)
            .await
            .expect("end"),
        "once"
    );
    assert_eq!(
        sessions::live(&db, UserId(alice), now, idle_since)
            .await
            .expect("listed")
            .len(),
        1
    );
}

/// V5 gives every session already open an id of its own — a Java database's, converted — and no second
/// factor: an administrator signs in again once.
#[tokio::test]
async fn sessions_open_before_v5_are_given_an_id() {
    let db = fresh("sessions_v5").await;
    migrate::migrate_until(&db, 4).await.expect("up to V4");
    fixtures::execute(
        &db,
        "insert into t_user (username, password, role, is_active, must_change_password, created_at, updated_at)
         values ('alice', 'x', 'ADMIN', true, false, current_timestamp, current_timestamp)",
    )
    .await
    .expect("account");
    for hash in ["a", "b"] {
        fixtures::execute(
            &db,
            &format!(
                "insert into t_session (token_hash, user_id, created_at, last_seen_at, expires_at)
                 select '{}', id, current_timestamp, current_timestamp, current_timestamp from t_user",
                hash.repeat(64)
            ),
        )
        .await
        .expect("session");
    }
    assert_eq!(
        migrate::migrate_until(&db, 5).await.expect("V5").applied,
        vec![5]
    );
    let ids = fixtures::texts(&db, "select public_id from t_session order by token_hash")
        .await
        .expect("ids");
    assert_eq!(ids.len(), 2);
    assert!(ids.iter().all(|id| SessionId::parse(id).is_ok()), "{ids:?}");
    assert_ne!(ids[0], ids[1]);
    assert_eq!(
        fixtures::scalar(
            &db,
            "select count(*) from t_session where second_factor = false"
        )
        .await
        .expect("count"),
        2
    );
}

#[tokio::test]
async fn java_s_semgrep_switch_is_removed_by_v8_and_nothing_else() {
    let db = fresh("semgrep_v8").await;
    migrate::migrate_until(&db, 7).await.expect("up to V7");
    // Off, as Java defaulted it and a converted database carries it; a neighbour that must stay.
    fixtures::execute(
        &db,
        "insert into t_setting (`key`, value) values ('sast_enabled', 'false'), ('eol_warn_days', '45')",
    )
    .await
    .expect("settings");
    assert_eq!(
        migrate::migrate_until(&db, 8).await.expect("V8").applied,
        vec![8]
    );
    assert_eq!(
        fixtures::texts(&db, "select `key` from t_setting order by `key`")
            .await
            .expect("keys"),
        ["eol_warn_days"]
    );
}

#[tokio::test]
async fn v9_spells_every_issue_severity_as_its_wire_name() {
    let db = fresh("severity_v9").await;
    migrate::migrate_until(&db, 8).await.expect("up to V8");
    let repository = fixtures::repository(&db, "https://example.test/sev.git", "sev")
        .await
        .expect("repository");
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    // As a Java database can carry them: Java read the column trimmed and case-folded, Rust compares it exactly.
    for (fingerprint, severity) in [
        ("a", "High"),
        ("b", "HIGH"),
        ("c", " critical "),
        ("d", "medium"),
        ("e", "bogus"),
    ] {
        fixtures::issue(
            &db,
            &fixtures::IssueFixture {
                repository,
                fingerprint,
                kind: "vulnerability",
                severity,
                identifier: "CVE-1",
                kev: false,
                fix_versions: None,
                triage_status: "under_review",
                state: "open",
            },
            now,
        )
        .await
        .expect("issue");
    }
    assert_eq!(
        migrate::migrate_until(&db, 9).await.expect("V9").applied,
        vec![9]
    );
    assert_eq!(
        fixtures::texts(&db, "select severity from t_issue order by fingerprint")
            .await
            .expect("severities"),
        ["high", "high", "critical", "medium", "bogus"],
        "case and spaces folded; a value no severity reads is left as Java left it"
    );
    // The dashboard's grouped count now meets every one of them, and V7's generated rank follows the new spelling.
    let counts = posture::backlog_by_severity(&db, &Visibility::Everything)
        .await
        .expect("counts");
    assert_eq!(counts.get("high"), Some(&2));
    assert_eq!(counts.get("critical"), Some(&1));
    assert_eq!(
        fixtures::texts(
            &db,
            "select fingerprint from t_issue order by severity_rank, fingerprint"
        )
        .await
        .expect("by rank"),
        ["c", "a", "b", "d", "e"]
    );
    // A row written by hand after V9 still counts: the grouped read folds what it reads, and two spellings of one
    // severity add up rather than one replacing the other.
    fixtures::execute(
        &db,
        "update t_issue set severity = 'High' where fingerprint = 'a'",
    )
    .await
    .expect("by hand");
    let counts = posture::backlog_by_severity(&db, &Visibility::Everything)
        .await
        .expect("counts again");
    assert_eq!(counts.get("high"), Some(&2));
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
        id: SessionId::from_random([7; 16]),
        user_id: id,
        created_at: now,
        last_seen_at: now,
        expires_at: now + Duration::hours(12),
        assurance: Assurance::SecondFactor,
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
        sessions::delete_others(&db, UserId(id), Some(&session.token_hash))
            .await
            .expect("others"),
        0
    );
    assert_eq!(
        sessions::delete_others(&db, UserId(id), None)
            .await
            .expect("all"),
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

/// The target lists page in the statement, the visibility first: every page of a restricted reader is the
/// matching slice of what the old read gave — the estate's list, filtered, then cut — and the aggregates read
/// for a page agree with the estate's for its ids and name nothing else.
#[tokio::test]
async fn target_lists_page_after_the_visibility_and_aggregate_the_page_only() {
    use vectispire_domain::paging::ListWindow;
    use vectispire_kernel::ids::ContainerId;
    use vectispire_storage::fixtures::{BacklogIssue, HistoryScan};
    use vectispire_storage::targets::TargetColumn;

    let db = migrated("target_pages").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let mut repositories = Vec::new();
    for i in 0..9 {
        repositories.push(
            fixtures::repository(
                &db,
                &format!("https://git.example/p{i}.git"),
                &format!("p{i}"),
            )
            .await
            .expect("repository"),
        );
    }
    let mut images = Vec::new();
    for i in 0..5 {
        images.push(
            fixtures::container(&db, &format!("registry.example/i{i}"), "1.0")
                .await
                .expect("image"),
        );
    }
    // Issues and scans on every other target, several each, so that a count or a "latest" read for the
    // estate differs from one read for a page.
    for (n, (repository, container)) in repositories
        .iter()
        .map(|r| (Some(*r), None))
        .chain(images.iter().map(|c| (None, Some(*c))))
        .enumerate()
    {
        for k in 0..(n % 3) {
            let fingerprint = format!("fp-{n}-{k}");
            fixtures::backlog_issue(
                &db,
                &BacklogIssue {
                    repository,
                    container,
                    fingerprint: &fingerprint,
                    kind: "vulnerability",
                    severity: Some("high"),
                    identifier: "CVE-2026-0001",
                    package_name: None,
                    file_path: None,
                    owasp_category: None,
                    kev: false,
                    direct: None,
                    epss: None,
                    triage_status: "to_review",
                    state: if k == 1 { "resolved" } else { "open" },
                    first_seen_at: now,
                    last_seen_at: now,
                    resolved_at: None,
                },
            )
            .await
            .expect("issue");
            fixtures::history_scan(
                &db,
                &HistoryScan {
                    repository,
                    container,
                    status: if k == 0 { "completed" } else { "failed" },
                    created_at: now,
                    sbom: None,
                    examined_types: None,
                    plugin_steps: None,
                    version: None,
                    detected_languages: Some("rust"),
                },
            )
            .await
            .expect("scan");
        }
    }

    let seen = Visibility::only(
        [0, 2, 3, 5, 6, 8]
            .iter()
            .map(|i| ScanTarget::Repository(RepositoryId(repositories[*i])))
            .chain(
                [1, 2, 4]
                    .iter()
                    .map(|i| ScanTarget::Container(ContainerId(images[*i]))),
            ),
    );
    // The old read: the estate's list, filtered by the visibility, then cut.
    let filtered_repositories: Vec<_> =
        targets::list_repositories(&db, &Visibility::Everything, None)
            .await
            .expect("estate")
            .into_iter()
            .filter(|r| seen.permits(ScanTarget::Repository(RepositoryId(r.id))))
            .collect();
    let filtered_images: Vec<_> = targets::list_containers(&db, &Visibility::Everything, None)
        .await
        .expect("estate")
        .into_iter()
        .filter(|c| seen.permits(ScanTarget::Container(ContainerId(c.id))))
        .collect();
    assert_eq!(filtered_repositories.len(), 6);
    assert_eq!(filtered_images.len(), 3);
    assert_eq!(
        targets::list_repositories(&db, &seen, None)
            .await
            .expect("all"),
        filtered_repositories
    );
    assert_eq!(
        targets::list_containers(&db, &seen, None)
            .await
            .expect("all"),
        filtered_images
    );
    for limit in [1_i64, 2, 4] {
        for page in 0..4 {
            let window = ListWindow::new(limit, limit * page).expect("window");
            assert_eq!(
                targets::list_repositories(&db, &seen, Some(window))
                    .await
                    .expect("page"),
                window.cut(&filtered_repositories),
                "repositories, limit {limit}, page {page}"
            );
            assert_eq!(
                targets::list_containers(&db, &seen, Some(window))
                    .await
                    .expect("page"),
                window.cut(&filtered_images),
                "images, limit {limit}, page {page}"
            );
        }
    }
    // One target: its own row, or nothing when hidden.
    assert_eq!(
        targets::repository_summary(&db, &seen, RepositoryId(repositories[5]))
            .await
            .expect("one"),
        filtered_repositories
            .iter()
            .find(|r| r.id == repositories[5])
            .cloned()
    );
    assert_eq!(
        targets::repository_summary(&db, &seen, RepositoryId(repositories[1]))
            .await
            .expect("hidden"),
        None
    );
    assert_eq!(
        targets::container_summary(&db, &seen, ContainerId(images[4]))
            .await
            .expect("one"),
        filtered_images.iter().find(|c| c.id == images[4]).cloned()
    );
    assert_eq!(
        targets::container_summary(&db, &seen, ContainerId(images[0]))
            .await
            .expect("hidden"),
        None
    );

    // The aggregates for a page, against the estate's figures for each of its ids.
    for (column, name, ids) in [
        (TargetColumn::Repository, "repo_id", &repositories),
        (TargetColumn::Container, "container_id", &images),
    ] {
        let page: Vec<i64> = ids.iter().copied().skip(1).step_by(2).collect();
        let open = targets::open_per_target(&db, column, &page)
            .await
            .expect("open");
        let latest = targets::latest_scan_per_target(&db, column, &page)
            .await
            .expect("latest");
        assert!(open.keys().chain(latest.keys()).all(|id| page.contains(id)));
        for id in ids {
            let estate_open = fixtures::scalar(
                &db,
                &format!("select count(id) from t_issue where state = 'open' and {name} = {id}"),
            )
            .await
            .expect("count");
            let estate_latest = fixtures::scalar(
                &db,
                &format!("select coalesce(max(id), 0) from t_scan where {name} = {id}"),
            )
            .await
            .expect("latest");
            if page.contains(id) {
                assert_eq!(
                    open.get(id).copied().unwrap_or(0),
                    estate_open,
                    "{name} {id}"
                );
                assert_eq!(
                    latest.get(id).map_or(0, |s| s.id),
                    estate_latest,
                    "{name} {id}"
                );
            }
        }
        assert!(
            open.values().any(|n| *n > 0) && !latest.is_empty(),
            "the fixture gives the page something to count"
        );
        assert!(
            targets::open_per_target(&db, column, &[])
                .await
                .expect("none")
                .is_empty(),
            "no id is no row, never the estate"
        );
    }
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
        agents.push(vectispire_kernel::ids::AgentId(id.parse().expect("uuid")));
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
/// **A branch is its bytes, on both engines**: `Release` and `release` are two branches of a
/// repository, and each has its own change-review reading. Under MySQL's table collation they were one
/// key — the reading of one was found for the other, and a checklist took the reviews of a branch as
/// evidence about another. Accents too: the collation ignored them.
#[tokio::test]
async fn two_branches_that_differ_by_case_or_accent_have_each_their_reading() {
    use vectispire_storage::forge_reviews as store;
    let db = migrated("forge_review_branch_case").await;
    let mut ids = std::collections::BTreeSet::new();
    for branch in ["release", "Release", "RELEASE", "réseau", "reseau"] {
        let id = store::row(&db, 7, branch, 30)
            .await
            .expect("row")
            .expect("created");
        assert_eq!(
            store::row(&db, 7, branch, 30).await.expect("row"),
            Some(id),
            "{branch} finds its own row again"
        );
        assert!(
            ids.insert(id),
            "{branch} was given another branch's reading"
        );
    }
    assert_eq!(
        fixtures::texts(
            &db,
            "select wanted_branch from t_forge_review_reading where repository_id = 7 order by id"
        )
        .await
        .expect("read"),
        ["release", "Release", "RELEASE", "réseau", "reseau"]
    );
}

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

// ---------------------------------------------------------------- the shared rate windows

#[tokio::test]
async fn a_rate_window_counts_each_hit_once_and_keeps_its_closing() {
    use vectispire_domain::rate_window::{Ceiling, Limit};
    use vectispire_storage::rate_windows;

    let db = migrated("rate_window").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 30).expect("instant");
    let window = Ceiling::WEBHOOK.window(Limit::TicketWebhook, "203.0.113.7", now);
    for expected in 1..=3 {
        assert_eq!(
            rate_windows::hit(&db, &window).await.expect("hit"),
            expected
        );
    }
    // Another subject, and the same subject's next window, start from one.
    let other = Ceiling::WEBHOOK.window(Limit::TicketWebhook, "203.0.113.8", now);
    assert_eq!(rate_windows::hit(&db, &other).await.expect("hit"), 1);
    let next = Ceiling::WEBHOOK.window(
        Limit::TicketWebhook,
        "203.0.113.7",
        now + Duration::minutes(1),
    );
    assert_eq!(rate_windows::hit(&db, &next).await.expect("hit"), 1);

    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_rate_window")
            .await
            .expect("count"),
        3
    );
    assert_eq!(
        fixtures::scalar(
            &db,
            &format!(
                "select count(*) from t_rate_window where window_key = '{}' and hits = 3",
                window.key()
            )
        )
        .await
        .expect("hits"),
        1
    );
    // The window closes on the minute: what the purge reads.
    assert_eq!(
        window.closes(),
        Instant::utc(2026, 6, 1, 12, 1, 0).expect("instant")
    );
    assert_eq!(
        fixtures::scalar(
            &db,
            &format!(
                "select count(*) from t_rate_window where window_key = '{}' and expires_at = {}",
                window.key(),
                match db.engine() {
                    Engine::MySql => "'2026-06-01 12:01:00'",
                    Engine::Postgres => "timestamptz '2026-06-01 12:01:00+00'",
                }
            )
        )
        .await
        .expect("closing"),
        1
    );
}

#[tokio::test]
async fn two_instances_hitting_one_window_share_its_count() {
    use std::num::NonZeroU32;
    use vectispire_domain::rate_window::{Ceiling, Limit};
    use vectispire_storage::rate_windows;

    // Two pools, as two instances would hold, on the same database; every hit of both races for the
    // window's first row.
    let first = migrated("rate_window_shared").await;
    let second = Database::connect(
        &fixtures::database_url(&server_url(), "vectispire_rust_rate_window_shared").expect("url"),
        8,
    )
    .await
    .expect("a second pool");
    let ceiling =
        Ceiling::new(NonZeroU32::new(25).expect("25"), Duration::minutes(1)).expect("ceiling");
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let window = ceiling.window(Limit::TicketWebhook, "198.51.100.1", now);

    const PER_INSTANCE: u32 = 30;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..2 * PER_INSTANCE {
        let db = if i % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let window = window.clone();
        tasks.spawn(async move { rate_windows::hit(&db, &window).await });
    }
    let mut positions = Vec::new();
    while let Some(outcome) = tasks.join_next().await {
        positions.push(outcome.expect("task").expect("counted"));
    }
    positions.sort_unstable();
    // Every hit counted once, and each saw its own place: no two the same, none lost.
    assert_eq!(positions, (1..=2 * PER_INSTANCE).collect::<Vec<_>>());
    let admitted = positions
        .iter()
        .filter(|position| ceiling.admits(&window, **position, now).is_ok())
        .count();
    // The ceiling is the deployment's: 25 admitted across both, where each alone would have taken 25.
    assert_eq!(admitted, 25);
    assert_eq!(
        fixtures::scalar(
            &second,
            &format!(
                "select count(*) from t_rate_window where window_key = '{}' and hits = {}",
                window.key(),
                2 * PER_INSTANCE
            )
        )
        .await
        .expect("hits"),
        1
    );
}

/// An append whose caller stops waiting — a handler dropped by its client's disconnect, a job aborted at
/// shutdown — is written all the same: polled once, dropped, and the entry is there.
#[tokio::test]
async fn an_audit_append_dropped_by_its_caller_is_written() {
    let db = migrated("audit_detached").await;
    let writer = audit::AuditWriter::new();
    let record = audit::Record::new(AuditOperation::SettingUpdated, "k", "detached").by("tester");
    let at = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let mut append = Box::pin(writer.append(&db, &record, at));
    tokio::select! {
        biased;
        _ = &mut append => panic!("an append cannot be done at its first poll"),
        () = std::future::ready(()) => {}
    }
    drop(append);
    // Ten seconds, not two: the detached write waits for a connection like any other, and a campaign running on
    // the same machine slowed it past two seconds on PostgreSQL 17 (12/12/2026) — the guarantee is that it is
    // written, not how fast.
    let mut written = 0;
    for _ in 0..1_000 {
        written = fixtures::scalar(
            &db,
            "select count(*) from t_audit_log where description = 'detached'",
        )
        .await
        .expect("count");
        if written == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(written, 1, "the entry was cut with its caller");
}

/// A pool with no free connection within its acquire timeout is `Busy::PoolExhausted` — what the server
/// answers 503 with `Retry-After` — not an opaque database error.
#[tokio::test]
async fn an_exhausted_pool_is_busy() {
    let db = migrated("pool_exhausted").await;
    drop(db);
    let url = fixtures::database_url(&server_url(), "vectispire_rust_pool_exhausted").expect("url");
    // Opening the pool and taking its one connection are each held to the 200 ms timeout too: on a server
    // under a whole campaign's load the first connection took longer, and the test failed before it had
    // asked its question. Those two steps are tried again; the refusal under test is not.
    let mut attempt = 0;
    let (one, held) = loop {
        attempt += 1;
        let opened = Database::connect_with(
            &url,
            vectispire_storage::PoolSettings {
                max_connections: 1,
                acquire_timeout: std::time::Duration::from_millis(200),
                statement_timeout: None,
            },
        )
        .await;
        let one = match opened {
            Ok(one) => one,
            Err(error) if attempt < 20 => {
                eprintln!("the pool did not open in time ({error}), again");
                continue;
            }
            Err(error) => panic!("a pool of one: {error:?}"),
        };
        let held = match one.pool() {
            vectispire_storage::Pool::MySql(pool) => pool
                .acquire()
                .await
                .map(|c| Box::new(c) as Box<dyn std::any::Any + Send>),
            vectispire_storage::Pool::Postgres(pool) => pool
                .acquire()
                .await
                .map(|c| Box::new(c) as Box<dyn std::any::Any + Send>),
        };
        match held {
            Ok(held) => break (one, held),
            Err(error) if attempt < 20 => {
                eprintln!("its connection was not free in time ({error}), again")
            }
            Err(error) => panic!("held: {error:?}"),
        }
    };
    let refused = one.ping().await.expect_err("no connection is free");
    assert!(
        matches!(
            refused,
            vectispire_storage::StorageError::Busy(vectispire_storage::Busy::PoolExhausted, _)
        ),
        "{refused:?}"
    );
    // The log says which statement waited: `Database::ping`'s, in the crate's root.
    assert_eq!(
        refused.operation().map(|operation| operation.file()),
        Some("lib.rs")
    );
    assert!(
        refused.to_string().starts_with("database busy, at lib.rs:"),
        "{refused}"
    );
    drop(held);
    one.ping().await.expect("free again");
}

/// The serving pool's statement timeout is set on each connection it opens — PostgreSQL's
/// `statement_timeout`, MySQL's `max_execution_time` — and a statement past it is `Busy::StatementTimedOut`.
/// A pool opened by `connect` (the migrations') has none.
#[tokio::test]
async fn the_statement_timeout_is_set_on_connect_and_cuts_a_runaway_query() {
    let db = migrated("statement_timeout").await;
    let engine = db.engine();
    drop(db);
    let url =
        fixtures::database_url(&server_url(), "vectispire_rust_statement_timeout").expect("url");
    let bounded = Database::connect_with(
        &url,
        vectispire_storage::PoolSettings {
            statement_timeout: Some(std::time::Duration::from_millis(300)),
            ..vectispire_storage::PoolSettings::unbounded(2)
        },
    )
    .await
    .expect("a bounded pool");
    let unbounded = Database::connect(&url, 1).await.expect("an unbounded pool");
    let setting = match engine {
        Engine::MySql => "select cast(@@session.max_execution_time as signed)",
        Engine::Postgres => {
            "select cast(extract(epoch from cast(current_setting('statement_timeout') as interval)) * 1000 as bigint)"
        }
    };
    assert_eq!(
        fixtures::scalar(&bounded, setting).await.expect("read"),
        300
    );
    assert_eq!(
        fixtures::scalar(&unbounded, setting).await.expect("read"),
        0
    );
    // A product of the catalogue with itself, three times: billions of rows, never finished in 300 ms.
    let runaway = "select count(*) from information_schema.columns a cross join information_schema.columns b cross join information_schema.columns c";
    let started = std::time::Instant::now();
    let cut = fixtures::scalar(&bounded, runaway)
        .await
        .expect_err("cut by the timeout");
    assert!(
        matches!(
            cut,
            vectispire_storage::StorageError::Busy(vectispire_storage::Busy::StatementTimedOut, _)
        ),
        "{cut:?}"
    );
    assert_eq!(
        cut.operation().map(|operation| operation.file()),
        Some("fixtures.rs"),
        "the statement that was cut is the one named"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

/// The allowances of many accounts read together are each the one [`visibility::allowance`] reads alone —
/// grants of its own, of its teams, of its projects, a global role, nothing — in both modes.
#[tokio::test]
async fn allowances_read_together_equal_each_read_alone() {
    let db = migrated("allowances").await;
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let mut repositories = Vec::new();
    for i in 0..5 {
        repositories.push(
            fixtures::repository(
                &db,
                &format!("https://git.example/a{i}.git"),
                &format!("a{i}"),
            )
            .await
            .expect("repository"),
        );
    }
    let image = fixtures::container(&db, "registry.example/app", "1")
        .await
        .expect("image");
    let project = fixtures::project(&db, "payments", now)
        .await
        .expect("project");
    fixtures::file_in_project(&db, true, repositories[3], project)
        .await
        .expect("filed");
    fixtures::file_in_project(&db, false, image, project)
        .await
        .expect("filed");
    let mut accounts = Vec::new();
    for (name, role) in [
        ("direct", Role::User),
        ("teamed", Role::SecurityChampion),
        ("projected", Role::User),
        ("everything", Role::Ciso),
        ("nothing", Role::User),
        ("both", Role::User),
    ] {
        let id = users::insert(&db, name, None, role, "x", false, now)
            .await
            .expect("user");
        accounts.push((id, role));
    }
    fixtures::grant(
        &db,
        Some(accounts[0].0),
        None,
        "repository",
        repositories[0],
    )
    .await
    .expect("grant");
    let team = fixtures::team(&db, "t", now).await.expect("team");
    fixtures::member(&db, team, accounts[1].0)
        .await
        .expect("member");
    fixtures::member(&db, team, accounts[5].0)
        .await
        .expect("member");
    fixtures::grant(&db, None, Some(team), "repository", repositories[1])
        .await
        .expect("team grant");
    fixtures::grant(&db, Some(accounts[2].0), None, "project", project)
        .await
        .expect("project grant");
    fixtures::grant(
        &db,
        Some(accounts[5].0),
        None,
        "repository",
        repositories[4],
    )
    .await
    .expect("grant");
    fixtures::grant(&db, Some(accounts[5].0), None, "project", project)
        .await
        .expect("project grant");
    for mode in ["everyone", "assigned"] {
        settings::put(&db, "target_visibility", mode)
            .await
            .expect("mode");
        let together = visibility::allowances(&db, &accounts)
            .await
            .expect("allowances");
        assert_eq!(together.len(), accounts.len(), "{mode}");
        for (id, role) in &accounts {
            let alone = visibility::allowance(&db, *id, *role)
                .await
                .expect("allowance");
            assert_eq!(
                together.get(id),
                Some(&alone),
                "account {id} in mode {mode}"
            );
        }
    }
    let both = &visibility::allowances(&db, &accounts[5..])
        .await
        .expect("allowances")[&accounts[5].0];
    for target in [
        ScanTarget::Repository(RepositoryId(repositories[1])),
        ScanTarget::Repository(RepositoryId(repositories[3])),
        ScanTarget::Repository(RepositoryId(repositories[4])),
    ] {
        assert!(both.visibility.permits(target), "{target:?}");
    }
    assert!(
        visibility::allowances(&db, &[])
            .await
            .expect("none")
            .is_empty()
    );
}

/// The history list's page is cut by the statement after the visibility, in the list's order, and its rows
/// read together are each the row [`triage_history::repository`] reads alone.
#[tokio::test]
async fn the_history_page_is_a_page_of_what_the_reader_sees() {
    use vectispire_domain::paging::ListWindow;
    use vectispire_storage::triage_history;
    let db = migrated("history_page").await;
    let at = |day: u8| Instant::utc(2026, 5, day, 10, 0, 0).expect("instant");
    let mut ids = Vec::new();
    for i in 0..9 {
        ids.push(
            fixtures::repository(
                &db,
                &format!("https://git.example/h{i}.git"),
                &format!("h{i}"),
            )
            .await
            .expect("repository"),
        );
    }
    // Scanned on days 3, 5, 5 (a tie, by id), 1, never, 7, never, 2, 4 — and a second scan on the first.
    for (index, day) in [
        (0, 3),
        (1, 5),
        (2, 5),
        (3, 1),
        (5, 7),
        (7, 2),
        (8, 4),
        (0, 6),
    ] {
        fixtures::history_scan(
            &db,
            &fixtures::HistoryScan {
                repository: Some(ids[index]),
                container: None,
                status: "completed",
                created_at: at(day),
                sbom: None,
                examined_types: None,
                plugin_steps: None,
                version: Some("1.0"),
                detected_languages: None,
            },
        )
        .await
        .expect("scan");
    }
    for (index, state, origins) in [
        (0, "open", &["manual", "reopen"][..]),
        (0, "resolved", &["manual"][..]),
        (2, "open", &[][..]),
    ] {
        let issue = fixtures::backlog_issue(
            &db,
            &fixtures::BacklogIssue {
                repository: Some(ids[index]),
                container: None,
                fingerprint: &format!("fp-{index}-{state}"),
                kind: "vulnerability",
                severity: Some("high"),
                identifier: "CVE-2026-9",
                package_name: Some("lib"),
                file_path: None,
                owasp_category: None,
                kev: false,
                direct: Some(true),
                epss: None,
                triage_status: "under_review",
                state,
                first_seen_at: at(1),
                last_seen_at: at(1),
                resolved_at: None,
            },
        )
        .await
        .expect("issue");
        for origin in origins {
            fixtures::triage_event(&db, issue, origin, "affected", at(2), None)
                .await
                .expect("event");
        }
    }
    // Hidden: 1, 5 and 7 — among the newest, so that a page cut before the visibility would come back short.
    let seen: BTreeSet<ScanTarget> = [0, 2, 3, 4, 6, 8]
        .iter()
        .map(|i| ScanTarget::Repository(RepositoryId(ids[*i])))
        .collect();
    let visible = Visibility::Only(seen.clone());
    let every = triage_history::visible_page(&db, &visible, None)
        .await
        .expect("every");
    let mut expected = Vec::new();
    for id in &ids {
        if seen.contains(&ScanTarget::Repository(RepositoryId(*id))) {
            let facts = triage_history::repository(&db, *id)
                .await
                .expect("facts")
                .expect("filed");
            expected.push((*id, facts.scans.iter().map(|s| s.created_at).max()));
        }
    }
    vectispire_domain::triage_history::order(&mut expected);
    assert_eq!(
        every,
        expected.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        "the statement's order is the domain's"
    );
    let mut paged = Vec::new();
    for offset in [0, 2, 4, 6] {
        let page = triage_history::visible_page(
            &db,
            &visible,
            Some(ListWindow::new(2, offset).expect("window")),
        )
        .await
        .expect("page");
        assert!(page.len() <= 2);
        paged.extend(page);
    }
    assert_eq!(
        paged, every,
        "the pages are the whole list, cut after the visibility"
    );
    let together = triage_history::repositories(&db, &every)
        .await
        .expect("rows");
    assert_eq!(together.len(), every.len());
    for (row, id) in together.iter().zip(&every) {
        let alone = triage_history::repository(&db, *id)
            .await
            .expect("facts")
            .expect("filed");
        assert_eq!(row, &alone, "repository {id}");
    }
    let first = together.iter().find(|r| r.id == ids[0]).expect("the first");
    assert_eq!(
        (first.scans.len(), first.open_issues, first.decisions),
        (2, 1, 2),
        "two scans, one open issue, two decisions — a reopening is none"
    );
    assert!(
        triage_history::visible_page(&db, &Visibility::Only(Default::default()), None)
            .await
            .expect("nothing")
            .is_empty()
    );
}

/// **The integration keys are paged by the statement, and the statement's "an agent's key" is the domain's.**
/// `GET /api-keys` read every key and cut the page in memory; the predicate now in SQL has to leave out
/// exactly the keys `AdministeredKey::is_agents` leaves out — the scopes split on commas, each member Java-
/// trimmed (U+0000–U+0020 at either end), then exactly `agent`. Hostile columns hold the two readings equal:
/// a case, a neighbour, a NBSP, a DEL, a control character. Then every page is the old cut of the old list,
/// and its names are read for its own restricted keys only.
#[tokio::test]
async fn the_integration_keys_are_paged_in_sql_without_exactly_the_agents_keys() {
    use vectispire_domain::paging::ListWindow;
    use vectispire_storage::api_key_admin;

    let db = migrated("integration_keys").await;
    let mut scopes = vec![
        "agent",
        " agent ",
        "\tagent\n",
        "read,agent",
        "agent,scan",
        "read , agent",
        ",,agent,,",
        "\u{1}agent\u{1f}",
        "AGENT",
        "Agent",
        "agents",
        "x-agent",
        "agent-x",
        "ag ent",
        "\u{a0}agent",
        "agent\u{7f}",
        "agentagent",
        "read",
        "",
        "sarif_import",
        "read,scan",
        "àgent",
    ];
    if db.engine() == vectispire_storage::Engine::MySql {
        // PostgreSQL's text cannot hold U+0000; MySQL's can, and `String.trim` takes it.
        scopes.push("\u{0}agent");
    }
    let repository = fixtures::repository(&db, "https://git.example/org/keyed.git", "keyed")
        .await
        .expect("repository");
    let container = fixtures::container(&db, "registry.example/keyed", "1.0")
        .await
        .expect("container");
    let base = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    let mut ids = Vec::new();
    for (index, scope) in scopes.iter().enumerate() {
        // Every other key restricted — to the repository, the image, a target that is gone, or a kind
        // nobody wrote — and two keys at each instant, so the id breaks the tie.
        let target = match index % 5 {
            0 => Some(("repository", repository)),
            1 => Some(("container", container)),
            2 => Some(("repository", 999_999)),
            3 => Some(("project", 1)),
            _ => None,
        };
        let id = uuid::Uuid::new_v4().to_string();
        let name = format!("key-{index}");
        let at = base + Duration::minutes(i64::try_from(index / 2).expect("small"));
        fixtures::owned_key(
            &db,
            &fixtures::OwnedKey {
                id: &id,
                name: &name,
                prefix: "zsk_xxxxxxxx",
                hash: "x",
                scopes: scope,
                owner: None,
                target,
                expires_at: None,
            },
            at,
        )
        .await
        .expect("key");
        ids.push(id);
    }

    // The old reading: every key, the agents' cut out in memory.
    let every = api_key_admin::list(&db).await.expect("keys");
    assert_eq!(every.len(), scopes.len());
    let agents: BTreeSet<String> = every
        .iter()
        .filter(|k| k.is_agents())
        .map(|k| k.scopes.clone())
        .collect();
    let mut expected_agents: BTreeSet<String> = [
        "agent",
        " agent ",
        "\tagent\n",
        "read,agent",
        "agent,scan",
        "read , agent",
        ",,agent,,",
        "\u{1}agent\u{1f}",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if db.engine() == vectispire_storage::Engine::MySql {
        expected_agents.insert("\u{0}agent".to_owned());
    }
    assert_eq!(
        agents, expected_agents,
        "the domain's own reading of the fixture"
    );
    let before: Vec<_> = every.into_iter().filter(|k| !k.is_agents()).collect();

    let all = api_key_admin::integration_keys(&db, None)
        .await
        .expect("all");
    assert_eq!(
        all.iter().map(|k| &k.scopes).collect::<Vec<_>>(),
        before.iter().map(|k| &k.scopes).collect::<Vec<_>>(),
        "the statement leaves out exactly the keys the domain calls an agent's, in the same order"
    );
    assert_eq!(all, before);
    for limit in [1_i64, 4, 5, 500] {
        let pages = i64::try_from(before.len()).expect("small") / limit + 2;
        for page in 0..pages {
            let window = ListWindow::new(limit, page * limit).expect("window");
            let got = api_key_admin::integration_keys(&db, Some(window))
                .await
                .expect("page");
            assert_eq!(got, window.cut(&before), "limit {limit}, page {page}");
        }
    }

    // A page's names are its own restricted keys', and only those; a gone target and an unknown kind none.
    let page = api_key_admin::integration_keys(&db, Some(ListWindow::new(5, 0).expect("window")))
        .await
        .expect("page");
    let restricted: BTreeSet<ScanTarget> = page
        .iter()
        .filter_map(api_key_admin::AdministeredKey::restricted_to)
        .collect();
    let names = vectispire_storage::targets::names_of(&db, &restricted)
        .await
        .expect("names");
    for key in &page {
        match key.restricted_to() {
            Some(ScanTarget::Repository(id)) if id.0 == repository => {
                assert_eq!(
                    names.repositories.get(&repository).map(String::as_str),
                    Some("keyed")
                );
            }
            Some(ScanTarget::Container(id)) => {
                assert_eq!(id.0, container);
                assert!(names.containers.contains_key(&container));
            }
            Some(ScanTarget::Repository(id)) => assert!(!names.repositories.contains_key(&id.0)),
            None => {}
        }
    }
    assert!(
        names
            .repositories
            .keys()
            .chain(names.containers.keys())
            .all(|id| { restricted.iter().any(|t| t.id() == *id) }),
        "no name beyond the page's: {names:?}"
    );
    assert!(
        vectispire_storage::targets::names_of(&db, &BTreeSet::new())
            .await
            .expect("none")
            .repositories
            .is_empty()
    );
}

#[tokio::test]
async fn v12_marks_every_standing_acceptance_legacy_and_names_who_asked_for_a_waiting_one() {
    let db = fresh("acceptance_v12").await;
    migrate::migrate_until(&db, 11).await.expect("up to V11");
    let repository = fixtures::repository(&db, "https://example.test/acc.git", "acc")
        .await
        .expect("repository");
    let now = Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant");
    for (fingerprint, status) in [
        ("a", "not_affected"),
        ("b", "will_not_fix"),
        ("c", "pending_approval"),
        ("d", "under_review"),
        ("e", "fixed"),
    ] {
        fixtures::issue(
            &db,
            &fixtures::IssueFixture {
                repository,
                fingerprint,
                kind: "vulnerability",
                severity: "high",
                identifier: "CVE-1",
                kev: false,
                fix_versions: None,
                triage_status: status,
                state: "open",
            },
            now,
        )
        .await
        .expect("issue");
    }
    // As 2.0.0 left them: one name, the last decider's, and the date of that decision.
    fixtures::execute(
        &db,
        "update t_issue set triaged_by = 'alice', triaged_at = '2026-01-01 00:00:00'",
    )
    .await
    .expect("decided");
    for (state, approved_by, approved_at) in [
        ("active", "'bob'", "'2026-01-02 00:00:00'"),
        ("pending_approval", "null", "null"),
        ("retired", "'bob'", "'2026-01-02 00:00:00'"),
    ] {
        fixtures::execute(
            &db,
            &format!(
                "insert into t_triage_rule (state, finding_type, path_glob, repository_id, status, comment, expires_at,
                                            proposed_by, proposed_at, approved_by, approved_at)
                 values ('{state}', 'secret', '**', {repository}, 'not_affected', 'Fixtures.', '2026-09-01 00:00:00',
                         'alice', '2026-01-01 00:00:00', {approved_by}, {approved_at})"
            ),
        )
        .await
        .expect("rule");
    }
    assert_eq!(
        migrate::migrate_until(&db, 12).await.expect("V12").applied,
        vec![12]
    );
    // Every accepted risk kept, marked legacy — never four-eyes, and no approver invented; nothing else touched.
    assert_eq!(
        fixtures::texts(
            &db,
            "select concat(fingerprint, ' ', triage_status, ' ', coalesce(triage_approval, '-'), ' ',
                           coalesce(triage_approved_by, '-'), ' ', coalesce(triage_requested_by, '-'), ' ',
                           coalesce(triaged_by, '-'))
               from t_issue order by fingerprint"
        )
        .await
        .expect("issues"),
        [
            "a not_affected legacy - - alice",
            "b will_not_fix legacy - - alice",
            "c pending_approval - - alice alice",
            "d under_review - - - alice",
            "e fixed - - - alice",
        ]
    );
    assert_eq!(
        fixtures::scalar(
            &db,
            "select count(*) from t_issue where fingerprint = 'c' and triage_requested_at is not null"
        )
        .await
        .expect("requested at"),
        1,
        "the request keeps the date it was made"
    );
    // Each rule ever approved is legacy; the waiting one stays waiting, to be approved under the new rule.
    assert_eq!(
        fixtures::texts(
            &db,
            "select concat(state, ' ', coalesce(approval, '-'), ' ', coalesce(approved_by, '-')) from t_triage_rule order by id"
        )
        .await
        .expect("rules"),
        ["active legacy bob", "pending_approval - -", "retired legacy bob"]
    );
}

/// The four-eyes acceptance was merged as V10 below rust-2's V11 (4d28f47f8), and is V12 since: a database the
/// merge migrated — V10 then V11 in its history — starts, its row moved to V12 and nothing run twice.
#[tokio::test]
async fn a_database_migrated_by_the_merge_keeps_the_four_eyes_acceptance_under_v12() {
    let db = fresh("renumbered_v10").await;
    migrate::migrate(&db).await.expect("migrated");
    let rank_11 = fixtures::scalar(
        &db,
        // `count`, not the column: an `int` PostgreSQL will not read as the fixture's `bigint`.
        "select count(*) from vectispire_schema_history where installed_rank <= (select installed_rank from vectispire_schema_history where version = 11)",
    )
    .await
    .expect("V11");
    // As the merge recorded it: the acceptance under V10, before the anchors' V11.
    fixtures::execute(
        &db,
        "update vectispire_schema_history set version = 10, script = 'V10__four_eyes_acceptance.sql', \
         installed_rank = installed_rank + 100 where version = 12",
    )
    .await
    .expect("as merged");
    fixtures::execute(
        &db,
        &format!(
            "update vectispire_schema_history set installed_rank = {rank_11} + 1 where version = 11"
        ),
    )
    .await
    .expect("V11 after it");
    fixtures::execute(
        &db,
        &format!(
            "update vectispire_schema_history set installed_rank = {rank_11} where version = 10"
        ),
    )
    .await
    .expect("V10 before it");
    assert_eq!(
        migrate::migrate(&db).await.expect("starts").applied,
        Vec::<u32>::new(),
        "nothing run again"
    );
    assert_eq!(
        fixtures::texts(
            &db,
            "select concat(version, ' ', script) from vectispire_schema_history where version between 10 and 12 order by installed_rank"
        )
        .await
        .expect("history"),
        ["12 V12__four_eyes_acceptance.sql", "11 V11__audit_anchors.sql"]
    );
}

#[tokio::test]
async fn licence_rows_load_current_inventory_scans_and_skip_superseded_history() {
    use vectispire_domain::license_policy;
    use vectispire_storage::licenses::{self, Scans};

    let db = migrated("licence_rows_bounded").await;
    let base = Instant::utc(2026, 7, 1, 10, 0, 0).expect("instant");
    let repo = fixtures::repository(&db, "https://git.example/lic-hist.git", "lic-hist")
        .await
        .expect("repo");
    let other_repo = fixtures::repository(&db, "https://git.example/lic-other.git", "lic-other")
        .await
        .expect("other repo");
    let image = fixtures::container(&db, "registry.example/lic-img", "1.0")
        .await
        .expect("image");

    // Superseded historical scan on `repo`: carries an SBOM, a component row and a licence finding.
    let superseded = fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: Some(repo),
            container: None,
            status: "completed",
            created_at: base,
            sbom: Some(
                r#"{"artifacts":[{"name":"old-gpl","version":"1.0","licenses":["GPL-3.0-only"]}]}"#,
            ),
            examined_types: Some("license"),
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("superseded scan");
    fixtures::execute_bound(
        &db,
        &format!(
            "insert into t_component (scan_id, repo_id, name, version, type) values ({superseded}, {repo}, ?, ?, 'library')"
        ),
        &["old-comp", "1.0"],
    )
    .await
    .expect("old component");
    fixtures::execute_bound(
        &db,
        &format!(
            "insert into t_finding (scan_id, type, source, identifier, package_name, package_version, is_kev, created_at)
             values ({superseded}, 'license', 'trivy-license', ?, ?, ?, false, '2026-07-01 10:00:00')"
        ),
        &["AGPL-3.0-only", "old-finding", "1.0"],
    )
    .await
    .expect("old finding");

    // Current inventory scan on `repo`: replaces `superseded`.
    let current = fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: Some(repo),
            container: None,
            status: "completed",
            created_at: base + Duration::hours(1),
            sbom: Some(r#"{"artifacts":[{"name":"cur-mit","version":"2.0","licenses":["MIT"]}]}"#),
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("current scan");
    fixtures::execute_bound(
        &db,
        &format!(
            "insert into t_component (scan_id, repo_id, name, version, type) values ({current}, {repo}, ?, ?, 'library')"
        ),
        &["cur-extra", "2.0"],
    )
    .await
    .expect("current component");

    // In-flight scan with no inventory or findings yet: must NOT hide `current` (decision 0007).
    fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: Some(repo),
            container: None,
            status: "scanning",
            created_at: base + Duration::hours(2),
            sbom: None,
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("in-flight scan");

    let repo_rows = licenses::rows(&db, Scans::Repository(repo))
        .await
        .expect("repo licence rows");
    assert_eq!(
        repo_rows.scans.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![current],
        "superseded scan blob and empty in-flight scan must not be loaded"
    );
    assert_eq!(repo_rows.components.len(), 1);
    assert_eq!(repo_rows.components[0].name.as_deref(), Some("cur-extra"));
    assert!(repo_rows.findings.is_empty());
    let (entries, unreadable) =
        license_policy::entries(&repo_rows.scans, &repo_rows.components, &repo_rows.findings);
    assert!(unreadable.is_empty());
    let mut names_and_licences: Vec<(Option<String>, String)> =
        entries.into_iter().map(|e| (e.name, e.license)).collect();
    names_and_licences.sort();
    assert_eq!(
        names_and_licences,
        vec![
            (Some("cur-extra".to_owned()), "UNKNOWN".to_owned()),
            (Some("cur-mit".to_owned()), "MIT".to_owned()),
        ]
    );

    // A newer licence-only scan overlays its finding onto `current` while still leaving `superseded` untouched.
    let finding_only = fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: Some(repo),
            container: None,
            status: "completed",
            created_at: base + Duration::hours(3),
            sbom: None,
            examined_types: Some("license"),
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("finding-only scan");
    fixtures::execute_bound(
        &db,
        &format!(
            "insert into t_finding (scan_id, type, source, identifier, package_name, package_version, is_kev, created_at)
             values ({finding_only}, 'license', 'trivy-license', ?, ?, ?, false, '2026-07-01 13:00:00')"
        ),
        &["BSD-3-Clause", "plugin-pkg", "3.0"],
    )
    .await
    .expect("newer finding");
    let overlaid = licenses::rows(&db, Scans::Repository(repo))
        .await
        .expect("overlaid rows");
    assert_eq!(
        overlaid.scans.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![current, finding_only]
    );

    // Container scans: superseded container scan skipped, pure container SBOM kept, dual repo+container
    // scan's repository SBOM projected as NULL in SQL while keeping its finding.
    let _old_img = fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: None,
            container: Some(image),
            status: "completed",
            created_at: base,
            sbom: Some(
                r#"{"artifacts":[{"name":"old-img","version":"1.0","licenses":["GPL-2.0-only"]}]}"#,
            ),
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("old image scan");
    let cur_img = fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: None,
            container: Some(image),
            status: "completed",
            created_at: base + Duration::hours(1),
            sbom: Some(
                r#"{"artifacts":[{"name":"cur-img","version":"2.0","licenses":["Apache-2.0"]}]}"#,
            ),
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("current image scan");
    let dual = fixtures::history_scan(
        &db,
        &fixtures::HistoryScan {
            repository: Some(other_repo),
            container: Some(image),
            status: "completed",
            created_at: base + Duration::hours(2),
            sbom: Some(
                r#"{"artifacts":[{"name":"repo-sbom-ignored","version":"1.0","licenses":["GPL-3.0-only"]}]}"#,
            ),
            examined_types: None,
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("dual scan");
    fixtures::execute_bound(
        &db,
        &format!(
            "insert into t_finding (scan_id, type, source, identifier, package_name, package_version, is_kev, created_at)
             values ({dual}, 'license', 'trivy-license', ?, ?, ?, false, '2026-07-01 12:00:00')"
        ),
        &["MPL-2.0", "dual-pkg", "1.0"],
    )
    .await
    .expect("dual finding");

    let image_rows = licenses::rows(&db, Scans::Container(image))
        .await
        .expect("container licence rows");
    assert_eq!(
        image_rows.scans.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![cur_img, dual]
    );
    assert!(
        image_rows.scans[0].sbom.is_some(),
        "pure container scan keeps its SBOM"
    );
    assert!(
        image_rows.scans[1].sbom.is_none(),
        "repository SBOM on dual scan is projected as NULL for Scans::Container"
    );
    assert_eq!(image_rows.findings.len(), 1);
}

#[tokio::test]
async fn short_char_ids_and_four_eyes_attributions_are_erased_purged_and_deleted() {
    use vectispire_domain::account_admin::Email;
    use vectispire_storage::{accounts, audit_anchor, retention, target_admin};

    let db = migrated("short_char_ids").await;
    let now = Instant::utc(2026, 7, 2, 12, 0, 0).expect("instant");
    let keeper_name = name("keeper");
    users::create_first(&db, &keeper_name, "argon2id-keeper", now)
        .await
        .expect("keeper bootstrap");
    let keeper = fixtures::scalar(&db, "select id from t_user where username = 'keeper'")
        .await
        .expect("keeper id");
    let alice_name = name("alice");
    let alice_email = Email::parse("alice@example.org")
        .expect("email")
        .expect("present");
    let alice = accounts::create(
        &db,
        &accounts::Creation {
            username: &alice_name,
            email: Some(&alice_email),
            display_name: Some("Alice Example"),
            role: Role::User,
            password_hash: "argon2id-alice",
        },
        keeper,
        now,
        |_| Vec::new(),
    )
    .await
    .expect("alice")
    .value;

    let repo = fixtures::repository(&db, "https://git.example/char-pad.git", "char-pad")
        .await
        .expect("repo");
    let issue_req = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(repo),
            container: None,
            fingerprint: "fp-four-eyes-req",
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-2026-100",
            package_name: Some("pkg"),
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "pending_approval",
            state: "open",
            first_seen_at: now,
            last_seen_at: now,
            resolved_at: None,
        },
    )
    .await
    .expect("issue_req");
    let issue_app = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(repo),
            container: None,
            fingerprint: "fp-four-eyes-app",
            kind: "vulnerability",
            severity: Some("medium"),
            identifier: "CVE-2026-101",
            package_name: Some("pkg"),
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "not_affected",
            state: "open",
            first_seen_at: now,
            last_seen_at: now,
            resolved_at: None,
        },
    )
    .await
    .expect("issue_app");
    fixtures::execute_bound(
        &db,
        &format!("update t_issue set triage_requested_by = ?, triage_approved_by = ? where id = {issue_req}"),
        &["alice", "keeper"],
    )
    .await
    .expect("set requested_by");
    fixtures::execute_bound(
        &db,
        &format!("update t_issue set triage_requested_by = ?, triage_approved_by = ? where id = {issue_app}"),
        &["keeper", "alice (API key deploy)"],
    )
    .await
    .expect("set approved_by");

    // `<36`-char `t_audit_log.id` (32 hex chars, padded with 4 spaces by PostgreSQL `character(36)`).
    let short_audit_id = "0123456789abcdef0123456789abcdef";
    fixtures::execute_bound(
        &db,
        "insert into t_audit_log (id, description, operation_type, resource_id, `timestamp`, user_id, ip_address, user_agent)
         values (?, ?, 'USER_UPDATED', ?, '2026-07-02 12:00:00', ?, '10.0.0.9', 'TestAgent/1.0')",
        &[
            short_audit_id,
            "Updated profile for Alice Example (alice@example.org)",
            "user:alice",
            "alice",
        ],
    )
    .await
    .expect("short audit row");

    // `<36`-char `t_control_declaration.id` (13 chars, padded with 23 spaces on PostgreSQL `character(36)`).
    let short_decl_id = "decl-short-13";
    fixtures::execute_bound(
        &db,
        "insert into t_control_declaration (id, framework, control_id, applicability, evidence_source, control_owner, decided_by, decided_at)
         values (?, 'EU_CRA', 'CRA-1.1', 'APPLICABLE', 'MANUAL', ?, ?, '2026-07-02 12:00:00')",
        &[short_decl_id, "Alice Example", "alice"],
    )
    .await
    .expect("short declaration row");

    // `<64`-char `t_audit_anchor.imprint` (16 chars, padded with 48 spaces on PostgreSQL `character(64)`).
    audit_anchor::record(
        &db,
        &audit_anchor::NewAnchor {
            anchored_at: now,
            chained_entries: 1,
            heads: &["head1".to_owned()],
            statement: "entries=1",
            imprint: "deadbeef01234567",
            tsa_url: "https://tsa.example/tsr",
            gen_time: "20260702120000Z",
            token: &[0x30, 0x00],
        },
    )
    .await
    .expect("anchor");

    let stored_entries = audit::all_in_chain_order(&db).await.expect("chain order");
    assert_eq!(stored_entries.len(), 1);
    assert_eq!(
        stored_entries[0].id, short_audit_id,
        "StoredEntry.id must be trimmed of PostgreSQL CHAR(36) padding"
    );
    let anchors = audit_anchor::all(&db).await.expect("anchors");
    assert_eq!(anchors.len(), 1);
    assert_eq!(
        anchors[0].imprint, "deadbeef01234567",
        "StoredAnchor.imprint must be trimmed of PostgreSQL CHAR(64) padding"
    );

    let erasure_uuid = uuid::Uuid::new_v4();
    let outcome = accounts::delete(
        &db,
        alice,
        accounts::Removal {
            by: Some(keeper),
            at: now,
            erasure: erasure_uuid,
        },
        |_, _| Ok::<_, ()>(()),
    )
    .await
    .expect("delete alice");
    let deleted = match outcome {
        accounts::Locked::Done(d) => d,
        other => panic!("expected Done, got {other:?}"),
    };
    let pseudonym = deleted.pseudonym();

    // Verify the `<36`-char `t_audit_log` row was actually updated in place on PostgreSQL and MySQL.
    let erased_entries = audit::all_in_chain_order(&db).await.expect("after erasure");
    assert_eq!(
        erased_entries[0].user_id.as_deref(),
        Some(pseudonym.as_str())
    );
    assert_eq!(erased_entries[0].ip_address, None);
    assert_eq!(
        erased_entries[0].erased_by.as_deref(),
        Some(erasure_uuid.to_string().as_str())
    );
    assert!(!erased_entries[0].description.contains("Alice"));
    assert!(!erased_entries[0].description.contains("alice"));

    // Verify the `<36`-char `t_control_declaration` row was actually updated in place.
    let decl_pairs = fixtures::pairs(
        &db,
        "select coalesce(control_owner, ''), coalesce(decided_by, '') from t_control_declaration where framework = 'EU_CRA'",
    )
    .await
    .expect("declaration after erasure");
    assert_eq!(decl_pairs, vec![(pseudonym.clone(), pseudonym.clone())]);

    // Verify `t_issue.triage_requested_by` and `t_issue.triage_approved_by` (V12) were erased.
    let issue_attributions = fixtures::pairs(
        &db,
        "select coalesce(triage_requested_by, ''), coalesce(triage_approved_by, '') from t_issue order by fingerprint",
    )
    .await
    .expect("issue attributions");
    assert_eq!(
        issue_attributions,
        vec![
            ("keeper".to_owned(), pseudonym.clone()),
            (pseudonym, "keeper".to_owned()),
        ]
    );

    // `<36`-char `t_gate_verdict.id`: `purge_verdicts_before` must actually delete it on PostgreSQL.
    fixtures::verdict(
        &db,
        &fixtures::VerdictFixture {
            id: "verdict-short-20char",
            repository: Some(repo),
            container: None,
            passed: false,
            counts: [1, 0, 0, 0],
            decided_at: now - Duration::days(400),
            decided_by: Some("ci"),
        },
    )
    .await
    .expect("short verdict");
    let purged = retention::purge_verdicts_before(&db, now - Duration::days(365))
        .await
        .expect("purge verdicts");
    assert_eq!(purged, 1);
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_gate_verdict")
            .await
            .expect("verdicts left"),
        0
    );

    // `<36`-char `t_api_key.id` (32-char hex UUID without hyphens): `users::change_own_password` returns
    // trimmed ids, and `target_admin::delete` actually deletes restricted keys on PostgreSQL.
    fixtures::owned_key(
        &db,
        &fixtures::OwnedKey {
            id: "11223344556677889900aabbccddeeff",
            name: "keeper-own-short",
            prefix: "vsp_shortown",
            hash: "hash-1",
            scopes: "read",
            owner: Some(keeper),
            target: None,
            expires_at: None,
        },
        now,
    )
    .await
    .expect("keeper key");
    let revoked = users::change_own_password(&db, UserId(keeper), "argon2id-keeper-2", now, None)
        .await
        .expect("change password");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].id, "11223344556677889900aabbccddeeff");

    fixtures::owned_key(
        &db,
        &fixtures::OwnedKey {
            id: "0102030405060708090a0b0c0d0e0f10",
            name: "repo-short-key",
            prefix: "vsp_shortrep",
            hash: "hash-2",
            scopes: "scan",
            owner: Some(keeper),
            target: Some(("repository", repo)),
            expires_at: None,
        },
        now,
    )
    .await
    .expect("restricted short key");
    let deleted_target = target_admin::delete(&db, ScanTarget::Repository(RepositoryId(repo)))
        .await
        .expect("delete target")
        .expect("target existed");
    assert_eq!(deleted_target.keys.len(), 1);
    assert_eq!(
        deleted_target.keys[0].0,
        uuid::Uuid::parse_str("0102030405060708090a0b0c0d0e0f10").expect("uuid")
    );
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_api_key")
            .await
            .expect("keys left"),
        0,
        "restricted <36-char API key must be deleted from t_api_key on PostgreSQL and MySQL"
    );
}

#[tokio::test]
async fn sso_handoffs_are_not_counted_as_sessions_and_hot_path_queries_hold_parity() {
    use vectispire_domain::compliance::mttr;
    use vectispire_domain::day::Day;
    use vectispire_domain::paging::ListWindow;
    use vectispire_domain::posture::trends::{self, WindowDays};
    use vectispire_domain::sla::RemediationSla;
    use vectispire_domain::target_names::TargetNames;
    use vectispire_storage::{accounts, compliance, exceptions};

    let db = migrated("handoff_and_hot_paths").await;
    let now = Instant::utc(2026, 7, 10, 12, 0, 0).expect("instant");
    let alice_name = name("alice");
    users::create_first(&db, &alice_name, "argon2id-alice", now)
        .await
        .expect("alice bootstrap");
    let alice = fixtures::scalar(&db, "select id from t_user where username = 'alice'")
        .await
        .expect("alice id");

    // One real live session and one unconsumed single sign-on handoff sharing `t_session`.
    sessions::insert(
        &db,
        &sessions::Session {
            token_hash: "a".repeat(64),
            id: SessionId::parse("00112233445566778899aabbccddeeff").expect("session id"),
            user_id: alice,
            created_at: now,
            last_seen_at: now,
            expires_at: now + Duration::hours(8),
            assurance: Assurance::Password,
        },
        sessions::Origin {
            user_agent: None,
            ip_address: None,
        },
    )
    .await
    .expect("real session");
    sessions::insert(
        &db,
        &sessions::Session {
            token_hash: "handoff:unconsumed-sso-exchange-code".to_owned(),
            id: SessionId::parse("ffeeddccbbaa99887766554433221100").expect("handoff id"),
            user_id: alice,
            created_at: now,
            last_seen_at: now,
            expires_at: now + Duration::minutes(5),
            assurance: Assurance::SecondFactor,
        },
        sessions::Origin {
            user_agent: None,
            ip_address: None,
        },
    )
    .await
    .expect("handoff row");

    assert_eq!(
        accounts::active_sessions(&db, alice, now)
            .await
            .expect("active_sessions"),
        1,
        "unconsumed SSO handoff must not be counted as an active session"
    );
    let listed = accounts::list(&db, now).await.expect("accounts::list");
    let (_, listed_sessions) = listed
        .iter()
        .find(|(acc, _)| acc.id == alice)
        .expect("alice listed");
    assert_eq!(
        *listed_sessions, 1,
        "accounts::list must exclude unconsumed SSO handoff rows"
    );

    // `lifespans_since` skips issues resolved before the window start while producing identical `Trends`.
    let mine = fixtures::repository(&db, "https://git.example/hot-mine.git", "hot-mine")
        .await
        .expect("mine");
    let theirs = fixtures::repository(&db, "https://git.example/hot-theirs.git", "hot-theirs")
        .await
        .expect("theirs");
    let old_open = now - Duration::days(40);
    let old_close = now - Duration::days(20);
    let _pre_window = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(mine),
            container: None,
            fingerprint: "fp-pre-window",
            kind: "vulnerability",
            severity: Some("low"),
            identifier: "CVE-OLD",
            package_name: None,
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "under_review",
            state: "resolved",
            first_seen_at: old_open,
            last_seen_at: old_close,
            resolved_at: Some(old_close),
        },
    )
    .await
    .expect("pre-window issue");
    // Exact 48-hour resolution (2 days) and 23h59m59s resolution (clamped to 1 day) inside the 7-day window.
    let in_start = now - Duration::days(3);
    let _two_day = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(mine),
            container: None,
            fingerprint: "fp-48h",
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-48H",
            package_name: None,
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "under_review",
            state: "resolved",
            first_seen_at: in_start,
            last_seen_at: in_start + Duration::hours(48),
            resolved_at: Some(in_start + Duration::hours(48)),
        },
    )
    .await
    .expect("48h issue");
    let _sub_day = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(mine),
            container: None,
            fingerprint: "fp-23h",
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-23H",
            package_name: None,
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "under_review",
            state: "resolved",
            first_seen_at: in_start,
            last_seen_at: in_start + Duration::seconds(86_399),
            resolved_at: Some(in_start + Duration::seconds(86_399)),
        },
    )
    .await
    .expect("23h59m59s issue");
    let _hidden_resolved = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(theirs),
            container: None,
            fingerprint: "fp-theirs-res",
            kind: "vulnerability",
            severity: Some("critical"),
            identifier: "CVE-THEIRS",
            package_name: None,
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "under_review",
            state: "resolved",
            first_seen_at: now - Duration::days(10),
            last_seen_at: now,
            resolved_at: Some(now),
        },
    )
    .await
    .expect("hidden resolved");

    let only_mine = Visibility::Only(BTreeSet::from([ScanTarget::Repository(RepositoryId(mine))]));
    let window = WindowDays::parse(Some(7), 90, 1).expect("7 days");
    let today = Day::of(now);
    let window_start = today.minus_days(i64::from(window.get()) - 1).start();
    let all_lifespans = posture::lifespans(&db, &only_mine).await.expect("all");
    let bounded_lifespans = posture::lifespans_since(&db, &only_mine, Some(window_start))
        .await
        .expect("bounded");
    assert_eq!(all_lifespans.len(), 3);
    assert_eq!(
        bounded_lifespans.len(),
        2,
        "pre-window resolved issue excluded by lifespans_since"
    );
    assert_eq!(
        trends::over(&bounded_lifespans, today, window, None),
        trends::over(&all_lifespans, today, window, None),
    );

    // Compliance MTTR SQL aggregation agrees with domain math: 30d (pre_window -> 20d) + 2d + 1d = 23 / 3 = 7.7d.
    let estate = compliance::estate(&db, &only_mine, &RemediationSla::default(), now)
        .await
        .expect("compliance estate");
    let issues: Vec<_> = estate.resolved.iter().map(|r| r.issue).collect();
    let calculated = mttr::calculate(&issues);
    assert_eq!(calculated.resolved_count, 3);
    assert_eq!(calculated.overall_mttr_days, Some(7.7));

    // Batched `exceptions::page` returns each excepted issue's triage events in chronological order.
    let exc_a = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(mine),
            container: None,
            fingerprint: "fp-exc-a",
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-EXC-A",
            package_name: None,
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "not_affected",
            state: "open",
            first_seen_at: now,
            last_seen_at: now,
            resolved_at: None,
        },
    )
    .await
    .expect("exc_a");
    let exc_b = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(mine),
            container: None,
            fingerprint: "fp-exc-b",
            kind: "vulnerability",
            severity: Some("medium"),
            identifier: "CVE-EXC-B",
            package_name: None,
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "will_not_fix",
            state: "open",
            first_seen_at: now,
            last_seen_at: now,
            resolved_at: None,
        },
    )
    .await
    .expect("exc_b");
    fixtures::set_instant(&db, "t_issue", "triaged_at", exc_a, Some(now))
        .await
        .expect("triaged_at a");
    fixtures::set_instant(
        &db,
        "t_issue",
        "triaged_at",
        exc_b,
        Some(now - Duration::minutes(5)),
    )
    .await
    .expect("triaged_at b");
    fixtures::triage_event(
        &db,
        exc_a,
        "manual",
        "pending_approval",
        now - Duration::minutes(2),
        None,
    )
    .await
    .expect("ev a1");
    fixtures::triage_event(&db, exc_a, "manual", "not_affected", now, None)
        .await
        .expect("ev a2");
    fixtures::triage_event(
        &db,
        exc_b,
        "manual",
        "will_not_fix",
        now - Duration::minutes(5),
        None,
    )
    .await
    .expect("ev b1");

    let page = exceptions::page(
        &db,
        &only_mine,
        ListWindow::new(50, 0).expect("window"),
        &TargetNames::default(),
    )
    .await
    .expect("exceptions::page");
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].0.id, exc_a);
    assert_eq!(
        page[0]
            .1
            .iter()
            .map(|e| e.to_status.as_str())
            .collect::<Vec<_>>(),
        vec!["pending_approval", "not_affected"]
    );
    assert_eq!(page[1].0.id, exc_b);
    assert_eq!(
        page[1]
            .1
            .iter()
            .map(|e| e.to_status.as_str())
            .collect::<Vec<_>>(),
        vec!["will_not_fix"]
    );
}

#[tokio::test]
async fn concurrent_gate_stores_settle_with_one_active_and_distinct_versions() {
    use vectispire_domain::gate::{GatePolicy, PolicyScope};
    use vectispire_storage::gate;

    let db = migrated("concurrent_gate_store").await;
    let now = Instant::utc(2026, 10, 1, 10, 0, 0).expect("instant");
    let mut handles = Vec::new();
    for i in 0..6 {
        let db = db.clone();
        handles.push(tokio::spawn(async move {
            gate::store(
                &db,
                PolicyScope::Global,
                &GatePolicy {
                    fail_on_kev: i % 2 == 0,
                    ..GatePolicy::BUILT_IN
                },
                Some(&format!("v{i}")),
                "admin",
                now,
            )
            .await
            .expect("gate::store")
        }));
    }
    let mut versions = Vec::new();
    for handle in handles {
        versions.push(handle.await.expect("join").stored.version);
    }
    versions.sort_unstable();
    assert_eq!(versions, vec![1, 2, 3, 4, 5, 6]);

    let active = gate::active_policies(&db).await.expect("active");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].stored.version, 6);
}

#[tokio::test]
async fn exceptions_review_confirmation_preserves_revision_under_lock() {
    use vectispire_domain::exceptions::{Review, ReviewDecision};
    use vectispire_storage::exceptions;

    let db = migrated("exceptions_confirm_revision").await;
    let now = Instant::utc(2026, 10, 1, 10, 0, 0).expect("instant");
    let repo_id = fixtures::repository(&db, "https://github.com/org/confirm-rev", "confirm-rev")
        .await
        .expect("repo");
    let issue_id = fixtures::backlog_issue(
        &db,
        &fixtures::BacklogIssue {
            repository: Some(repo_id),
            container: None,
            fingerprint: "fp-confirm-rev",
            kind: "sast",
            severity: Some("high"),
            identifier: "RULE-1",
            package_name: None,
            file_path: Some("src/lib.rs"),
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "will_not_fix",
            state: "open",
            first_seen_at: now,
            last_seen_at: now,
            resolved_at: None,
        },
    )
    .await
    .expect("issue");

    let rev_before: i64 = fixtures::scalar(
        &db,
        &format!("select revision from t_issue where id = {issue_id}"),
    )
    .await
    .expect("rev before");

    exceptions::review(
        &db,
        issue_id,
        &Visibility::Everything,
        &ReviewDecision {
            review: Review::Confirmed,
            comment: Some("still valid".to_owned()),
        },
        "reviewer",
        now,
    )
    .await
    .expect("confirm review");

    let rev_after: i64 = fixtures::scalar(
        &db,
        &format!("select revision from t_issue where id = {issue_id}"),
    )
    .await
    .expect("rev after");
    assert_eq!(rev_after, rev_before);
    let events: i64 = fixtures::scalar(
        &db,
        &format!("select count(*) from t_issue_triage_event where issue_id = {issue_id} and origin = 'review'"),
    )
    .await
    .expect("events");
    assert_eq!(events, 1);
}

/// The server's global `sql_mode`, emptied for the length of one connection and put back by `stop`.
struct LaxServer {
    /// One connection: the mode it found is kept in a variable of its session.
    admin: Database,
}

impl LaxServer {
    async fn start(url: &str) -> Self {
        let admin = Database::connect(url, 1).await.expect("admin");
        // Another campaign's run of this test may have emptied it a moment ago: never put that back.
        let was_strict = fixtures::scalar(
            &admin,
            "select @@global.sql_mode like '%STRICT_TRANS_TABLES%'",
        )
        .await
        .expect("the server's mode")
            == 1;
        let keep = if was_strict {
            "set @vectispire_kept_mode = @@global.sql_mode"
        } else {
            "set @vectispire_kept_mode = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'"
        };
        fixtures::execute(&admin, keep).await.expect("kept");
        fixtures::execute(&admin, "set global sql_mode = ''")
            .await
            .expect("emptied");
        Self { admin }
    }

    async fn stop(self) {
        fixtures::execute(&self.admin, "set global sql_mode = @vectispire_kept_mode")
            .await
            .expect("put back");
    }
}

/// **A value too long for its column is refused on MySQL, whatever the server's mode** — as PostgreSQL
/// refuses it, and as the Java control plane's driver made MySQL refuse it. On a server whose global
/// `sql_mode` is empty (set so for the length of one connection, then put back; a session opened by this
/// crate meanwhile is strict by this very guarantee), a 300-character name does not fit `t_solution.name`
/// and the write fails; without the session's strict mode it is stored cut at 100, with a warning.
#[tokio::test]
async fn a_value_longer_than_its_column_is_refused_on_a_server_that_would_cut_it() {
    let url = server_url();
    if !url.starts_with("mysql://") {
        // PostgreSQL has no such mode: it always refuses, and `connect` sets nothing there.
        let db = migrated("strict_mode").await;
        assert!(
            fixtures::execute_bound(
                &db,
                "insert into t_solution (name, created_at) values (?, current_timestamp)",
                &[&"n".repeat(300)]
            )
            .await
            .is_err()
        );
        return;
    }
    let db = migrated("strict_mode").await;
    let lax = LaxServer::start(&url).await;
    // A pool of its own, its one connection opened while the server's mode is empty; the mode is put back
    // before anything is asserted, so that a failure here does not leave the server lax.
    let opened = Database::connect(
        &fixtures::database_url(&url, "vectispire_rust_strict_mode").expect("url"),
        1,
    )
    .await;
    let strict = match &opened {
        Ok(session) => {
            fixtures::scalar(
                session,
                "select @@session.sql_mode like '%STRICT_TRANS_TABLES%'",
            )
            .await
        }
        Err(_) => Ok(0),
    };
    lax.stop().await;
    let session = opened.expect("connected");
    assert_eq!(
        strict.expect("the session's mode"),
        1,
        "the session is strict"
    );
    let long = "n".repeat(300);
    let written = fixtures::execute_bound(
        &session,
        "insert into t_solution (name, created_at) values (?, current_timestamp)",
        &[&long],
    )
    .await;
    assert!(written.is_err(), "stored cut: {written:?}");
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_solution")
            .await
            .expect("count"),
        0,
        "nothing was stored, cut or whole"
    );
}
