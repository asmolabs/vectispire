//! Rust's own migrations, recorded in Rust's own history — no longer Flyway's.
//!
//! **Version 1 is the baseline**: exactly the schema Java's migrations build at the newest version this
//! tree carries ([`BASELINE_JAVA_VERSION`]), one file per engine under `schema/{mysql,postgresql}/`,
//! generated from a database those migrations built and proven equal to the one the real Flyway builds
//! (`tests/database.rs`, against `flyway_oracle`, on every server). Each Rust migration after it is
//! `schema/{common,mysql,postgresql}/V<n>__<description>.sql`, with `MigrationDialect`'s placeholders.
//!
//! **Two ways a Rust database begins.** A fresh installation runs the baseline, then every Rust migration.
//! A Java installation is converted by `vectispire migrate` into a new database: the target gets the
//! baseline (or, from an older Java version, that version rebuilt and the rest of Java's files played
//! after the copy — the same schema, which the history then records as the baseline reached), the rows,
//! then the Rust migrations. The conversion opens its history with an **import row** marked unfinished and
//! completes it last ([`finish_import`]); a start refuses a database whose import did not finish, so a
//! half-converted target is never taken for a converted one.
//!
//! **A Java database is not opened in place**: its tables are Java's and its history Flyway's. The start
//! refuses it and names the command that converts it.
//!
//! The rules are Flyway's defaults where they made sense: validate on start (a changed file, a failed or
//! an unknown version stops it), no out-of-order version, a version newer than this build warned and
//! ignored — a newer instance of a rolling upgrade migrated the database first. The checksum is SHA-256
//! over the file's lines, line endings normalised: Rust's own, with nothing to stay compatible with.

pub use crate::script::count_tables;
use crate::script::{self, elapsed, installed_by, table_exists};
use crate::{Database, Engine, Result, StorageError, on};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

/// Rust's history table.
pub const HISTORY: &str = "vectispire_schema_history";
/// The baseline's version.
pub const BASELINE: u32 = 1;
/// The Java version the baseline reproduces. A Java migration added after it fails the unit test
/// `the_baseline_is_the_newest_java_version` until the baseline is regenerated (see `tests/database.rs`,
/// `the_baseline_is_the_schema_java_builds`) and this number raised.
pub const BASELINE_JAVA_VERSION: u32 = 106;

const LOCK: &str = "vectispire-schema";

/// One versioned migration file of Rust's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub version: u32,
    pub description: String,
    pub script: &'static str,
    /// SHA-256 over the lines, hexadecimal.
    pub checksum: String,
    sql: &'static str,
}

/// Rust's migrations for an engine — `common`, then its own directory — in version order, the baseline
/// first. A version defined twice, or a missing baseline, is refused.
pub fn migrations(engine: Engine) -> Result<Vec<Migration>> {
    let mut by_version: BTreeMap<u32, Migration> = BTreeMap::new();
    for &(location, script, sql) in script::RUST_EMBEDDED
        .iter()
        .filter(|(location, ..)| *location == "common" || *location == engine.vendor())
    {
        let (version, description) = script::parse_name(script).ok_or_else(|| {
            StorageError::Migration(format!(
                "schema/{location}/{script} is not named V<version>__<description>.sql"
            ))
        })?;
        let migration = Migration {
            version,
            description,
            script,
            checksum: checksum(sql),
            sql,
        };
        if let Some(twin) = by_version.insert(version, migration) {
            return Err(StorageError::Migration(format!(
                "Rust schema version {version} is defined twice: {} and {script}",
                twin.script
            )));
        }
    }
    if by_version.keys().next() != Some(&BASELINE) {
        return Err(StorageError::Migration(format!(
            "schema/{}/V{BASELINE}__baseline.sql is missing",
            engine.vendor()
        )));
    }
    Ok(by_version.into_values().collect())
}

/// SHA-256 over the lines, a leading BOM dropped and every line break read as `\n`: a checkout that
/// rewrites line endings does not change a migration.
#[must_use]
pub fn checksum(sql: &str) -> String {
    let text = sql.strip_prefix('\u{FEFF}').unwrap_or(sql);
    let normalised: String = text.lines().collect::<Vec<_>>().join("\n");
    vectispire_kernel::digest::sha256_hex(normalised)
}

/// A version renamed after it had been applied somewhere, its file unchanged: the history row is moved to
/// the new number when its script and checksum are exactly the file's, never otherwise.
///
/// **Only ever before a release, and only for a merge.** Two branches each took the next free number; the
/// one merged second landed below a version the trunk already carried, and the migrator refuses an
/// out-of-order version (rightly: it would run on a schema it was never written against). Renumbering the
/// file above the trunk's lets a database migrated before the merge take it, and this entry lets a database
/// migrated by the merge itself keep it — both are installations of an unreleased commit, and neither has
/// another way forward than a restore. A version released is never renumbered.
struct Renumbered {
    from: u32,
    script: &'static str,
    to: u32,
}

const RENUMBERED: &[Renumbered] = &[
    // The four-eyes acceptance was V10 on its branch, merged (4d28f47f8) after rust-2 had applied V11.
    Renumbered {
        from: 10,
        script: "V10__four_eyes_acceptance.sql",
        to: 12,
    },
];

/// The history rows [`RENUMBERED`] moves: `(installed rank, migration it becomes)`. A row whose checksum
/// differs from the file is left for [`validate`] to refuse, and nothing is moved onto a version already
/// recorded.
fn renumbering<'a>(applied: &[Applied], migrations: &'a [Migration]) -> Vec<(i32, &'a Migration)> {
    RENUMBERED
        .iter()
        .filter_map(|r| {
            let row = applied.iter().find(|a| {
                a.kind == KIND_SQL
                    && a.version == i32::try_from(r.from).ok()
                    && a.script == r.script
            })?;
            let target = migrations.iter().find(|m| m.version == r.to)?;
            let taken = applied
                .iter()
                .any(|a| a.version == i32::try_from(r.to).ok());
            (!taken && row.checksum.as_deref() == Some(target.checksum.as_str()))
                .then_some((row.installed_rank, target))
        })
        .collect()
}

async fn renumber(db: &Database, migrations: &[Migration]) -> Result<()> {
    let applied = read_history(db).await?;
    for (rank, migration) in renumbering(&applied, migrations) {
        on!(db, |pool, engine| {
            sqlx::query(&engine.sql(
                "update vectispire_schema_history set version = ?, description = ?, script = ? where installed_rank = ?",
            ))
            .bind(version_column(Some(migration.version)))
            .bind(&migration.description)
            .bind(migration.script)
            .bind(rank)
            .execute(pool)
            .await?;
        });
        tracing::warn!(
            version = migration.version,
            script = migration.script,
            "a migration applied under its former number is recorded under its new one"
        );
    }
    Ok(())
}

/// What a run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub applied: Vec<u32>,
    /// Versions in the database this build does not know — a newer instance migrated it.
    pub future: Vec<u32>,
}

/// At start: validates the history against the files and applies what is pending — the baseline and
/// everything after it on an empty database — under a lock held for the whole run.
pub async fn migrate(db: &Database) -> Result<Report> {
    migrate_until(db, u32::MAX).await
}

/// [`migrate`], stopping after `last`: the baseline alone is `migrate_until(db, BASELINE)`.
pub async fn migrate_until(db: &Database, last: u32) -> Result<Report> {
    let migrations: Vec<Migration> = migrations(db.engine())?
        .into_iter()
        .filter(|m| m.version <= last)
        .collect();
    script::locked(db, LOCK, async || {
        if !table_exists(db, HISTORY).await? {
            refuse_foreign_schema(db).await?;
            create_history(db).await?;
        }
        apply_pending(db, &migrations, Import::MustBeFinished).await
    })
    .await
}

/// A schema this build did not create is never adopted: Java's is converted, anything else is refused.
async fn refuse_foreign_schema(db: &Database) -> Result<()> {
    if table_exists(db, crate::java_schema::HISTORY).await? {
        return Err(StorageError::Migration(format!(
            "this database is the Java control plane's (Flyway's {}): Vectispire 2 does not open it in place. \
             Convert it into a new, empty database with `vectispire migrate --from <this database> --to <the new one>` \
             — see docs/en/SWITCH_TO_RUST.md",
            crate::java_schema::HISTORY
        )));
    }
    let tables = script::count_tables(db).await?;
    if tables > 0 {
        return Err(StorageError::Migration(format!(
            "the schema holds {tables} tables but no {HISTORY}: it was not created by Vectispire's migrations"
        )));
    }
    Ok(())
}

/// Whether an unfinished import row stops the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Import {
    /// A start: the conversion did not finish, the database is not one.
    MustBeFinished,
    /// The conversion itself, between [`begin_import`] and [`finish_import`].
    InProgress,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct Applied {
    installed_rank: i32,
    version: Option<i32>,
    kind: String,
    script: String,
    checksum: Option<String>,
    success: i64,
}

const KIND_SQL: &str = "SQL";
/// The baseline reached by playing Java's files after a copy, rather than by running it.
const KIND_REACHED: &str = "BASELINE_REACHED";
const KIND_IMPORT: &str = "JAVA_IMPORT";

async fn apply_pending(db: &Database, migrations: &[Migration], import: Import) -> Result<Report> {
    renumber(db, migrations).await?;
    let applied = read_history(db).await?;
    let future = validate(&applied, migrations, import)?;
    let highest_applied = applied
        .iter()
        .filter_map(|a| a.version.and_then(|v| u32::try_from(v).ok()))
        .max();
    let installed_by = installed_by(db).await?;
    let next_rank = applied.iter().map(|a| a.installed_rank).max().unwrap_or(0) + 1;
    let mut report = Report {
        applied: Vec::new(),
        future,
    };
    let pending = migrations
        .iter()
        .filter(|m| highest_applied.is_none_or(|h| m.version > h));
    for (rank, migration) in (next_rank..).zip(pending) {
        let statements: Vec<String> =
            script::statements(migration.sql, db.engine(), migration.script)?
                .into_iter()
                .map(|statement| script::with_table_options(statement, db.engine()))
                .collect();
        let started = Instant::now();
        let row = Row {
            rank,
            version: Some(migration.version),
            description: &migration.description,
            kind: KIND_SQL,
            script: migration.script,
            checksum: Some(&migration.checksum),
            installed_by: &installed_by,
        };
        let mut ran = 0;
        if let Err(error) = run_script(db, &statements, &row, started, &mut ran).await {
            if db.engine() == Engine::MySql && ran > 0 {
                // MySQL's DDL committed as it went: the version is half applied, and recorded as failed
                // so that the next start refuses instead of re-running what already took effect.
                // **Only once a statement took effect**: a script refused at its first statement — the
                // application's account, which may not change the schema, started on a new version —
                // changed nothing (a MySQL DDL statement is atomic), and recording it failed would make
                // the schema owner's next start demand a restore for a database that is intact.
                record(db, &row, elapsed(started), false).await?;
            }
            return Err(StorageError::Migration(format!(
                "{} failed: {error}",
                migration.script
            )));
        }
        tracing::info!(
            version = migration.version,
            script = migration.script,
            millis = elapsed(started),
            "migration applied"
        );
        report.applied.push(migration.version);
    }
    Ok(report)
}

fn validate(applied: &[Applied], migrations: &[Migration], import: Import) -> Result<Vec<u32>> {
    let known: HashMap<u32, &Migration> = migrations.iter().map(|m| (m.version, m)).collect();
    let highest_known = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    let mut future = Vec::new();
    let mut applied_versions = Vec::new();

    for row in applied {
        if row.kind == KIND_IMPORT {
            if !crate::flag(row.success) && import == Import::MustBeFinished {
                return Err(StorageError::Migration(format!(
                    "the conversion from the Java database into this one did not finish ({}): \
                     drop this database, create it empty and run `vectispire migrate` again",
                    row.script
                )));
            }
            continue;
        }
        let Some(version) = row.version.and_then(|v| u32::try_from(v).ok()) else {
            return Err(StorageError::Migration(format!(
                "{HISTORY} holds a row without a version this build can read: {}",
                row.script
            )));
        };
        if !crate::flag(row.success) {
            return Err(StorageError::Migration(format!(
                "{} failed on an earlier start and left the schema half-migrated; restore the backup taken before the upgrade",
                row.script
            )));
        }
        match known.get(&version) {
            Some(migration) if row.checksum.as_deref() != Some(migration.checksum.as_str()) => {
                return Err(StorageError::Migration(format!(
                    "{} was changed after it was applied (checksum {:?} in the database, {} in the file)",
                    migration.script, row.checksum, migration.checksum
                )));
            }
            Some(_) => applied_versions.push(version),
            None if version > highest_known => future.push(version),
            None => {
                return Err(StorageError::Migration(format!(
                    "version {version} ({}) is applied but no longer exists among the migrations",
                    row.script
                )));
            }
        }
    }

    if let Some(&highest) = applied_versions.iter().max() {
        let skipped: Vec<u32> = migrations
            .iter()
            .map(|m| m.version)
            .filter(|v| *v < highest && !applied_versions.contains(v))
            .collect();
        if !skipped.is_empty() {
            return Err(StorageError::Migration(format!(
                "versions {skipped:?} are older than the applied V{highest} and were never applied (out of order)"
            )));
        }
    }
    if !future.is_empty() {
        tracing::warn!(?future, "the database was migrated by a newer Vectispire");
    }
    Ok(future)
}

/// Rust's history table, written once for both engines with the migrations' placeholders.
const CREATE_HISTORY: &str = "create table vectispire_schema_history (
    installed_rank int not null primary key,
    version int,
    description varchar(200) not null,
    kind varchar(20) not null,
    script varchar(1000) not null,
    checksum varchar(64),
    installed_by varchar(100) not null,
    installed_on ${ts} default ${now} not null,
    execution_time int not null,
    success ${bool} not null
)";

async fn create_history(db: &Database) -> Result<()> {
    let statements: Vec<String> = script::statements(CREATE_HISTORY, db.engine(), HISTORY)?
        .into_iter()
        .map(|statement| script::with_table_options(statement, db.engine()))
        .collect();
    on!(db, |pool, _engine| {
        for statement in &statements {
            sqlx::raw_sql(sqlx::AssertSqlSafe(&**statement))
                .execute(pool)
                .await?;
        }
        Ok(())
    })
}

async fn read_history(db: &Database) -> Result<Vec<Applied>> {
    on!(db, |pool, engine| {
        let sql = format!(
            "select installed_rank, version, kind, script, checksum, {} as success from vectispire_schema_history order by installed_rank",
            engine.flag("success")
        );
        Ok(sqlx::query_as::<_, Applied>(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?)
    })
}

/// A history row.
struct Row<'a> {
    rank: i32,
    version: Option<u32>,
    description: &'a str,
    kind: &'a str,
    script: &'a str,
    checksum: Option<&'a str>,
    installed_by: &'a str,
}

const RECORD: &str = "insert into vectispire_schema_history
    (installed_rank, version, description, kind, script, checksum, installed_by, execution_time, success)
    values (?, ?, ?, ?, ?, ?, ?, ?, ?)";

fn version_column(version: Option<u32>) -> Option<i32> {
    version.and_then(|v| i32::try_from(v).ok())
}

async fn record(db: &Database, row: &Row<'_>, elapsed: i32, success: bool) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(RECORD))
            .bind(row.rank)
            .bind(version_column(row.version))
            .bind(row.description)
            .bind(row.kind)
            .bind(row.script)
            .bind(row.checksum)
            .bind(row.installed_by)
            .bind(elapsed)
            .bind(success)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// One file's statements and its history row, in one transaction — which MySQL's DDL commits through
/// anyway, and which on PostgreSQL makes the migration and its row one fact.
/// Runs a script and records it applied, counting in `ran` the statements that succeeded — on MySQL,
/// those that took effect whatever happens next.
async fn run_script(
    db: &Database,
    statements: &[String],
    row: &Row<'_>,
    started: Instant,
    ran: &mut usize,
) -> std::result::Result<(), sqlx::Error> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        for statement in statements {
            // The text protocol: a `create procedure` cannot be prepared.
            sqlx::raw_sql(sqlx::AssertSqlSafe(&**statement))
                .execute(&mut *transaction)
                .await?;
            *ran += 1;
        }
        sqlx::query(&engine.sql(RECORD))
            .bind(row.rank)
            .bind(version_column(row.version))
            .bind(row.description)
            .bind(row.kind)
            .bind(row.script)
            .bind(row.checksum)
            .bind(row.installed_by)
            .bind(elapsed(started))
            .bind(true)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await
    })
}

// ---------------------------------------------------------------------- the conversion's steps

/// Opens the conversion on an empty target: creates Rust's history and records the import, **unfinished**,
/// before anything else is written — from here until [`finish_import`], a start refuses this database.
pub async fn begin_import(db: &Database, source: &str) -> Result<()> {
    refuse_foreign_schema(db).await?;
    create_history(db).await?;
    let installed_by = installed_by(db).await?;
    record(
        db,
        &Row {
            rank: 1,
            version: None,
            description: "converted from a Java database",
            kind: KIND_IMPORT,
            script: source,
            checksum: None,
            installed_by: &installed_by,
        },
        0,
        false,
    )
    .await
}

/// Runs the baseline on the target of a conversion.
pub async fn apply_baseline(db: &Database) -> Result<()> {
    let baseline: Vec<Migration> = migrations(db.engine())?
        .into_iter()
        .filter(|m| m.version == BASELINE)
        .collect();
    apply_pending(db, &baseline, Import::InProgress).await?;
    Ok(())
}

/// Records the baseline as reached without running it: the target was built by Java's own files up to
/// [`BASELINE_JAVA_VERSION`] — the schema the baseline reproduces, as `tests/database.rs` proves.
pub async fn record_baseline_reached(db: &Database, how: &str) -> Result<()> {
    let migrations = migrations(db.engine())?;
    let baseline = migrations
        .iter()
        .find(|m| m.version == BASELINE)
        .ok_or_else(|| StorageError::Migration("the baseline is missing".to_owned()))?;
    let applied = read_history(db).await?;
    let rank = applied.iter().map(|a| a.installed_rank).max().unwrap_or(0) + 1;
    let installed_by = installed_by(db).await?;
    let description = format!("{} ({how})", baseline.description);
    record(
        db,
        &Row {
            rank,
            version: Some(BASELINE),
            description: &description,
            kind: KIND_REACHED,
            script: baseline.script,
            checksum: Some(&baseline.checksum),
            installed_by: &installed_by,
        },
        0,
        true,
    )
    .await
}

/// Applies the Rust migrations after the baseline, during the conversion.
pub async fn apply_after_baseline(db: &Database) -> Result<Vec<u32>> {
    let migrations = migrations(db.engine())?;
    Ok(apply_pending(db, &migrations, Import::InProgress)
        .await?
        .applied)
}

/// What a start would check, before the import is marked finished: the history valid, nothing pending.
pub async fn check_current(db: &Database) -> Result<()> {
    let migrations = migrations(db.engine())?;
    let applied = read_history(db).await?;
    validate(&applied, &migrations, Import::InProgress)?;
    let highest_applied = applied
        .iter()
        .filter_map(|a| a.version.and_then(|v| u32::try_from(v).ok()))
        .max();
    let highest_known = migrations.iter().map(|m| m.version).max();
    if highest_applied != highest_known {
        return Err(StorageError::Migration(format!(
            "the target is at Rust schema version {highest_applied:?}, not {highest_known:?}"
        )));
    }
    Ok(())
}

/// The conversion's last write: the import is complete, and the database a Rust one.
pub async fn finish_import(db: &Database) -> Result<()> {
    on!(db, |pool, engine| {
        let finished = sqlx::query(&engine.sql(
            "update vectispire_schema_history set success = ? where kind = ? and success = ?",
        ))
        .bind(true)
        .bind(KIND_IMPORT)
        .bind(false)
        .execute(pool)
        .await?
        .rows_affected();
        if finished == 1 {
            Ok(())
        } else {
            Err(StorageError::Migration(format!(
                "{finished} unfinished import rows in {HISTORY}, where exactly one was expected"
            )))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_baseline_comes_first_on_each_engine() {
        for engine in [Engine::MySql, Engine::Postgres] {
            let all = migrations(engine).expect("well-formed");
            assert_eq!(all[0].version, BASELINE);
            assert_eq!(all[0].description, "baseline");
            assert!(all.windows(2).all(|w| w[0].version < w[1].version));
        }
    }

    /// A Java migration added to the tree and not to the baseline would leave a converted database and
    /// a fresh one with different schemas, and the conversion of a database at that version impossible.
    #[test]
    fn the_baseline_is_the_newest_java_version() {
        for engine in [Engine::MySql, Engine::Postgres] {
            assert_eq!(
                crate::java_schema::newest(engine).expect("embedded"),
                BASELINE_JAVA_VERSION,
                "a Java migration was added: regenerate schema/{}/V1__baseline.sql (VECTISPIRE_WRITE_BASELINE=1, \
                 tests/database.rs) and raise BASELINE_JAVA_VERSION",
                engine.vendor()
            );
        }
    }

    #[test]
    fn line_endings_do_not_change_the_checksum() {
        assert_eq!(checksum("a\nb\n"), checksum("a\r\nb"));
        assert_eq!(checksum("\u{FEFF}a\nb"), checksum("a\nb"));
        assert_ne!(checksum("a\nb"), checksum("ab"), "lines stay lines");
    }

    fn row(rank: i32, m: &Migration) -> Applied {
        Applied {
            installed_rank: rank,
            version: i32::try_from(m.version).ok(),
            kind: KIND_SQL.to_owned(),
            script: m.script.to_owned(),
            checksum: Some(m.checksum.clone()),
            success: 1,
        }
    }

    fn import(success: i64) -> Applied {
        Applied {
            installed_rank: 1,
            version: None,
            kind: KIND_IMPORT.to_owned(),
            script: "mysql V102".to_owned(),
            checksum: None,
            success,
        }
    }

    #[test]
    fn an_unfinished_import_stops_a_start_and_only_a_start() {
        let all = migrations(Engine::MySql).expect("well-formed");
        let history = vec![import(0), row(2, &all[0])];
        let refusal =
            validate(&history, &all, Import::MustBeFinished).expect_err("a start refuses it");
        assert!(refusal.to_string().contains("did not finish"), "{refusal}");
        assert!(validate(&history, &all, Import::InProgress).is_ok());
        assert!(validate(&[import(1), row(2, &all[0])], &all, Import::MustBeFinished).is_ok());
    }

    #[test]
    fn a_renumbered_version_moves_only_when_its_file_is_the_same() {
        let all = migrations(Engine::MySql).expect("well-formed");
        let twelve = all.iter().find(|m| m.version == 12).expect("V12");
        assert_eq!(twelve.script, "V12__four_eyes_acceptance.sql");
        let mut before = row(11, twelve);
        before.version = Some(10);
        before.script = "V10__four_eyes_acceptance.sql".to_owned();
        let moved = renumbering(std::slice::from_ref(&before), &all);
        assert_eq!(
            moved
                .iter()
                .map(|(rank, m)| (*rank, m.version))
                .collect::<Vec<_>>(),
            vec![(11, 12)]
        );
        // Another file under the old number, or the new number already recorded: nothing moves, and
        // `validate` says what is wrong.
        let mut changed = before.clone();
        changed.checksum = Some("0".repeat(64));
        assert!(renumbering(&[changed], &all).is_empty());
        assert!(renumbering(&[before.clone(), row(12, twelve)], &all).is_empty());
        // A history without the old number has nothing to move: V12 is simply pending.
        let eleven = all.iter().find(|m| m.version == 11).expect("V11");
        assert!(renumbering(&[row(11, eleven)], &all).is_empty());
    }

    #[test]
    fn a_changed_or_failed_version_is_refused() {
        let all = migrations(Engine::Postgres).expect("well-formed");
        let mut changed = row(1, &all[0]);
        changed.checksum = Some("0".repeat(64));
        assert!(validate(&[changed], &all, Import::MustBeFinished).is_err());
        let mut failed = row(1, &all[0]);
        failed.success = 0;
        assert!(validate(&[failed], &all, Import::MustBeFinished).is_err());
        let mut future = row(2, &all[0]);
        future.version = Some(9999);
        assert_eq!(
            validate(&[row(1, &all[0]), future], &all, Import::MustBeFinished).expect("ignored"),
            vec![9999]
        );
    }
}
