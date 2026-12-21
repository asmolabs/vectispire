//! Java's schema: its Flyway migrations, frozen in `java-flyway/` (byte for byte Java 1.0's, see its
//! README), and Flyway's rules for them on MySQL and on PostgreSQL.
//!
//! **Why a Rust build still carries them.** A Rust installation never runs them — it starts from
//! [`crate::migrate`]'s baseline. But `vectispire migrate` reads a Java database at any version these files
//! cover: it must know whether that database is one Vectispire's own migrations built (Flyway's history,
//! version by version, checksum by checksum), and, for a version older than the baseline's, rebuild that
//! version on the target before copying into it and play the rest after ([`replay`]).
//!
//! **Flyway's behaviour is kept** where it decides what a Java database is: the history table is Flyway's
//! (`flyway_schema_history`, its columns, its CRC32 checksum), the locations are Spring's (`common`, then
//! the engine's), the placeholders `MigrationDialect`'s. [`flyway_migrate`] writes that history exactly as
//! Flyway 12.4.0 does — `tests/database.rs` compares it row by row with the real Flyway's — which is how the
//! tests build the Java databases they convert.
//!
//! **Where the engines differ, Flyway's behaviour on each is kept.** MySQL commits DDL as it goes, so a
//! failed migration is recorded as failed; PostgreSQL's DDL is transactional, so a failed migration rolls
//! back whole and leaves no row.

use crate::script::{self, elapsed, installed_by, table_exists};
use crate::text;
use crate::{Database, Engine, Result, StorageError, on};
use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;
use std::time::Instant;
use vectispire_kernel::instant::Instant as Moment;

/// Flyway's history table.
pub const HISTORY: &str = "flyway_schema_history";
const LOCK: &str = "vectispire-rust-migrations";

/// One versioned migration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub version: u32,
    pub description: String,
    pub script: &'static str,
    pub checksum: i32,
    sql: &'static str,
}

/// The migrations an engine runs — `common`, then its own directory — in version order. A version
/// present in both places is refused, as `MigrationLayoutTest` refuses it on the Java side.
pub fn migrations(engine: Engine) -> Result<Vec<Migration>> {
    let mut by_version: BTreeMap<u32, Migration> = BTreeMap::new();
    for &(location, script, sql) in script::JAVA_EMBEDDED
        .iter()
        .filter(|(location, ..)| *location == "common" || *location == engine.vendor())
    {
        let (version, description) = script::parse_name(script).ok_or_else(|| {
            StorageError::Migration(format!(
                "{location}/{script} is not named V<version>__<description>.sql"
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
                "version {version} is defined twice: {} and {script}",
                twin.script
            )));
        }
    }
    Ok(by_version.into_values().collect())
}

/// The newest Java version this build carries — the one Rust's baseline was generated from.
pub fn newest(engine: Engine) -> Result<u32> {
    migrations(engine)?
        .last()
        .map(|m| m.version)
        .ok_or_else(|| StorageError::Migration("no Java migration is embedded".to_owned()))
}

/// What a run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub applied: Vec<u32>,
    /// Versions in the database this build does not know — a newer control plane migrated it.
    pub future: Vec<u32>,
}

/// Flyway's `migrate` with Spring Boot's defaults, every version this build carries: validates the
/// history against the files and applies what is pending, writing Flyway's history, under a lock.
/// What the Java control plane does at its start — and how the tests build a Java database.
pub async fn flyway_migrate(db: &Database) -> Result<Report> {
    flyway_migrate_until(db, u32::MAX).await
}

/// [`flyway_migrate`], stopping after `last` — a Java database at an older version.
pub async fn flyway_migrate_until(db: &Database, last: u32) -> Result<Report> {
    let migrations: Vec<Migration> = migrations(db.engine())?
        .into_iter()
        .filter(|m| m.version <= last)
        .collect();
    script::locked(db, LOCK, async || migrate_locked(db, &migrations).await).await
}

#[derive(Debug, sqlx::FromRow)]
struct Applied {
    installed_rank: i32,
    version: Option<String>,
    script: String,
    checksum: Option<i32>,
    success: i64,
}

async fn migrate_locked(db: &Database, migrations: &[Migration]) -> Result<Report> {
    let engine = db.engine();
    if !table_exists(db, HISTORY).await? {
        // Flyway refuses a schema holding tables but no history unless told to baseline, which
        // Vectispire never is: those tables were made by something else.
        let other = script::count_tables(db).await?;
        if other > 0 {
            return Err(StorageError::Migration(format!(
                "the schema holds {other} tables but no {HISTORY}: it was not created by Vectispire's migrations"
            )));
        }
        create_history(db).await?;
    }

    let applied = read_history(db).await?;
    let future = validate(&applied, migrations, Future::Ignored)?;
    let highest_applied = highest(&applied);
    let installed_by = installed_by(db).await?;
    let mut rank = applied.iter().map(|a| a.installed_rank).max().unwrap_or(0);

    let mut report = Report {
        applied: Vec::new(),
        future,
    };
    for migration in migrations
        .iter()
        .filter(|m| highest_applied.is_none_or(|h| m.version > h))
    {
        let statements = script::statements(migration.sql, engine, migration.script)?;
        let started = Instant::now();
        rank += 1;
        let outcome = run_script(
            db,
            &statements,
            Some(&Record {
                rank,
                migration,
                installed_by: &installed_by,
                started,
            }),
        )
        .await;
        if let Err(error) = outcome {
            if engine == Engine::MySql {
                // MySQL's DDL committed as it went: the version is half applied. Recorded as
                // failed, as Flyway records it, so the next start refuses instead of re-running
                // statements that already took effect.
                record(db, rank, migration, &installed_by, elapsed(started), false).await?;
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
            "Java migration applied"
        );
        report.applied.push(migration.version);
    }
    Ok(report)
}

fn highest(applied: &[Applied]) -> Option<u32> {
    applied
        .iter()
        .filter_map(|a| a.version.as_deref()?.parse::<u32>().ok())
        .max()
}

/// What a version newer than every file means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Future {
    /// Flyway's default at a start: a newer control plane migrated the database; warned and ignored.
    Ignored,
    /// The conversion: this build cannot say what a newer version's tables hold, so it refuses.
    Refused,
}

/// Flyway's `validate` with Spring Boot's defaults.
fn validate(applied: &[Applied], migrations: &[Migration], future_is: Future) -> Result<Vec<u32>> {
    let known: HashMap<u32, &Migration> = migrations.iter().map(|m| (m.version, m)).collect();
    let highest_known = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    let mut future = Vec::new();
    let mut applied_versions = Vec::new();

    for row in applied {
        let Some(version) = row.version.as_deref() else {
            continue;
        };
        let version: u32 = version.parse().map_err(|_| {
            StorageError::Migration(format!(
                "{HISTORY} holds a version this build cannot read: {version:?}"
            ))
        })?;
        if !crate::flag(row.success) {
            return Err(StorageError::Migration(format!(
                "{} failed on an earlier start and left the schema half-migrated; repair it before starting again",
                row.script
            )));
        }
        match known.get(&version) {
            Some(migration) if row.checksum != Some(migration.checksum) => {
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
    if let (Some(newest), Future::Refused) = (future.iter().max(), future_is) {
        return Err(StorageError::Migration(format!(
            "the database is at Java V{newest}, newer than V{highest_known}, the newest this build carries: \
             convert it with a Vectispire build whose tree holds V{newest}'s Java migrations and a baseline \
             regenerated from them"
        )));
    }
    if !future.is_empty() {
        tracing::warn!(
            ?future,
            "the database was migrated by a newer control plane"
        );
    }
    Ok(future)
}

/// A Java database as the conversion reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The newest version applied.
    pub version: u32,
    /// When V68 — the reopenings' record — was applied; `None` before V68.
    pub reopenings_recorded_since: Option<Moment>,
}

/// The version a Java database is at, read from Flyway's history and held to stricter rules than a
/// start's: a failed row, a changed file, a version out of order, **a version newer than this build's** —
/// each refused, never guessed, since the conversion must know exactly what every table holds.
pub async fn installed(db: &Database) -> Result<Installed> {
    if !table_exists(db, HISTORY).await? {
        let reason = if table_exists(db, crate::migrate::HISTORY).await? {
            "it is already a Rust database"
        } else {
            "it is not a database the Java control plane migrated"
        };
        return Err(StorageError::Migration(format!(
            "the source holds no {HISTORY}: {reason}"
        )));
    }
    let migrations = migrations(db.engine())?;
    let applied = read_history(db).await?;
    validate(&applied, &migrations, Future::Refused).map_err(|refusal| {
        StorageError::Migration(format!("the source cannot be converted: {refusal}"))
    })?;
    let version = highest(&applied).ok_or_else(|| {
        StorageError::Migration(format!("the source's {HISTORY} holds no version"))
    })?;
    Ok(Installed {
        version,
        reopenings_recorded_since: installed_on(db, "68").await?,
    })
}

/// When a version was applied, from Flyway's history. The column holds no zone; the Java control plane
/// connects in UTC, and so does this one.
async fn installed_on(db: &Database, version: &str) -> Result<Option<Moment>> {
    let at: Vec<time::OffsetDateTime> = on!(db, |pool, engine| {
        let column = match engine {
            Engine::MySql => "installed_on",
            Engine::Postgres => "(installed_on at time zone 'UTC')",
        };
        let sql = text!(
            "select {column} from {HISTORY} where version = ? and {} = 1",
            engine.flag("success"),
            column,
            HISTORY
        );
        sqlx::query_scalar(&engine.sql(&sql))
            .bind(version)
            .fetch_all(pool)
            .await?
    });
    Ok(at.into_iter().map(Moment::from).min())
}

/// Plays Java's migrations `versions` on `db` without writing Flyway's history — the conversion's target,
/// which is a Rust database: Rust's history says what built it ([`crate::migrate`]). One transaction per
/// file; a failure stops the run, and the conversion leaves its target marked unfinished.
pub async fn replay(db: &Database, versions: RangeInclusive<u32>) -> Result<Vec<u32>> {
    let engine = db.engine();
    let mut applied = Vec::new();
    for migration in migrations(engine)?
        .iter()
        .filter(|m| versions.contains(&m.version))
    {
        let statements = script::statements(migration.sql, engine, migration.script)?;
        run_script(db, &statements, None).await.map_err(|error| {
            StorageError::Migration(format!("{} failed: {error}", migration.script))
        })?;
        applied.push(migration.version);
    }
    Ok(applied)
}

/// Flyway's own DDL for each engine, so the table is the one Flyway would have created.
async fn create_history(db: &Database) -> Result<()> {
    let statements: &[&str] = match db.engine() {
        Engine::MySql => &[
            "create table `flyway_schema_history` (
                `installed_rank` int not null,
                `version` varchar(50),
                `description` varchar(200) not null,
                `type` varchar(20) not null,
                `script` varchar(1000) not null,
                `checksum` int,
                `installed_by` varchar(100) not null,
                `installed_on` timestamp not null default current_timestamp,
                `execution_time` int not null,
                `success` bool not null,
                constraint `flyway_schema_history_pk` primary key (`installed_rank`)
            ) engine=InnoDB",
            "create index `flyway_schema_history_s_idx` on `flyway_schema_history` (`success`)",
        ],
        Engine::Postgres => &[
            "create table \"flyway_schema_history\" (
                \"installed_rank\" integer not null,
                \"version\" varchar(50),
                \"description\" varchar(200) not null,
                \"type\" varchar(20) not null,
                \"script\" varchar(1000) not null,
                \"checksum\" integer,
                \"installed_by\" varchar(100) not null,
                \"installed_on\" timestamp not null default now(),
                \"execution_time\" integer not null,
                \"success\" boolean not null
            )",
            "alter table \"flyway_schema_history\" add constraint \"flyway_schema_history_pk\" primary key (\"installed_rank\")",
            "create index \"flyway_schema_history_s_idx\" on \"flyway_schema_history\" (\"success\")",
        ],
    };
    on!(db, |pool, _engine| {
        for statement in statements {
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
            "select installed_rank, version, script, checksum, {} as success from flyway_schema_history order by installed_rank",
            engine.flag("success")
        );
        Ok(sqlx::query_as::<_, Applied>(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?)
    })
}

const RECORD: &str = "insert into flyway_schema_history
    (installed_rank, version, description, type, script, checksum, installed_by, execution_time, success)
    values (?, ?, ?, 'SQL', ?, ?, ?, ?, ?)";

async fn record(
    db: &Database,
    rank: i32,
    migration: &Migration,
    installed_by: &str,
    elapsed: i32,
    success: bool,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(RECORD))
            .bind(rank)
            .bind(migration.version.to_string())
            .bind(&migration.description)
            .bind(migration.script)
            .bind(migration.checksum)
            .bind(installed_by)
            .bind(elapsed)
            .bind(success)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// The history row a file's run writes in its own transaction.
struct Record<'a> {
    rank: i32,
    migration: &'a Migration,
    installed_by: &'a str,
    started: Instant,
}

/// Runs one file's statements, and records it when asked, in one transaction — which MySQL's DDL
/// commits through anyway, and which on PostgreSQL makes the migration and its history row one fact.
async fn run_script(
    db: &Database,
    statements: &[String],
    record: Option<&Record<'_>>,
) -> std::result::Result<(), sqlx::Error> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        for statement in statements {
            // The text protocol: a `create procedure` cannot be prepared.
            sqlx::raw_sql(sqlx::AssertSqlSafe(&**statement))
                .execute(&mut *transaction)
                .await?;
        }
        if let Some(record) = record {
            sqlx::query(&engine.sql(RECORD))
                .bind(record.rank)
                .bind(record.migration.version.to_string())
                .bind(&record.migration.description)
                .bind(record.migration.script)
                .bind(record.migration.checksum)
                .bind(record.installed_by)
                .bind(elapsed(record.started))
                .bind(true)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await
    })
}

/// Flyway's `ChecksumCalculator`: CRC32 over each line's UTF-8 bytes, line breaks excluded
/// (`\n`, `\r` and `\r\n` alike, as `BufferedReader.readLine` splits), a leading BOM dropped,
/// stored as a signed 32-bit integer. The lines are fed **without a separator** — Flyway's own
/// quirk, kept: "fixing" it would refuse every Java database.
#[must_use]
pub fn checksum(sql: &str) -> i32 {
    let mut crc = crc32fast::Hasher::new();
    let mut rest = sql.strip_prefix('\u{FEFF}').unwrap_or(sql);
    while !rest.is_empty() {
        let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
        crc.update(&rest.as_bytes()[..end]);
        rest = &rest[end..];
        rest = rest
            .strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix('\r'))
            .or_else(|| rest.strip_prefix('\n'))
            .unwrap_or(rest);
    }
    // The bits as Java's `(int) crc32.getValue()` keeps them.
    i32::from_ne_bytes(crc.finalize().to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_engine_reads_common_then_its_own() {
        for engine in [Engine::MySql, Engine::Postgres] {
            let all = migrations(engine).expect("well-formed");
            assert_eq!(all.len(), 104, "{engine:?}");
            assert!(all.windows(2).all(|w| w[0].version < w[1].version));
            assert_eq!(all[0].description, "baseline");
        }
    }

    /// The values the real Flyway 12.4.0 stored for these files on each engine (see
    /// `tests/database.rs`, which compares every row).
    #[test]
    fn checksums_are_flyways() {
        let of = |engine, v: u32| {
            migrations(engine)
                .expect("well-formed")
                .into_iter()
                .find(|m| m.version == v)
                .map(|m| m.checksum)
        };
        assert_eq!(of(Engine::MySql, 1), Some(-384_352_462));
        assert_eq!(of(Engine::MySql, 65), Some(-537_199_768));
        assert_eq!(of(Engine::Postgres, 1), Some(-1_420_267_481));
        assert_eq!(of(Engine::Postgres, 65), Some(-1_371_939_498));
        assert_eq!(
            of(Engine::MySql, 102),
            of(Engine::Postgres, 102),
            "a common migration is one file"
        );
    }

    /// **The frozen copy is Java 1.0's, file for file.** Every Java installation's history records these
    /// checksums: a file edited, added or removed under `java-flyway/` refuses those installations, and
    /// would be found on a customer's database. `CHECKSUMS` was written when the copy was taken.
    #[test]
    fn the_frozen_copy_is_unchanged() {
        let pinned: std::collections::BTreeSet<&str> = include_str!("../../java-flyway/CHECKSUMS")
            .lines()
            .collect();
        let embedded: std::collections::BTreeSet<String> = script::JAVA_EMBEDDED
            .iter()
            .map(|(location, name, sql)| format!("{location}/{name} {}", checksum(sql)))
            .collect();
        let added: Vec<&String> = embedded
            .iter()
            .filter(|line| !pinned.contains(line.as_str()))
            .collect();
        let missing: Vec<&&str> = pinned
            .iter()
            .filter(|line| !embedded.contains(**line))
            .collect();
        assert!(
            added.is_empty() && missing.is_empty(),
            "java-flyway/ differs from Java 1.0's — now {added:?}, pinned {missing:?}"
        );
        assert_eq!(pinned.len(), 154);
    }

    #[test]
    fn line_endings_do_not_change_the_checksum() {
        assert_eq!(checksum("a\nb\n"), checksum("a\r\nb"));
        assert_eq!(checksum("\u{FEFF}a\rb"), checksum("a\nb"));
        assert_eq!(
            checksum("a\nb"),
            checksum("ab"),
            "Flyway's quirk, reproduced"
        );
        assert_ne!(checksum("a\nb"), checksum("a\nc"));
    }

    fn history(all: &[Migration], count: usize) -> Vec<Applied> {
        all.iter()
            .take(count)
            .zip(1..)
            .map(|(m, rank)| Applied {
                installed_rank: rank,
                version: Some(m.version.to_string()),
                script: m.script.to_owned(),
                checksum: Some(m.checksum),
                success: 1,
            })
            .collect()
    }

    fn future_row() -> Applied {
        Applied {
            installed_rank: 9,
            version: Some("9999".into()),
            script: "V9999__x.sql".into(),
            checksum: Some(1),
            success: 1,
        }
    }

    #[test]
    fn validation_follows_flyways_defaults() {
        let all = migrations(Engine::MySql).expect("well-formed");
        assert_eq!(
            validate(&history(&all, 3), &all, Future::Ignored).expect("valid"),
            Vec::<u32>::new()
        );

        let mut changed = history(&all, 3);
        changed[1].checksum = Some(0);
        assert!(validate(&changed, &all, Future::Ignored).is_err());

        let mut failed = history(&all, 3);
        failed[2].success = 0;
        assert!(validate(&failed, &all, Future::Ignored).is_err());

        let mut gap = history(&all, 3);
        gap.remove(1);
        assert!(
            validate(&gap, &all, Future::Ignored).is_err(),
            "out of order is refused"
        );

        let mut future = history(&all, 3);
        future.push(future_row());
        assert_eq!(
            validate(&future, &all, Future::Ignored).expect("future is ignored"),
            vec![9999]
        );
    }

    /// The conversion cannot say what a newer Java version's tables hold.
    #[test]
    fn the_conversion_refuses_a_newer_version() {
        let all = migrations(Engine::MySql).expect("well-formed");
        let mut future = history(&all, 3);
        future.push(future_row());
        let refusal = validate(&future, &all, Future::Refused).expect_err("refused");
        assert!(
            refusal.to_string().contains("Java V9999, newer than V106"),
            "{refusal}"
        );
    }
}
