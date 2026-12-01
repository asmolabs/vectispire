//! Flyway's migrations, applied the way Flyway applies them, on MySQL and on PostgreSQL.
//!
//! **One schema, two control planes.** The Java control plane migrates with Flyway; this one must
//! open what Flyway migrated and leave behind what Flyway would accept, or the switch from one to
//! the other — and the upgrade drill — becomes a migration of its own. So the history table is
//! Flyway's (`flyway_schema_history`, its columns, its CRC32 checksum, its description), the
//! locations are Spring's (`common`, then the engine's), the placeholders are
//! `MigrationDialect`'s, and the rules are Flyway's defaults as Spring Boot configures them:
//! validate on migrate, no out-of-order, no baseline on a non-empty schema, a future version
//! ignored with a warning.
//!
//! **Where the engines differ, Flyway's behaviour on each is kept.** MySQL commits DDL as it goes,
//! so a failed migration is recorded as failed and the next start refuses; PostgreSQL's DDL is
//! transactional, so a failed migration rolls back whole and leaves no row.
//!
//! Checked against the real Flyway 12.4.0 on both engines (`tests/database.rs`): the history rows
//! written here equal Flyway's for the same files, and the schemas are identical.

use crate::{Database, Engine, Result, StorageError, on};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

const HISTORY: &str = "flyway_schema_history";
/// Held for the whole run, so two instances starting together do not both migrate. Flyway takes a
/// lock of its own: a Java and a Rust control plane must not *start* at the same moment on an
/// unmigrated database — the deployment starts one, then the other.
const LOCK: &str = "vectispire-rust-migrations";
/// The same lock as a PostgreSQL advisory key: the first eight bytes of the name's SHA-256.
fn advisory_key() -> i64 {
    let digest = vectispire_domain::digest::sha256(&[LOCK.as_bytes()]);
    i64::from_be_bytes(digest[..8].try_into().unwrap_or_default())
}
const LOCK_WAIT_SECONDS: i64 = 600;

/// `MigrationDialect`'s placeholders, in Java's order.
fn placeholders(engine: Engine) -> HashMap<&'static str, &'static str> {
    let values: [(&str, &str); 8] = match engine {
        Engine::MySql => [
            ("ts", "datetime(6)"),
            ("id", "bigint auto_increment primary key"),
            ("bool", "bit(1)"),
            ("true", "b'1'"),
            ("false", "b'0'"),
            ("text", "longtext"),
            ("double", "double"),
            ("bytes", "longblob"),
        ],
        Engine::Postgres => [
            ("ts", "timestamp with time zone"),
            ("id", "bigint generated always as identity primary key"),
            ("bool", "boolean"),
            ("true", "true"),
            ("false", "false"),
            ("text", "text"),
            ("double", "double precision"),
            ("bytes", "bytea"),
        ],
    };
    values.into_iter().collect()
}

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
    for &(location, script, sql) in EMBEDDED
        .iter()
        .filter(|(location, ..)| *location == "common" || *location == engine.vendor())
    {
        let (version, description) = parse_name(script).ok_or_else(|| {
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

/// What a run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub applied: Vec<u32>,
    /// Versions in the database this build does not know — a newer control plane migrated it.
    pub future: Vec<u32>,
}

/// Validates the history against the files and applies what is pending, under a lock held on a
/// connection of its own for the whole run.
pub async fn migrate(db: &Database) -> Result<Report> {
    let migrations = migrations(db.engine())?;
    on!(db, |pool, engine| {
        let mut lock = pool.acquire().await?;
        let locked: bool = match engine {
            Engine::MySql => {
                let answer: Option<i64> = sqlx::query_scalar("select get_lock(?, ?)")
                    .bind(LOCK)
                    .bind(LOCK_WAIT_SECONDS)
                    .fetch_one(&mut *lock)
                    .await?;
                answer == Some(1)
            }
            Engine::Postgres => {
                sqlx::raw_sql(&format!("set lock_timeout = '{LOCK_WAIT_SECONDS}s'"))
                    .execute(&mut *lock)
                    .await?;
                sqlx::query(&engine.sql("select pg_advisory_lock(?)"))
                    .bind(advisory_key())
                    .execute(&mut *lock)
                    .await?;
                true
            }
        };
        if !locked {
            return Err(StorageError::Migration(format!(
                "the migration lock was not obtained within {LOCK_WAIT_SECONDS}s"
            )));
        }
        let outcome = migrate_locked(db, &migrations).await;
        // Released on every path; a lost connection releases it anyway.
        let release = match engine {
            Engine::MySql => "select release_lock(?)",
            Engine::Postgres => "select pg_advisory_unlock(?)",
        };
        let released = match engine {
            Engine::MySql => {
                sqlx::query(&engine.sql(release))
                    .bind(LOCK)
                    .execute(&mut *lock)
                    .await
            }
            Engine::Postgres => {
                sqlx::query(&engine.sql(release))
                    .bind(advisory_key())
                    .execute(&mut *lock)
                    .await
            }
        };
        if let Err(error) = released {
            tracing::warn!(%error, "the migration lock could not be released; closing its connection releases it");
        }
        outcome
    })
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
        let other = count_tables(db).await?;
        if other > 0 {
            return Err(StorageError::Migration(format!(
                "the schema holds {other} tables but no {HISTORY}: it was not created by Vectispire's migrations"
            )));
        }
        create_history(db).await?;
    }

    let applied = read_history(db).await?;
    let future = validate(&applied, migrations)?;
    let highest_applied = applied
        .iter()
        .filter_map(|a| a.version.as_deref()?.parse::<u32>().ok())
        .max();
    let installed_by = installed_by(db).await?;
    let mut rank = applied.iter().map(|a| a.installed_rank).max().unwrap_or(0);

    let values = placeholders(engine);
    let mut report = Report {
        applied: Vec::new(),
        future,
    };
    for migration in migrations
        .iter()
        .filter(|m| highest_applied.is_none_or(|h| m.version > h))
    {
        let sql = substitute(migration.sql, &values)
            .map_err(|e| StorageError::Migration(format!("{}: {e}", migration.script)))?;
        let statements = split_statements(&sql, engine);
        let started = Instant::now();
        rank += 1;
        let outcome = run_script(db, &statements, migration, rank, &installed_by, started).await;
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
            "migration applied"
        );
        report.applied.push(migration.version);
    }
    Ok(report)
}

fn elapsed(started: Instant) -> i32 {
    i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX)
}

/// Flyway's `validate` with Spring Boot's defaults.
fn validate(applied: &[Applied], migrations: &[Migration]) -> Result<Vec<u32>> {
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
    if !future.is_empty() {
        tracing::warn!(
            ?future,
            "the database was migrated by a newer control plane"
        );
    }
    Ok(future)
}

/// The schema a connection works in: the database on MySQL, the search path's first schema on
/// PostgreSQL — where Flyway puts its table when it is given none.
fn current_schema(engine: Engine) -> &'static str {
    match engine {
        Engine::MySql => "database()",
        Engine::Postgres => "current_schema()",
    }
}

async fn table_exists(db: &Database, table: &str) -> Result<bool> {
    on!(db, |pool, engine| {
        let sql = format!(
            "select count(*) from information_schema.tables where table_schema = {} and table_name = ?",
            current_schema(engine)
        );
        let count: i64 = sqlx::query_scalar(&engine.sql(&sql))
            .bind(table)
            .fetch_one(pool)
            .await?;
        Ok(count > 0)
    })
}

async fn count_tables(db: &Database) -> Result<i64> {
    on!(db, |pool, engine| {
        let sql = format!(
            "select count(*) from information_schema.tables where table_schema = {}",
            current_schema(engine)
        );
        Ok(sqlx::query_scalar(&sql).fetch_one(pool).await?)
    })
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
            sqlx::raw_sql(statement).execute(pool).await?;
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
        Ok(sqlx::query_as::<_, Applied>(&sql).fetch_all(pool).await?)
    })
}

/// Who Flyway would name: the connection's user, without MySQL's `@host`.
async fn installed_by(db: &Database) -> Result<String> {
    on!(db, |pool, engine| {
        let sql = match engine {
            Engine::MySql => "select substring_index(user(), '@', 1)",
            Engine::Postgres => "select cast(current_user as varchar)",
        };
        Ok(sqlx::query_scalar::<_, String>(sql).fetch_one(pool).await?)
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

/// Runs one file's statements and records it, in one transaction — which MySQL's DDL commits
/// through anyway, and which on PostgreSQL makes the migration and its history row one fact.
async fn run_script(
    db: &Database,
    statements: &[String],
    migration: &Migration,
    rank: i32,
    installed_by: &str,
    started: Instant,
) -> std::result::Result<(), sqlx::Error> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        for statement in statements {
            // The text protocol: a `create procedure` cannot be prepared.
            sqlx::raw_sql(statement).execute(&mut *transaction).await?;
        }
        sqlx::query(&engine.sql(RECORD))
            .bind(rank)
            .bind(migration.version.to_string())
            .bind(&migration.description)
            .bind(migration.script)
            .bind(migration.checksum)
            .bind(installed_by)
            .bind(elapsed(started))
            .bind(true)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await
    })
}

/// `V40__agent_signed_sealing_key.sql` → `(40, "agent signed sealing key")`.
fn parse_name(script: &str) -> Option<(u32, String)> {
    let stem = script.strip_prefix('V')?.strip_suffix(".sql")?;
    let (version, description) = stem.split_once("__")?;
    Some((version.parse().ok()?, description.replace('_', " ")))
}

/// Flyway's `ChecksumCalculator`: CRC32 over each line's UTF-8 bytes, line breaks excluded
/// (`\n`, `\r` and `\r\n` alike, as `BufferedReader.readLine` splits), a leading BOM dropped,
/// stored as a signed 32-bit integer. The lines are fed **without a separator** — Flyway's own
/// quirk, kept: "fixing" it would refuse every installation.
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

/// Replaces `${name}` everywhere, comments included, as Flyway does. An unknown name is an error:
/// a placeholder left in the text would be a syntax error at best and a column of the wrong type
/// at worst.
fn substitute(sql: &str, values: &HashMap<&str, &str>) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(sql.len());
    let mut rest = sql;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find('}').ok_or("an unterminated placeholder")?;
        let name = &after[..end];
        out.push_str(
            values
                .get(name)
                .ok_or_else(|| format!("no value for the placeholder ${{{name}}}"))?,
        );
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Splits a script into statements on the current delimiter, outside quotes and comments, as each
/// engine's parser reads them. MySQL: `#` comments, backslash escapes in strings, and `DELIMITER x`
/// lines (V65's stored procedure). PostgreSQL: dollar-quoted bodies (`$$ … $$`, `$tag$ … $tag$`),
/// no backslash escape in a standard string, no `#` comment. Comments are dropped; a statement
/// made only of them is no statement.
fn split_statements(sql: &str, engine: Engine) -> Vec<String> {
    let mysql = engine == Engine::MySql;
    let chars: Vec<char> = sql.chars().collect();
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut delimiter = String::from(";");
    let mut i = 0;
    let starts_with = |at: usize, pattern: &str| {
        pattern
            .chars()
            .enumerate()
            .all(|(k, p)| chars.get(at + k) == Some(&p))
    };

    while i < chars.len() {
        let c = chars[i];

        if mysql
            && current.trim().is_empty()
            && at_line_start(&chars, i)
            && let Some((new_delimiter, next)) = delimiter_directive(&chars, i)
        {
            delimiter = new_delimiter;
            current.clear();
            i = next;
            continue;
        }

        // `-- ` (MySQL wants the space after it; PostgreSQL does not), `#` on MySQL, `/* … */`.
        let dash_comment = c == '-'
            && chars.get(i + 1) == Some(&'-')
            && (!mysql || chars.get(i + 2).is_none_or(|n| n.is_whitespace()));
        if dash_comment || (mysql && c == '#') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            current.push(' ');
            continue;
        }

        if !mysql
            && c == '$'
            && let Some(tag_end) = dollar_tag(&chars, i)
        {
            let tag: String = chars[i..=tag_end].iter().collect();
            let body_start = tag_end + 1;
            let close = (body_start..chars.len())
                .find(|&k| starts_with(k, &tag))
                .unwrap_or(chars.len());
            let end = (close + tag.chars().count()).min(chars.len());
            current.extend(&chars[i..end]);
            i = end;
            continue;
        }

        if matches!(c, '\'' | '"' | '`') {
            current.push(c);
            i += 1;
            while i < chars.len() {
                let q = chars[i];
                current.push(q);
                i += 1;
                if mysql && q == '\\' && c != '`' {
                    if let Some(&escaped) = chars.get(i) {
                        current.push(escaped);
                        i += 1;
                    }
                } else if q == c {
                    if chars.get(i) == Some(&c) {
                        current.push(c);
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        if starts_with(i, &delimiter) {
            push_statement(&mut statements, &mut current);
            i += delimiter.chars().count();
            continue;
        }

        current.push(c);
        i += 1;
    }
    push_statement(&mut statements, &mut current);
    statements
}

/// The end of a dollar-quote opening tag starting at `start` (`$$` or `$name$`), or `None` for a
/// `$1` parameter or a lone dollar.
fn dollar_tag(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start + 1;
    if chars.get(i).is_some_and(char::is_ascii_digit) {
        return None;
    }
    while let Some(&c) = chars.get(i) {
        if c == '$' {
            return Some(i);
        }
        if !(c.is_alphanumeric() || c == '_') {
            return None;
        }
        i += 1;
    }
    None
}

fn push_statement(statements: &mut Vec<String>, current: &mut String) {
    let statement = current.trim();
    if !statement.is_empty() {
        statements.push(statement.to_owned());
    }
    current.clear();
}

fn at_line_start(chars: &[char], i: usize) -> bool {
    chars[..i]
        .iter()
        .rev()
        .take_while(|c| **c != '\n')
        .all(|c| c.is_whitespace())
}

/// `DELIMITER <token>` up to the end of the line: the new delimiter and where the next line starts.
fn delimiter_directive(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut i = start;
    while i < chars.len() && chars[i] != '\n' && chars[i].is_whitespace() {
        i += 1;
    }
    let keyword: String = chars.get(i..i + 9)?.iter().collect();
    if !keyword.eq_ignore_ascii_case("delimiter") || !chars.get(i + 9)?.is_whitespace() {
        return None;
    }
    let end = chars[i..]
        .iter()
        .position(|c| *c == '\n')
        .map_or(chars.len(), |p| i + p);
    let token: String = chars[i + 9..end]
        .iter()
        .collect::<String>()
        .trim()
        .to_owned();
    (!token.is_empty()).then_some((token, (end + 1).min(chars.len())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_engine_reads_common_then_its_own() {
        for engine in [Engine::MySql, Engine::Postgres] {
            let all = migrations(engine).expect("well-formed");
            assert_eq!(all.len(), 100, "{engine:?}");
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

    #[test]
    fn mysql_delimiters_quotes_and_comments() {
        let sql = "-- a comment; not a statement\ncreate table t (a varchar(3) default ';');\n\
                   drop procedure if exists p;\nDELIMITER //\ncreate procedure p()\nbegin\n  select 1;\n  select 'it''s';\nend //\nDELIMITER ;\n\
                   call p(); /* trailing; comment */ # another; one\n";
        let statements = split_statements(sql, Engine::MySql);
        assert_eq!(statements.len(), 4, "{statements:#?}");
        assert_eq!(statements[0], "create table t (a varchar(3) default ';')");
        assert!(
            statements[2].starts_with("create procedure p()") && statements[2].ends_with("end")
        );
        assert_eq!(statements[3], "call p()");
    }

    #[test]
    fn postgres_dollar_quotes_and_backslashes() {
        let sql =
            "do $body$ begin perform 1; end $body$;\nselect 'a\\';\nselect $$x;y$$;\nselect $1;";
        let statements = split_statements(sql, Engine::Postgres);
        assert_eq!(
            statements,
            vec![
                "do $body$ begin perform 1; end $body$",
                "select 'a\\'",
                "select $$x;y$$",
                "select $1"
            ]
        );
    }

    #[test]
    fn placeholders_are_the_engines_and_unknown_ones_refused() {
        assert_eq!(
            substitute("a ${ts} default ${false}", &placeholders(Engine::MySql)).as_deref(),
            Ok("a datetime(6) default b'0'")
        );
        assert_eq!(
            substitute("a ${ts} default ${false}", &placeholders(Engine::Postgres)).as_deref(),
            Ok("a timestamp with time zone default false")
        );
        assert!(substitute("${nope}", &placeholders(Engine::MySql)).is_err());
    }

    #[test]
    fn validation_follows_flyways_defaults() {
        let all = migrations(Engine::MySql).expect("well-formed");
        let row = |rank: i32, m: &Migration| Applied {
            installed_rank: rank,
            version: Some(m.version.to_string()),
            script: m.script.to_owned(),
            checksum: Some(m.checksum),
            success: 1,
        };
        let history = || -> Vec<Applied> {
            all.iter()
                .take(3)
                .zip(1..)
                .map(|(m, rank)| row(rank, m))
                .collect()
        };
        assert_eq!(
            validate(&history(), &all).expect("valid"),
            Vec::<u32>::new()
        );

        let mut changed = history();
        changed[1].checksum = Some(0);
        assert!(validate(&changed, &all).is_err());

        let mut failed = history();
        failed[2].success = 0;
        assert!(validate(&failed, &all).is_err());

        let mut gap = history();
        gap.remove(1);
        assert!(validate(&gap, &all).is_err(), "out of order is refused");

        let mut future = history();
        future.push(Applied {
            installed_rank: 9,
            version: Some("9999".into()),
            script: "V9999__x.sql".into(),
            checksum: Some(1),
            success: 1,
        });
        assert_eq!(
            validate(&future, &all).expect("future is ignored"),
            vec![9999]
        );
    }
}
