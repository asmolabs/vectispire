//! What both migrators share: a script's placeholders, how it is split into statements on each
//! engine, the lock a run holds, and the few catalogue questions a migrator asks.
//!
//! Java's Flyway files ([`crate::java_schema`]) and Rust's own ([`crate::migrate`]) are written in the
//! same dialect — `MigrationDialect`'s placeholders, MySQL's `DELIMITER`, PostgreSQL's dollar quotes —
//! so one reader serves both.

use crate::text;
use crate::{Database, Engine, Result, StorageError, on};
use std::collections::HashMap;

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

/// `MigrationDialect`'s placeholders, in Java's order, and `now` — Rust's migrations only: the current
/// instant in the type `ts` spells, at the session's time zone, which is UTC (see [`Database::connect`]).
pub(crate) fn placeholders(engine: Engine) -> HashMap<&'static str, &'static str> {
    let values: [(&str, &str); 9] = match engine {
        Engine::MySql => [
            ("ts", "datetime(6)"),
            ("id", "bigint auto_increment primary key"),
            ("bool", "bit(1)"),
            ("true", "b'1'"),
            ("false", "b'0'"),
            ("text", "longtext"),
            ("double", "double"),
            ("bytes", "longblob"),
            ("now", "current_timestamp(6)"),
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
            ("now", "current_timestamp"),
        ],
    };
    values.into_iter().collect()
}

/// `V40__agent_signed_sealing_key.sql` → `(40, "agent signed sealing key")`.
pub(crate) fn parse_name(script: &str) -> Option<(u32, String)> {
    let stem = script.strip_prefix('V')?.strip_suffix(".sql")?;
    let (version, description) = stem.split_once("__")?;
    Some((version.parse().ok()?, description.replace('_', " ")))
}

/// The statements of one migration file on `engine`, its placeholders replaced.
pub(crate) fn statements(sql: &str, engine: Engine, script: &str) -> Result<Vec<String>> {
    let sql = substitute(sql, &placeholders(engine))
        .map_err(|e| StorageError::Migration(format!("{script}: {e}")))?;
    Ok(split_statements(&sql, engine))
}

/// What every MySQL table of ours is: the baseline writes it on each `create table`.
const MYSQL_TABLE_OPTIONS: &str = "default charset=utf8mb4 collate=utf8mb4_0900_ai_ci";

/// **A table of Rust's migrations never takes the database's character set.** A `create table` in
/// `schema/common/` cannot write MySQL's options — the file runs on PostgreSQL too — and without them
/// MySQL gives the table the database's defaults: in a database created as `latin1`, five tables refused
/// what the eighty-four others kept, and under another collation a join between the two was an error.
/// Written here, on the statement, so that the next common migration cannot forget it; a statement that
/// states its own character set or collation is left as written. Rust's migrations only: Java's files
/// are replayed as Java ran them.
pub(crate) fn with_table_options(statement: String, engine: Engine) -> String {
    if engine != Engine::MySql {
        return statement;
    }
    let lowered = statement.to_ascii_lowercase();
    let creates = lowered.split_whitespace().take(2).eq(["create", "table"]);
    // After the last parenthesis: a column's own `collate` is not the table's. No parenthesis is
    // `create table … like …`, which takes its source's options and accepts none of its own.
    let Some(options) = lowered.rfind(')').map(|at| &lowered[at..]) else {
        return statement;
    };
    if !creates
        || ["charset", "character set", "collate"]
            .iter()
            .any(|stated| options.contains(stated))
    {
        return statement;
    }
    format!("{} {MYSQL_TABLE_OPTIONS}", statement.trim_end())
}

const LOCK_WAIT_SECONDS: i64 = 600;

/// The same lock as a PostgreSQL advisory key: the first eight bytes of the name's SHA-256.
fn advisory_key(name: &str) -> i64 {
    let digest = vectispire_kernel::digest::sha256(&[name.as_bytes()]);
    i64::from_be_bytes(digest[..8].try_into().unwrap_or_default())
}

/// Runs `body` while holding the named lock on a connection of its own, so two instances starting
/// together do not both migrate. Released on every path; a lost connection releases it anyway.
pub(crate) async fn locked<T>(
    db: &Database,
    name: &'static str,
    body: impl AsyncFnOnce() -> Result<T>,
) -> Result<T> {
    on!(db, |pool, engine| {
        let mut lock = pool.acquire().await?;
        let locked: bool = match engine {
            Engine::MySql => {
                let answer: Option<i64> = sqlx::query_scalar("select get_lock(?, ?)")
                    .bind(name)
                    .bind(LOCK_WAIT_SECONDS)
                    .fetch_one(&mut *lock)
                    .await?;
                answer == Some(1)
            }
            Engine::Postgres => {
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                    "set lock_timeout = '{LOCK_WAIT_SECONDS}s'"
                )))
                .execute(&mut *lock)
                .await?;
                sqlx::query(&engine.sql("select pg_advisory_lock(?)"))
                    .bind(advisory_key(name))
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
        let outcome = body().await;
        let released = match engine {
            Engine::MySql => {
                sqlx::query("select release_lock(?)")
                    .bind(name)
                    .execute(&mut *lock)
                    .await
            }
            Engine::Postgres => {
                sqlx::query(&engine.sql("select pg_advisory_unlock(?)"))
                    .bind(advisory_key(name))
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

/// The schema a connection works in: the database on MySQL, the search path's first schema on
/// PostgreSQL — where Flyway puts its table when it is given none.
pub(crate) const fn current_schema(engine: Engine) -> &'static str {
    match engine {
        Engine::MySql => "database()",
        Engine::Postgres => "current_schema()",
    }
}

pub(crate) async fn table_exists(db: &Database, table: &str) -> Result<bool> {
    on!(db, |pool, engine| {
        let sql = text!(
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

/// How many tables (and views) the connection's schema holds.
pub async fn count_tables(db: &Database) -> Result<i64> {
    on!(db, |pool, engine| {
        let sql = format!(
            "select count(*) from information_schema.tables where table_schema = {}",
            current_schema(engine)
        );
        Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(pool)
            .await?)
    })
}

/// Who Flyway would name: the connection's user, without MySQL's `@host`.
pub(crate) async fn installed_by(db: &Database) -> Result<String> {
    on!(db, |pool, engine| {
        let sql = match engine {
            Engine::MySql => "select substring_index(user(), '@', 1)",
            Engine::Postgres => "select cast(current_user as varchar)",
        };
        Ok(sqlx::query_scalar::<_, String>(sql).fetch_one(pool).await?)
    })
}

pub(crate) fn elapsed(started: std::time::Instant) -> i32 {
    i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX)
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
    fn a_mysql_table_is_created_in_our_character_set_whatever_the_database_has() {
        let options = "default charset=utf8mb4 collate=utf8mb4_0900_ai_ci";
        let made = |sql: &str, engine| with_table_options(sql.to_owned(), engine);
        assert_eq!(
            made("create table t (\n  a varchar(3)\n)", Engine::MySql),
            format!("create table t (\n  a varchar(3)\n) {options}")
        );
        // A column's collation is not the table's: the table still needs its own.
        assert_eq!(
            made(
                "CREATE TABLE t (a varchar(3) collate utf8mb4_bin)",
                Engine::MySql
            ),
            format!("CREATE TABLE t (a varchar(3) collate utf8mb4_bin) {options}")
        );
        for untouched in [
            "create table t (a int) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_0900_ai_ci",
            "create table t (a int) character set latin1",
            "create table t like u",
            "alter table t add column a varchar(3)",
            "create index i on t (a)",
        ] {
            assert_eq!(made(untouched, Engine::MySql), untouched);
        }
        assert_eq!(
            made("create table t (a varchar(3))", Engine::Postgres),
            "create table t (a varchar(3))"
        );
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
}
