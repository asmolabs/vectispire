//! The only crate that speaks SQL.
//!
//! Every query of the control plane is a typed function here; nothing else in the workspace
//! depends on `sqlx`, so a handler writing SQL does not compile — the rule Java held with
//! ArchUnit. Every value is a bound parameter: there is no function taking a query string
//! (`fixtures`, compiled for the test suites only, is the one exception, and says so).
//!
//! **Two engines, one source.** MySQL and PostgreSQL run the same functions: a query is written
//! once, with `?` and backticks, and [`Engine::sql`] spells it for the engine; rows are read
//! through `#[derive(FromRow)]` structs, generic over both. Where the engines really differ — an
//! upsert, a lock, the id of an inserted row, how a script is split — the difference is written
//! out, once per engine, next to the reason. The schema is Rust's own ([`migrate`]), which begins with
//! the schema Java's migrations build; a Java database is converted into it ([`java_import`]), never
//! opened in place.

#![warn(unreachable_pub)]

pub mod account_requests;
pub mod accounts;
pub mod agent_activity;
pub mod agent_admin;
pub mod agents;
pub mod api_inventory;
pub mod api_key_admin;
pub mod api_keys;
pub mod attack_paths;
pub mod attestation;
pub mod audit;
pub mod audit_anchor;
pub mod audit_dossier;
pub mod backlog;
pub mod blast_radius;
pub mod checklist_facts;
pub mod checklist_suggestions;
pub mod checklists;
pub mod compliance;
pub mod compliance_history;
pub mod component_search;
pub mod credentials;
pub mod duplicates;
pub mod erasure;
pub(crate) mod eviction;
pub mod exceptions;
pub mod exports;
#[cfg(feature = "db-tests")]
pub mod fixtures;
pub mod forge_reviews;
pub mod forges;
pub mod gate;
pub mod gate_register;
pub mod grants;
pub mod imports;
pub mod integrations;
pub mod inventory;
pub mod issue_tickets;
pub mod issues;
pub mod java_import;
pub mod java_schema;
pub mod licenses;
pub mod login_attempts;
pub mod metrics;
pub mod mfa;
pub mod migrate;
pub(crate) mod narrowing;
pub mod notifications;
pub mod orphans;
pub mod outbox;
pub mod owasp;
pub mod plugins;
pub mod posture;
pub mod project_export;
pub mod projects;
pub mod queue;
pub mod rate_windows;
pub mod reactions;
pub mod report_plugins;
pub mod report_runs;
pub mod repository_identities;
pub mod results;
pub mod retention;
pub mod rule_sets;
pub mod sarif_sources;
pub mod sbom_diff;
pub mod scan_coverage;
pub mod scan_evidence;
pub mod scans;
pub mod scheduler;
#[cfg(feature = "db-tests")]
pub mod schema_dump;
pub mod scim;
pub mod scorecard;
pub(crate) mod script;
pub mod sealed_values;
pub mod sessions;
pub mod settings;
pub mod settings_admin;
pub mod siem;
pub mod sign_on;
pub mod signing;
pub mod sla_breaches;
pub mod solutions;
pub mod target_admin;
pub mod targets;
pub mod tasks;
pub mod teams;
pub mod threat_feeds;
pub mod threat_intel;
pub mod tickets;
pub mod tracker_token;
pub mod triage;
pub mod triage_history;
pub mod triage_rules;
pub mod users;
pub mod visibility;

use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use std::borrow::Cow;
use std::str::FromStr as _;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database: {0}")]
    Database(sqlx::Error),
    /// The database is there and answered nothing in time — no connection free, or a statement cut by its
    /// timeout. Not a defect of the request: the server answers 503 and asks to come back.
    #[error("database busy: {0}")]
    Busy(Busy),
    #[error("migration: {0}")]
    Migration(String),
    /// A row the schema says cannot be there — an unknown role, a malformed id. Reported, never
    /// coerced: a coerced role is an authorization decision nobody made.
    #[error("corrupt row: {0}")]
    Corrupt(String),
    #[error("unsupported database URL: {0}")]
    UnsupportedUrl(String),
}

/// Why the database could not serve a request in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Busy {
    /// Every connection of the pool was in use for the whole acquire timeout — **or the server refused new
    /// ones**: PostgreSQL's `too many clients` (53300), its `max_connections` reached by every client
    /// together, is retried by sqlx in silence until the same timeout and reported as this. A pool that is
    /// not full yet still ends here, so look at the server's count before resizing the pool.
    #[error("no connection was free within the pool's acquire timeout")]
    PoolExhausted,
    /// The statement ran past the session's statement timeout ([`PoolSettings::statement_timeout`]).
    #[error("a statement ran past its timeout")]
    StatementTimedOut,
}

impl From<sqlx::Error> for StorageError {
    fn from(error: sqlx::Error) -> Self {
        // PostgreSQL's `query_canceled` (what `statement_timeout` raises); MySQL's ER_QUERY_TIMEOUT (3024,
        // `max_execution_time`).
        const POSTGRES_CANCELED: &str = "57014";
        const MYSQL_QUERY_TIMEOUT: u16 = 3024;
        if matches!(error, sqlx::Error::PoolTimedOut) {
            return Self::Busy(Busy::PoolExhausted);
        }
        let timed_out = error.as_database_error().is_some_and(|database| {
            database
                .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .map_or_else(
                    || {
                        database
                            .code()
                            .is_some_and(|code| code == POSTGRES_CANCELED)
                    },
                    |mysql| mysql.number() == MYSQL_QUERY_TIMEOUT,
                )
        });
        if timed_out {
            return Self::Busy(Busy::StatementTimedOut);
        }
        Self::Database(error)
    }
}

pub type Result<T, E = StorageError> = std::result::Result<T, E>;

/// How the serving pool is sized and bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolSettings {
    pub max_connections: u32,
    /// How long a query waits for a free connection before [`Busy::PoolExhausted`].
    pub acquire_timeout: Duration,
    /// The longest a statement may run, set on each connection as it opens: PostgreSQL's
    /// `statement_timeout` (every statement), MySQL's `max_execution_time` (**read-only `select`s only** —
    /// MySQL has no such bound on a write; `innodb_lock_wait_timeout` bounds its waits). `None`: none, as a
    /// migration's connection has — a schema change must never be cut half-way.
    pub statement_timeout: Option<Duration>,
}

impl PoolSettings {
    /// The default acquire wait.
    pub const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);

    /// `max_connections`, the default acquire wait, no statement timeout.
    #[must_use]
    pub const fn unbounded(max_connections: u32) -> Self {
        Self {
            max_connections,
            acquire_timeout: Self::ACQUIRE_TIMEOUT,
            statement_timeout: None,
        }
    }
}

/// The serving pool's connections at one moment ([`Database::pool_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolState {
    /// Open, in use or idle.
    pub open: u32,
    /// Open and free.
    pub idle: u32,
    /// The most it opens.
    pub max: u32,
}

/// The engine a database runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    MySql,
    Postgres,
}

impl Engine {
    /// The name Flyway's `{vendor}` resolves to — the migrations' directory.
    #[must_use]
    pub const fn vendor(self) -> &'static str {
        match self {
            Self::MySql => "mysql",
            Self::Postgres => "postgresql",
        }
    }

    /// A query written for MySQL — `?` placeholders, backtick-quoted identifiers — spelled for
    /// this engine: `$1, $2…` and double quotes on PostgreSQL. String literals are left alone.
    ///
    /// Expects SQL without `--` or `/*` comments: comments outside literals are not scanned.
    #[must_use]
    pub fn sql(self, text: &str) -> Sql<'_> {
        debug_assert!(
            !has_sql_comment(text),
            "Engine::sql expects comment-free SQL (found `--` or `/*`)"
        );
        if self == Self::MySql || !text.contains(['?', '`']) {
            return Sql(Cow::Borrowed(text));
        }
        let mut out = String::with_capacity(text.len() + 8);
        let (mut parameter, mut in_literal) = (0, false);
        for c in text.chars() {
            match c {
                '\'' => {
                    in_literal = !in_literal;
                    out.push(c);
                }
                '?' if !in_literal => {
                    parameter += 1;
                    out.push('$');
                    out.push_str(&parameter.to_string());
                }
                '`' if !in_literal => out.push('"'),
                other => out.push(other),
            }
        }
        Sql(Cow::Owned(out))
    }

    /// An integer expression as a 64-bit integer on either engine: the drivers decode strictly, and
    /// `max(int)` or `coalesce(int, 0)` come back as different widths on each.
    #[must_use]
    pub fn as_bigint(self, expression: &str) -> String {
        match self {
            Self::MySql => format!("cast({expression} as signed)"),
            Self::Postgres => format!("cast({expression} as bigint)"),
        }
    }

    /// A boolean column read as an integer, 0 or 1, on either engine: MySQL's `bit(1)` and
    /// `tinyint(1)` decode differently depending on the protocol, PostgreSQL's `boolean` does not
    /// compare to an integer at all. Decoded as `i64` and converted by [`flag`].
    #[must_use]
    pub fn flag(self, column: &str) -> String {
        match self {
            Self::MySql => format!("({column} <> 0)"),
            Self::Postgres => format!("({column})::int::int8"),
        }
    }
}

/// A statement as [`Engine::sql`] spelled it for one engine — the only text, besides a `&'static str`
/// literal, that sqlx is handed here.
///
/// sqlx 0.9 refuses a query string that is not a literal unless it is wrapped in `AssertSqlSafe`, a
/// reminder to audit it for injection. This crate's rule is that a statement is built from compile-time
/// text and the engine's spellings ([`Engine::as_bigint`], [`Engine::flag`]), every value bound; going
/// through [`Engine::sql`] is that audit, made once, here, rather than an `AssertSqlSafe` at each of some
/// eight hundred calls, where it would stop being read. A `String` built some other way still does not
/// compile as a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sql<'a>(Cow<'a, str>);

impl Sql<'_> {
    /// The statement, owning its text.
    #[must_use]
    pub fn into_owned(self) -> Sql<'static> {
        Sql(Cow::Owned(self.0.into_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for Sql<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Sql<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// By reference only, as every call site already wrote it (`sqlx::query(&engine.sql(…))`): an owned form beside it
/// would have clippy ask each of them to drop the `&`. sqlx copies the text either way.
impl sqlx::SqlSafeStr for &Sql<'_> {
    fn into_sql_str(self) -> sqlx::SqlStr {
        sqlx::AssertSqlSafe(self.0.as_ref()).into_sql_str()
    }
}

/// A pool on one of the two engines.
#[derive(Debug, Clone)]
pub enum Pool {
    MySql(MySqlPool),
    Postgres(PgPool),
}

/// Runs the same code on whichever pool the database holds: `on!(db, |pool, engine| …)`. The body
/// is type-checked once per engine, so a query that one driver cannot bind fails the build.
macro_rules! on {
    ($db:expr, |$pool:ident, $engine:ident| $body:expr) => {
        match $db.pool() {
            $crate::Pool::MySql($pool) => {
                let $engine = $crate::Engine::MySql;
                $body
            }
            $crate::Pool::Postgres($pool) => {
                let $engine = $crate::Engine::Postgres;
                $body
            }
        }
    };
}
pub(crate) use on;

/// The caller's open transaction, on either engine. Built with `.into()` from a
/// `&mut sqlx::Transaction` — inside `on!`, the same expression on both arms.
#[derive(Debug)]
pub enum InTransaction<'t, 'c> {
    MySql(&'t mut sqlx::Transaction<'c, sqlx::MySql>),
    Postgres(&'t mut sqlx::Transaction<'c, sqlx::Postgres>),
}

impl<'t, 'c> From<&'t mut sqlx::Transaction<'c, sqlx::MySql>> for InTransaction<'t, 'c> {
    fn from(transaction: &'t mut sqlx::Transaction<'c, sqlx::MySql>) -> Self {
        Self::MySql(transaction)
    }
}

impl<'t, 'c> From<&'t mut sqlx::Transaction<'c, sqlx::Postgres>> for InTransaction<'t, 'c> {
    fn from(transaction: &'t mut sqlx::Transaction<'c, sqlx::Postgres>) -> Self {
        Self::Postgres(transaction)
    }
}

/// `on!` for a transaction: the body runs on its connection, type-checked once per engine.
macro_rules! within {
    ($tx:expr, |$conn:ident, $engine:ident| $body:expr) => {
        match $tx {
            $crate::InTransaction::MySql(transaction) => {
                let $conn: &mut sqlx::MySqlConnection = &mut ***transaction;
                let $engine = $crate::Engine::MySql;
                $body
            }
            $crate::InTransaction::Postgres(transaction) => {
                let $conn: &mut sqlx::PgConnection = &mut ***transaction;
                let $engine = $crate::Engine::Postgres;
                $body
            }
        }
    };
}

pub(crate) use within;

/// Whether `text` contains a `--` or `/*` SQL comment outside `'…'` string literals.
///
/// Compiled in every profile, though only `Engine::sql`'s `debug_assert!` calls it: that macro is
/// `if cfg!(debug_assertions)`, so its condition is still type-checked in release, and a function
/// gated on `debug_assertions` broke every release build — the images, the restore and the upgrade drill.
fn has_sql_comment(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut in_literal = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            in_literal = !in_literal;
        } else if !in_literal
            && i + 1 < bytes.len()
            && ((bytes[i] == b'-' && bytes[i + 1] == b'-')
                || (bytes[i] == b'/' && bytes[i + 1] == b'*'))
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Comma-separated `?` placeholders (`count` of them) for `in (…)` and multi-row `values (…)` clauses.
pub(crate) fn marks(count: usize) -> String {
    if count == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(count * 3 - 2);
    for i in 0..count {
        if i > 0 {
            out.push_str(", ");
        }
        out.push('?');
    }
    out
}

/// Inserts one row and returns its generated `id`: `done.last_insert_id()` from MySQL's OK packet
/// (no extra `SELECT last_insert_id()` round-trip) and `INSERT … RETURNING id` on PostgreSQL.
///
/// Accepts `&Database` (`insert_returning_id!(db, SQL, |q| q.bind(…))`) or `&mut InTransaction`
/// (`insert_returning_id!(in tx, SQL, |q| q.bind(…))`). Evaluates to `crate::Result<i64>`.
macro_rules! insert_returning_id {
    (in $tx:expr, $sql:expr, |$q:ident| $binds:expr) => {{
        match $tx {
            $crate::InTransaction::MySql(transaction) => {
                let $q = sqlx::query($sql);
                $binds
                    .execute(&mut ***transaction)
                    .await
                    .map_err($crate::StorageError::from)
                    .and_then(|done| {
                        i64::try_from(done.last_insert_id()).map_err(|_| {
                            $crate::StorageError::Corrupt("inserted id past i64".to_owned())
                        })
                    })
            }
            $crate::InTransaction::Postgres(transaction) => {
                let text = format!("{} returning id", $crate::Engine::Postgres.sql($sql));
                let $q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(text));
                $binds
                    .fetch_one(&mut ***transaction)
                    .await
                    .map_err($crate::StorageError::from)
            }
        }
    }};
    ($db:expr, $sql:expr, |$q:ident| $binds:expr) => {{
        match $db.pool() {
            $crate::Pool::MySql(pool) => {
                let $q = sqlx::query($sql);
                $binds
                    .execute(pool)
                    .await
                    .map_err($crate::StorageError::from)
                    .and_then(|done| {
                        i64::try_from(done.last_insert_id()).map_err(|_| {
                            $crate::StorageError::Corrupt("inserted id past i64".to_owned())
                        })
                    })
            }
            $crate::Pool::Postgres(pool) => {
                let text = format!("{} returning id", $crate::Engine::Postgres.sql($sql));
                let $q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(text));
                $binds
                    .fetch_one(pool)
                    .await
                    .map_err($crate::StorageError::from)
            }
        }
    }};
}
pub(crate) use insert_returning_id;

/// The connection pool, and the repositories built on it.
#[derive(Debug, Clone)]
pub struct Database {
    pool: Pool,
}

impl Database {
    /// Connects to `mysql://…` or `postgres://…` (also `postgresql://…`), with no statement timeout — what
    /// the migrations, the Java conversion and the test suites use. The serving pool is [`Self::connect_with`].
    ///
    /// The session time zone is UTC on both: MySQL's `datetime(6)` holds no zone and the Java side
    /// writes UTC, so a server configured for local time must not shift what is read.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self> {
        Self::connect_with(url, PoolSettings::unbounded(max_connections)).await
    }

    /// [`Self::connect`] with the pool's acquire wait and each connection's statement timeout as `settings`
    /// say.
    pub async fn connect_with(url: &str, settings: PoolSettings) -> Result<Self> {
        let timeout_ms = settings.statement_timeout.map(|timeout| {
            u64::try_from(timeout.as_millis())
                .unwrap_or(u64::MAX)
                .max(1)
        });
        let pool = if url.starts_with("mysql://") {
            // The connection's collation pinned to the one sqlx 0.8 chose for utf8mb4: 0.9 sends a bare
            // `set names utf8mb4` and leaves it to the server's default (`utf8mb4_0900_ai_ci` on MySQL 8 and
            // 9), which would change how a literal compares with a literal — silently, with a driver upgrade.
            let options = MySqlConnectOptions::from_str(url)?
                .timezone(Some("+00:00".to_owned()))
                .collation("utf8mb4_unicode_ci");
            let mut pool = MySqlPoolOptions::new()
                .max_connections(settings.max_connections)
                .acquire_timeout(settings.acquire_timeout);
            if let Some(ms) = timeout_ms {
                pool = pool.after_connect(move |connection, _| {
                    Box::pin(async move {
                        sqlx::query("set session max_execution_time = ?")
                            .bind(ms)
                            .execute(connection)
                            .await
                            .map(drop)
                    })
                });
            }
            Pool::MySql(pool.connect_with(options).await?)
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            let mut options = PgConnectOptions::from_str(url)?.options([("TimeZone", "UTC")]);
            if let Some(ms) = timeout_ms {
                options = options.options([("statement_timeout", ms.to_string())]);
            }
            Pool::Postgres(
                PgPoolOptions::new()
                    .max_connections(settings.max_connections)
                    .acquire_timeout(settings.acquire_timeout)
                    .connect_with(options)
                    .await?,
            )
        } else {
            // The scheme only: the rest of the URL may hold a password.
            return Err(StorageError::UnsupportedUrl(
                url.split("://").next().unwrap_or_default().to_owned(),
            ));
        };
        Ok(Self { pool })
    }

    #[must_use]
    pub const fn pool(&self) -> &Pool {
        &self.pool
    }

    #[must_use]
    pub const fn engine(&self) -> Engine {
        match self.pool {
            Pool::MySql(_) => Engine::MySql,
            Pool::Postgres(_) => Engine::Postgres,
        }
    }

    /// The pool's connections now — what the metrics endpoint reports. Read from the pool itself, no statement: it
    /// answers when every connection is taken, which is when it is wanted.
    #[must_use]
    pub fn pool_state(&self) -> PoolState {
        let (open, idle, max) = match &self.pool {
            Pool::MySql(pool) => (
                pool.size(),
                pool.num_idle(),
                pool.options().get_max_connections(),
            ),
            Pool::Postgres(pool) => (
                pool.size(),
                pool.num_idle(),
                pool.options().get_max_connections(),
            ),
        };
        PoolState {
            open,
            idle: u32::try_from(idle).unwrap_or(u32::MAX),
            max,
        }
    }

    /// Whether the database answers — the readiness probe.
    pub async fn ping(&self) -> Result<()> {
        on!(self, |pool, _engine| sqlx::query("select 1")
            .execute(pool)
            .await
            .map(drop))?;
        Ok(())
    }
}

/// See [`Engine::flag`].
pub(crate) const fn flag(value: i64) -> bool {
    value != 0
}

/// Whether a failure is a lock wait or a deadlock — worth retrying — on either engine.
pub(crate) fn is_lock_failure(error: &sqlx::Error) -> bool {
    const MYSQL_LOCK_WAIT_TIMEOUT: u16 = 1205;
    const MYSQL_DEADLOCK: u16 = 1213;
    let Some(database) = error.as_database_error() else {
        return false;
    };
    if let Some(mysql) = database.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>() {
        return matches!(mysql.number(), MYSQL_LOCK_WAIT_TIMEOUT | MYSQL_DEADLOCK);
    }
    // PostgreSQL: deadlock_detected, lock_not_available, serialization_failure.
    database
        .code()
        .is_some_and(|code| matches!(code.as_ref(), "40P01" | "55P03" | "40001"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_text_is_spelled_for_postgres() {
        let text = "select `key`, value from t where a = ? and b = '?`' and c = ?";
        assert_eq!(Engine::MySql.sql(text).as_str(), text);
        assert_eq!(
            Engine::Postgres.sql(text).as_str(),
            "select \"key\", value from t where a = $1 and b = '?`' and c = $2"
        );
    }

    #[test]
    fn marks_joins_question_marks() {
        assert_eq!(marks(0), "");
        assert_eq!(marks(1), "?");
        assert_eq!(marks(3), "?, ?, ?");
    }

    #[test]
    fn detects_sql_comments_outside_string_literals_only() {
        assert!(!has_sql_comment(
            "update t set ca_pem = '-----BEGIN CERTIFICATE-----' where id = ?"
        ));
        assert!(!has_sql_comment("select '/*' from t where a = ?"));
        assert!(has_sql_comment("select 1 -- comment\nfrom t"));
        assert!(has_sql_comment("select /* comment */ 1"));
    }
}
