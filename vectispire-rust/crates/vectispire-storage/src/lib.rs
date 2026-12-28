//! The only crate that speaks SQL.
//!
//! Every query of the control plane is a typed function here; nothing else in the workspace
//! depends on `sqlx`, so a handler writing SQL does not compile — the rule Java held with
//! ArchUnit. Every value is a bound parameter, and the type of a statement's text holds it ([`text`]): a
//! `&'static str` or fragments of them, never a `String` — there is no function taking a query string
//! (`fixtures`, compiled for the test suites only, is the one exception, and says so).
//!
//! **Two engines, one source.** MySQL and PostgreSQL run the same functions: a query is written
//! once, with `?` and backticks, and [`Engine::sql`] spells it for the engine; rows are read
//! through `#[derive(FromRow)]` structs, generic over both. Where the engines really differ — an
//! upsert, a lock, the id of an inserted row, how a script is split — the difference is written
//! out, once per engine, next to the reason. The schema is Rust's own ([`migrate`]), which begins with
//! the schema Java's migrations build; a Java database is converted into it ([`java_import`]), never
//! opened in place.

pub mod assessment;
pub mod delivery;
pub(crate) mod eviction;
pub mod findings;
#[cfg(feature = "db-tests")]
pub mod fixtures;
pub mod migration;
pub(crate) mod narrowing;
pub mod platform;
pub mod text;

#[cfg(feature = "db-tests")]
pub use migration::schema_dump;
pub(crate) use migration::script;
pub use migration::{java_import, java_schema, migrate};
pub(crate) use text::text;
pub use text::{Fragment, Sql, SqlText, Statement};
pub use {assessment::*, delivery::*, findings::*, platform::*};

use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use std::str::FromStr as _;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// The driver's own failure, and the statement it came from ([`Failure::operation`]).
    #[error("database, {0}")]
    Database(Failure),
    /// The database is there and answered nothing in time — no connection free, or a statement cut by its
    /// timeout. Not a defect of the request: the server answers 503 and asks to come back. The operation says
    /// which statement waited: the one to look at before the pool is resized or the timeout raised.
    #[error("database busy, at {1}: {0}")]
    Busy(Busy, Operation),
    #[error("migration: {0}")]
    Migration(String),
    /// A row the schema says cannot be there — an unknown role, a malformed id. Reported, never
    /// coerced: a coerced role is an authorization decision nobody made.
    #[error("corrupt row: {0}")]
    Corrupt(String),
    #[error("unsupported database URL: {0}")]
    UnsupportedUrl(String),
}

impl StorageError {
    /// The statement that failed, when the failure is the database's.
    #[must_use]
    pub const fn operation(&self) -> Option<Operation> {
        match self {
            Self::Database(failure) => Some(failure.operation),
            Self::Busy(_, operation) => Some(*operation),
            Self::Migration(_) | Self::Corrupt(_) | Self::UnsupportedUrl(_) => None,
        }
    }
}

/// Which statement failed: the place in this crate where its error left the driver.
///
/// Nobody names it — a name written at each of some nine hundred statements is one a copied statement keeps
/// from its original, and the log then points at the wrong query with full confidence. The compiler knows where
/// the error was converted (`#[track_caller]` on the conversions from `sqlx::Error`), so the operation is that
/// place, exact for the release that logged it, and a statement cannot be written without one.
///
/// A source path and a line, both compiled in: no SQL, no bound value, nothing of the request. It goes to the
/// log with the failure; the client is answered a reference only (`ApiError::internal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operation(&'static std::panic::Location<'static>);

impl Operation {
    /// Where the caller stands — the conversions' own caller, since they are `#[track_caller]` too.
    #[must_use]
    #[track_caller]
    pub fn here() -> Self {
        Self(std::panic::Location::caller())
    }

    /// The module's file below the crate's `src/` — `platform/agent_admin.rs` — whatever directory the build
    /// ran in, so two builds of one release name an operation alike.
    #[must_use]
    pub fn file(&self) -> &'static str {
        let file = self.0.file();
        file.rsplit_once("/src/").map_or(file, |(_, below)| below)
    }

    #[must_use]
    pub const fn line(&self) -> u32 {
        self.0.line()
    }
}

impl std::fmt::Display for Operation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}:{}", self.file(), self.line())
    }
}

/// A failure of the driver with the statement it came from. Reads as the `sqlx::Error` it wraps, so a caller
/// asking whether it was a lock wait or a unique violation asks as before.
#[derive(Debug)]
pub struct Failure {
    operation: Operation,
    source: sqlx::Error,
}

impl Failure {
    #[must_use]
    pub const fn operation(&self) -> Operation {
        self.operation
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "at {}: {}", self.operation, self.source)
    }
}

impl std::ops::Deref for Failure {
    type Target = sqlx::Error;

    fn deref(&self) -> &sqlx::Error {
        &self.source
    }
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

/// A driver's result as this crate's, where no `?` converts it — a `match` arm, a value returned as it is.
pub(crate) trait Stored<T> {
    /// The error converted where this is called, which is the operation it names.
    fn stored(self) -> Result<T, StorageError>;
}

impl<T> Stored<T> for Result<T, sqlx::Error> {
    #[track_caller]
    fn stored(self) -> Result<T, StorageError> {
        match self {
            Ok(value) => Ok(value),
            Err(error) => Err(StorageError::from(error)),
        }
    }
}

impl From<sqlx::Error> for StorageError {
    /// `#[track_caller]`: the `?` that converts the driver's error is the statement's place, and what
    /// [`Operation`] records. A conversion handed over as a function (to `map_err`, by its path) has no
    /// caller to name and would record this file instead — where there is no `?`, [`Stored::stored`].
    #[track_caller]
    fn from(error: sqlx::Error) -> Self {
        // PostgreSQL's `query_canceled` (what `statement_timeout` raises); MySQL's ER_QUERY_TIMEOUT (3024,
        // `max_execution_time`).
        const POSTGRES_CANCELED: &str = "57014";
        const MYSQL_QUERY_TIMEOUT: u16 = 3024;
        let operation = Operation::here();
        if matches!(error, sqlx::Error::PoolTimedOut) {
            return Self::Busy(Busy::PoolExhausted, operation);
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
            return Self::Busy(Busy::StatementTimedOut, operation);
        }
        Self::Database(Failure {
            operation,
            source: error,
        })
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

    /// A statement written for MySQL — `?` placeholders, backtick-quoted identifiers — spelled for
    /// this engine: `$1, $2…` and double quotes on PostgreSQL. String literals are left alone.
    ///
    /// Takes a `&'static str` or a `&`[`SqlText`] and nothing else ([`text`]): a `String` is not a statement.
    /// A `&'static str` is spelled once for the life of the process.
    ///
    /// Expects SQL without `--` or `/*` comments: comments outside literals are not scanned.
    #[must_use]
    pub fn sql<'a>(self, text: impl Statement<'a>) -> Sql<'a> {
        text.spelled(self)
    }

    /// An integer expression as a 64-bit integer on either engine: the drivers decode strictly, and
    /// `max(int)` or `coalesce(int, 0)` come back as different widths on each.
    #[must_use]
    pub fn as_bigint(self, expression: impl Fragment) -> SqlText {
        match self {
            Self::MySql => text!("cast({expression} as signed)", expression),
            Self::Postgres => text!("cast({expression} as bigint)", expression),
        }
    }

    /// A boolean column read as an integer, 0 or 1, on either engine: MySQL's `bit(1)` and
    /// `tinyint(1)` decode differently depending on the protocol, PostgreSQL's `boolean` does not
    /// compare to an integer at all. Decoded as `i64` and converted by [`flag`].
    #[must_use]
    pub fn flag(self, column: impl Fragment) -> SqlText {
        match self {
            Self::MySql => text!("({column} <> 0)", column),
            Self::Postgres => text!("({column})::int::int8", column),
        }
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

/// Comma-separated `?` placeholders (`count` of them) for `in (…)` and multi-row `values (…)` clauses.
pub(crate) fn marks(count: usize) -> SqlText {
    SqlText::joined(std::iter::repeat_n("?", count), ", ")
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
                    .map_err(|error| $crate::StorageError::from(error))
                    .and_then(|done| {
                        i64::try_from(done.last_insert_id()).map_err(|_| {
                            $crate::StorageError::Corrupt("inserted id past i64".to_owned())
                        })
                    })
            }
            $crate::InTransaction::Postgres(transaction) => {
                let text = $crate::text!("{} returning id", $crate::Engine::Postgres.sql($sql));
                let $q = sqlx::query_scalar::<_, i64>(&$crate::Engine::Postgres.sql(&text));
                $binds
                    .fetch_one(&mut ***transaction)
                    .await
                    .map_err(|error| $crate::StorageError::from(error))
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
                    .map_err(|error| $crate::StorageError::from(error))
                    .and_then(|done| {
                        i64::try_from(done.last_insert_id()).map_err(|_| {
                            $crate::StorageError::Corrupt("inserted id past i64".to_owned())
                        })
                    })
            }
            $crate::Pool::Postgres(pool) => {
                let text = $crate::text!("{} returning id", $crate::Engine::Postgres.sql($sql));
                let $q = sqlx::query_scalar::<_, i64>(&$crate::Engine::Postgres.sql(&text));
                $binds
                    .fetch_one(pool)
                    .await
                    .map_err(|error| $crate::StorageError::from(error))
            }
        }
    }};
}
pub(crate) use insert_returning_id;

/// The connection pool, and the repositories built on it.
/// Every MySQL session is strict, whatever the server's `sql_mode` says.
///
/// Without `STRICT_TRANS_TABLES` MySQL **cuts** a value longer than its column and stores the rest with a
/// warning nobody reads: a comment loses its end, and a sealed value — a Git token, a deployment key, a
/// second factor's secret — loses the bytes that open it. PostgreSQL always refuses, so the two engines
/// would part silently. The Java control plane never met it: Connector/J adds this mode to every session
/// (`jdbcCompliantTruncation`, on by default). sqlx keeps whatever the server has, and a server whose
/// global mode was emptied years ago for another application is common. Appended, never replaced: the
/// rest of the server's mode is its administrator's.
const MYSQL_STRICT_SESSION: &str =
    "set session sql_mode = concat(@@session.sql_mode, ',STRICT_TRANS_TABLES')";

#[derive(Debug, Clone)]
pub struct Database {
    pool: Pool,
}

impl Database {
    /// Connects to `mysql://…` or `postgres://…` (also `postgresql://…`), with no statement timeout — what
    /// the migrations, the Java conversion and the test suites use. The serving pool is [`Self::connect_with`].
    ///
    /// The session time zone is UTC on both: MySQL's `datetime(6)` holds no zone and the Java side
    /// writes UTC, so a server configured for local time must not shift what is read. A MySQL session is
    /// strict (`MYSQL_STRICT_SESSION`): a value too long for its column is refused, never cut.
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
            let pool = MySqlPoolOptions::new()
                .max_connections(settings.max_connections)
                .acquire_timeout(settings.acquire_timeout)
                .after_connect(move |connection, _| {
                    Box::pin(async move {
                        sqlx::raw_sql(MYSQL_STRICT_SESSION)
                            .execute(&mut *connection)
                            .await?;
                        if let Some(ms) = timeout_ms {
                            sqlx::query("set session max_execution_time = ?")
                                .bind(ms)
                                .execute(connection)
                                .await?;
                        }
                        Ok(())
                    })
                });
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

    /// The server's own statement of its version — `8.4.3`, `PostgreSQL 17.2 on …` — as `version()` gives it on
    /// both engines: the four the campaign runs differ in behaviour, and an auditor asks which one this is.
    pub async fn server_version(&self) -> Result<String> {
        let version: String = on!(self, |pool, _engine| sqlx::query_scalar("select version()")
            .fetch_one(pool)
            .await)?;
        Ok(version)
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

    /// The operation is the `?` that took the error from the driver — in the function that ran the statement,
    /// through the errors that wrap a `StorageError` too — and a busy database names its statement as well.
    #[test]
    fn a_failure_names_the_statement_it_came_from() {
        fn statement() -> (u32, Result<()>) {
            let failed: std::result::Result<(), sqlx::Error> = Err(sqlx::Error::RowNotFound);
            #[rustfmt::skip]
            let answer = (line!(), (|| { failed?; Ok(()) })());
            answer
        }
        fn folding() -> (u32, std::result::Result<(), backlog::FoldError>) {
            let failed: std::result::Result<(), sqlx::Error> = Err(sqlx::Error::PoolTimedOut);
            #[rustfmt::skip]
            let answer = (line!(), (|| { failed?; Ok(()) })());
            answer
        }
        let (line, failed) = statement();
        let error = failed.expect_err("a failure");
        let operation = error.operation().expect("a database failure has one");
        assert_eq!((operation.file(), operation.line()), ("lib.rs", line));
        assert_eq!(
            error.to_string(),
            format!("database, at lib.rs:{line}: {}", sqlx::Error::RowNotFound)
        );

        let (line, folded) = folding();
        match folded.expect_err("a failure") {
            backlog::FoldError::Storage(StorageError::Busy(Busy::PoolExhausted, operation)) => {
                assert_eq!((operation.file(), operation.line()), ("lib.rs", line));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(StorageError::Corrupt("a row".to_owned()).operation(), None);
    }

    /// The doors out of [`text`], and who may use them. The type refuses a `String` as statement text; these
    /// are the ways around the type, each allowed where its reason holds and nowhere else — a new use fails
    /// here, with the file's name, instead of passing review as one more of many.
    #[test]
    fn no_statement_text_leaves_the_type() {
        fn sources(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(directory).expect("the crate's sources") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    sources(&path, found);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    found.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        assert!(
            files.len() > 100,
            "the walk found the crate: {}",
            files.len()
        );

        // Written in halves, or this file would name what it forbids.
        let assertion = ["Assert", "SqlSafe"].concat();
        let builder = ["Query", "Builder"].concat();
        let door = ["unchecked", "("].concat();
        let composed = ["::comp", "osed("].concat();
        let leaked = [".le", "ak("].concat();
        let by_function = ["map_err(StorageError", "::from)"].concat();
        let by_into = ["map_err(Into", "::into)"].concat();

        let mut refused = Vec::new();
        for file in &files {
            let name = file
                .strip_prefix(&root)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(file).expect("a source file");
            let is_text = name == "text.rs";
            // The migrations run scripts embedded in the binary and name tables read from a catalogue; the
            // fixtures run what a test wrote and are compiled into no binary.
            let runs_foreign_text = name.starts_with("migration/") || name == "fixtures.rs";
            let mut refuse = |needle: &str, why: &str| {
                if source.contains(needle) {
                    refused.push(format!("{name}: `{needle}` — {why}"));
                }
            };
            if !is_text && !runs_foreign_text {
                refuse(
                    &assertion,
                    "a statement is a `&'static str` or a `SqlText`, through `Engine::sql`",
                );
                refuse(
                    &door,
                    "text from outside the type: migrations and fixtures only",
                );
            }
            if !is_text {
                // sqlx's builder takes any `Display` as statement text: `text!` and `marks` say the same
                // with fragments.
                refuse(&builder, "its `push` takes any text; use `text!` and bind");
                refuse(&composed, "`text!` alone builds a `SqlText` from a format");
                // A leaked `String` is a `&'static str` the compiler did not write.
                refuse(&leaked, "leaking makes a `'static` text of a runtime value");
            }
            // A conversion handed over as a function records this crate's root as the operation.
            refuse(&by_function, "use `.stored()`: the operation is its caller");
            refuse(&by_into, "use `.stored()`: the operation is its caller");
        }
        assert!(refused.is_empty(), "{}", refused.join("\n"));
    }

    #[test]
    fn a_result_converted_without_a_question_mark_names_its_own_line() {
        let failed: Result<(), sqlx::Error> = Err(sqlx::Error::RowNotFound);
        let line = line!() + 1;
        let error = failed.stored().expect_err("an error");
        let operation = error.operation().expect("an operation");
        assert_eq!((operation.file(), operation.line()), ("lib.rs", line));
    }

    #[test]
    fn marks_joins_question_marks() {
        assert_eq!(marks(0).as_str(), "");
        assert_eq!(marks(1).as_str(), "?");
        assert_eq!(marks(3).as_str(), "?, ?, ?");
    }
}
