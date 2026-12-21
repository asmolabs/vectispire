//! Rows the test suites need and the product has no function for yet — compiled only with the
//! `db-tests` feature, never into a binary. **The one place a caller hands SQL to this crate**:
//! a suite needs to tamper with a row, count one, or file a repository before the targets module
//! creates them, and doing it here keeps `sqlx` out of the other crates' tests.

use crate::text;
use crate::text::unchecked;
use crate::{Database, Engine, Pool, Result, StorageError, on};
use std::sync::OnceLock;
use vectispire_kernel::instant::Instant;

/// The environment variable a campaign names its run in (`scripts/test-databases.sh`).
pub const RUN_VARIABLE: &str = "VECTISPIRE_TEST_RUN";
/// What separates a test database's name from its run: `_z`, then the run.
const RUN_MARK: &str = "_z";
/// The longest name both engines keep whole: PostgreSQL truncates past 63 bytes — silently, so two long
/// names would become one database — and MySQL refuses past 64.
const LONGEST_NAME: usize = 63;

/// This process's run: fourteen hex digits, the run's start in Unix seconds (eight) then six of its own.
///
/// **Every test database a suite creates carries it** ([`database_name`]): with fixed names, two campaigns —
/// two sessions, or a session and CI — on one server dropped and recreated each other's databases under
/// their feet, and the failures read as the code's. A campaign names its run in [`RUN_VARIABLE`] so that it
/// can drop what the run created once it ends; a process started otherwise draws its own. The start in the
/// name is what lets a later campaign drop the databases of one that died before its cleanup, hours on.
/// The migrated templates are not suffixed: they are named by their migrations' content and shared, which
/// is the point of them.
///
/// # Errors
/// [`StorageError::Migration`] for a run named in the environment that is not fourteen lower-case hex
/// digits — a name the cleanup would not recognise, and so would leak.
pub fn run() -> Result<&'static str> {
    static RUN: OnceLock<std::result::Result<String, String>> = OnceLock::new();
    RUN.get_or_init(|| match std::env::var(RUN_VARIABLE) {
        Ok(named) if is_run(&named) => Ok(named),
        Ok(named) => Err(format!(
            "{RUN_VARIABLE}={named:?} is not a run: fourteen lower-case hex digits, the start in Unix seconds then six of the run's own"
        )),
        Err(_) => Ok(drawn_run()),
    })
    .as_deref()
    .map_err(|reason| StorageError::Migration(reason.clone()))
}

fn is_run(text: &str) -> bool {
    text.len() == 14 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn drawn_run() -> String {
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    // The pid tells two processes started in one second apart; the random draw, two pids reused.
    let own = (u128::from(std::process::id()) ^ uuid::Uuid::new_v4().as_u128()) & 0x00ff_ffff;
    format!("{:08x}{own:06x}", started & 0xffff_ffff)
}

/// The name this run gives the test database a suite calls `name`: `name`, `_z`, the [`run`]. A name too
/// long to carry the suffix whole keeps its start and a digest of the rest, so that it stays distinct.
///
/// # Errors
/// As [`run`].
pub fn database_name(name: &str) -> Result<String> {
    let suffix = format!("{RUN_MARK}{}", run()?);
    if name.len() + suffix.len() <= LONGEST_NAME {
        return Ok(format!("{name}{suffix}"));
    }
    let digest = fnv(0xcbf2_9ce4_8422_2325, name.as_bytes());
    let digest = format!("_{:08x}", digest & 0xffff_ffff);
    let keep = LONGEST_NAME - suffix.len() - digest.len();
    let start: String = name
        .chars()
        .scan(0, |bytes, c| {
            *bytes += c.len_utf8();
            (*bytes <= keep).then_some(c)
        })
        .collect();
    Ok(format!("{start}{digest}{suffix}"))
}

/// The URL of the test database a suite calls `name` on the server `url` names — what a suite hands a
/// subprocess, or connects a second pool with.
///
/// # Errors
/// As [`run`].
pub fn database_url(url: &str, name: &str) -> Result<String> {
    Ok(sibling(url, &database_name(name)?))
}

/// Creates a database next to the one `url` names, empty, and connects to it — named for this run
/// ([`database_name`]).
pub async fn fresh_database(url: &str, name: &str) -> Result<Database> {
    let name = &database_name(name)?;
    let admin = Database::connect(url, 1).await?;
    let drop = match admin.engine() {
        Engine::MySql => format!("drop database if exists `{name}`"),
        // Connections a previous run left open would otherwise refuse the drop.
        Engine::Postgres => format!("drop database if exists \"{name}\" with (force)"),
    };
    let create = match admin.engine() {
        Engine::MySql => format!("create database `{name}`"),
        Engine::Postgres => format!("create database \"{name}\""),
    };
    execute(&admin, &drop).await?;
    execute(&admin, &create).await?;
    Database::connect(&sibling(url, name), 4).await
}

/// Which schema a template holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schema {
    /// Rust's: the baseline and every Rust migration, with Rust's history.
    Rust,
    /// Java's at the newest version this tree carries, with Flyway's history — a database the Java control
    /// plane migrated, as `vectispire migrate` reads one.
    Java,
}

/// A database next to the one `url` names, holding Rust's schema — a copy of a template migrated once,
/// not a replay of the migrations. Named for this run ([`database_name`]); the template is shared.
///
/// **Why a copy.** Each suite's case used to create its database and replay some hundred migrations;
/// on MySQL that is DDL by the hundred, and the campaign outgrew two hours. The template is named by
/// the migrations' versions and checksums, so a changed migration builds a new one, and an unchanged
/// one is only validated by [`crate::migrate::migrate`] — the migrations themselves stay checked by
/// `tests/database.rs`, which migrates from empty against Flyway's own result. PostgreSQL copies a
/// database natively (`create database … template`); MySQL has no such statement, so the copy replays
/// each table's own `show create table` — keys and foreign keys included — and its rows.
pub async fn migrated_database(url: &str, name: &str) -> Result<Database> {
    copy_of(url, name, Schema::Rust).await
}

/// A database the Java control plane would have migrated to the newest version this tree carries, Flyway's
/// history included — what `vectispire migrate` converts. A copy of a template, as [`migrated_database`].
pub async fn java_database(url: &str, name: &str) -> Result<Database> {
    copy_of(url, name, Schema::Java).await
}

/// A Java database at an older version, `version` and every one before it applied as Flyway applies them.
/// Replayed from empty: no template.
pub async fn java_database_at(url: &str, name: &str, version: u32) -> Result<Database> {
    let db = fresh_database(url, name).await?;
    crate::java_schema::flyway_migrate_until(&db, version).await?;
    Ok(db)
}

async fn copy_of(url: &str, name: &str, schema: Schema) -> Result<Database> {
    let name = &database_name(name)?;
    let admin = patient_connect(url, 1).await?;
    let engine = admin.engine();
    let template = template(url, engine, schema).await?;
    let drop = match engine {
        Engine::MySql => format!("drop database if exists `{name}`"),
        Engine::Postgres => format!("drop database if exists \"{name}\" with (force)"),
    };
    execute(&admin, &drop).await?;
    match engine {
        Engine::Postgres => {
            // Refused while any session is connected to the template: another suite validating it at
            // that moment. Such a session lasts milliseconds; the copy is tried again.
            let create = format!("create database \"{name}\" template \"{template}\"");
            let mut attempt = 0;
            loop {
                match execute(&admin, &create).await {
                    Ok(_) => break,
                    Err(_) if attempt < 50 => {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Engine::MySql => {
            execute(&admin, &format!("create database `{name}`")).await?;
            copy_mysql(&sibling(url, name), &template, name).await?;
        }
    }
    patient_connect(&sibling(url, name), 4).await
}

/// FNV-1a: stable across builds, unlike `DefaultHasher`.
fn fnv(print: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(print, |print, byte| {
        (print ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The template's name for this build's migrations, migrated once per process.
async fn template(url: &str, engine: Engine, schema: Schema) -> Result<String> {
    static TEMPLATES: tokio::sync::Mutex<Vec<(String, Schema, String)>> =
        tokio::sync::Mutex::const_new(Vec::new());
    let mut known = TEMPLATES.lock().await;
    if let Some((_, _, name)) = known
        .iter()
        .find(|(known_url, known_schema, _)| known_url == url && *known_schema == schema)
    {
        return Ok(name.clone());
    }
    let mut print: u64 = 0xcbf2_9ce4_8422_2325;
    let name = match schema {
        Schema::Rust => {
            for migration in crate::migrate::migrations(engine)? {
                print = fnv(print, &migration.version.to_be_bytes());
                print = fnv(print, migration.checksum.as_bytes());
            }
            format!("vectispire_rust_template_{print:016x}")
        }
        Schema::Java => {
            for migration in crate::java_schema::migrations(engine)? {
                print = fnv(print, &migration.version.to_be_bytes());
                print = fnv(print, &migration.checksum.to_be_bytes());
            }
            format!("vectispire_java_template_{print:016x}")
        }
    };
    let admin = patient_connect(url, 1).await?;
    let exists =
        match engine {
            Engine::MySql => scalar(
                &admin,
                &format!(
                    "select count(*) from information_schema.schemata where schema_name = '{name}'"
                ),
            )
            .await?,
            Engine::Postgres => {
                scalar(
                    &admin,
                    &format!("select count(*) from pg_database where datname = '{name}'"),
                )
                .await?
            }
        };
    if exists == 0 {
        let create = match engine {
            Engine::MySql => format!("create database if not exists `{name}`"),
            Engine::Postgres => format!("create database \"{name}\""),
        };
        // Two processes may both see it missing; the loser's create fails and the migration lock
        // orders the rest.
        let _ = execute(&admin, &create).await;
    }
    // The migration holds its lock on one connection and works on another.
    let migrated = patient_connect(&sibling(url, &name), 4).await?;
    match schema {
        Schema::Rust => {
            crate::migrate::migrate(&migrated).await?;
        }
        Schema::Java => {
            crate::java_schema::flyway_migrate(&migrated).await?;
        }
    }
    // No session may stay on a PostgreSQL template while it is copied.
    match migrated.pool() {
        Pool::MySql(pool) => pool.close().await,
        Pool::Postgres(pool) => pool.close().await,
    }
    known.push((url.to_owned(), schema, name.clone()));
    Ok(name)
}

/// The template's tables and rows into `target`, on one connection: the foreign keys are checked
/// neither while the tables are created in an arbitrary order nor while rows the template already
/// held consistent are copied.
async fn copy_mysql(target_url: &str, template: &str, target: &str) -> Result<()> {
    let db = patient_connect(target_url, 1).await?;
    let Pool::MySql(pool) = db.pool() else {
        return Ok(());
    };
    let mut connection = pool.acquire().await?;
    sqlx::raw_sql("set foreign_key_checks = 0")
        .execute(&mut *connection)
        .await?;
    let tables: Vec<String> = sqlx::query_scalar(
        "select cast(table_name as char) from information_schema.tables \
         where table_schema = ? and table_type = 'BASE TABLE' order by table_name",
    )
    .bind(template)
    .fetch_all(&mut *connection)
    .await?;
    for table in &tables {
        let (_, create): (String, String) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "show create table `{template}`.`{table}`"
        )))
        .fetch_one(&mut *connection)
        .await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(create))
            .execute(&mut *connection)
            .await?;
    }
    for table in &tables {
        // A generated column is computed, never inserted. (Not `extra like '%GENERATED%'`: MySQL marks a
        // column with a `default current_timestamp` `DEFAULT_GENERATED`, and its value would be lost.)
        let columns: Vec<String> = sqlx::query_scalar(
            "select concat('`', cast(column_name as char), '`') from information_schema.columns \
             where table_schema = ? and table_name = ? and coalesce(generation_expression, '') = '' \
             order by ordinal_position",
        )
        .bind(template)
        .bind(table)
        .fetch_all(&mut *connection)
        .await?;
        let columns = columns.join(", ");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "insert into `{target}`.`{table}` ({columns}) select {columns} from `{template}`.`{table}`"
        )))
        .execute(&mut *connection)
        .await?;
    }
    sqlx::raw_sql("set foreign_key_checks = 1")
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// A connection a busy test server may be slow to give: four campaigns and their suites copying
/// templates at once kept one waiting past the pool's ten seconds (`PoolTimedOut`), and the case
/// failed on its setup, not on what it checks. Tried again three times before giving up.
async fn patient_connect(url: &str, max_connections: u32) -> Result<Database> {
    let mut attempt = 0;
    loop {
        match Database::connect(url, max_connections).await {
            Err(crate::StorageError::Busy(crate::Busy::PoolExhausted, _)) if attempt < 3 => {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            other => return other,
        }
    }
}

/// `url` with its database replaced.
#[must_use]
pub fn sibling(url: &str, database: &str) -> String {
    let base = url.rsplit_once('/').map_or(url, |(base, _)| base);
    format!("{base}/{database}")
}

/// A statement written with `?` and backticks, spelled for the engine, no parameters.
pub async fn execute(db: &Database, sql: &str) -> Result<u64> {
    on!(db, |pool, engine| Ok(sqlx::raw_sql(unchecked(engine, sql))
        .execute(pool)
        .await?
        .rows_affected()))
}

/// Marks every session `username` holds as opened with a second factor — what a test's administrator,
/// signed in with the password alone, needs to administer anything (ASVS V6.3.3, `session::Standing`). The
/// suites that test the rule itself do not call it.
pub async fn second_factor_proved(db: &Database, username: &str) -> Result<u64> {
    on!(db, |pool, engine| {
        Ok(sqlx::query(&engine.sql(
        "update t_session set second_factor = true where user_id in (select id from t_user where username = ?)"
    ))
    .bind(username)
    .execute(pool)
    .await?
    .rows_affected())
    })
}

/// A statement with text values bound — for a value a literal would mangle (MySQL reads a backslash in a
/// literal as an escape).
pub async fn execute_bound(db: &Database, sql: &str, values: &[&str]) -> Result<u64> {
    on!(db, |pool, engine| {
        let mut query = sqlx::query(unchecked(engine, sql));
        for value in values {
            query = query.bind(*value);
        }
        Ok(query.execute(pool).await?.rows_affected())
    })
}

/// A single integer — a count, a flag.
pub async fn scalar(db: &Database, sql: &str) -> Result<i64> {
    on!(db, |pool, engine| Ok(sqlx::query_scalar(unchecked(
        engine, sql
    ))
    .fetch_one(pool)
    .await?))
}

/// The first two text columns of every row.
pub async fn pairs(db: &Database, sql: &str) -> Result<Vec<(String, String)>> {
    on!(db, |pool, engine| Ok(sqlx::query_as(unchecked(
        engine, sql
    ))
    .fetch_all(pool)
    .await?))
}

/// One text column of every row.
pub async fn texts(db: &Database, sql: &str) -> Result<Vec<String>> {
    on!(db, |pool, engine| Ok(sqlx::query_scalar(unchecked(
        engine, sql
    ))
    .fetch_all(pool)
    .await?))
}

/// An insert's generated id: `returning id` on PostgreSQL, `last_insert_id` on MySQL.
async fn insert_id(db: &Database, sql: &'static str, binds: &[&str]) -> Result<i64> {
    match db.pool() {
        Pool::MySql(pool) => {
            let mut query = sqlx::query(sql);
            for value in binds {
                query = query.bind(*value);
            }
            let done = query.execute(pool).await?;
            Ok(i64::try_from(done.last_insert_id()).unwrap_or(i64::MAX))
        }
        Pool::Postgres(pool) => {
            let text = format!("{} returning id", Engine::Postgres.sql(sql));
            let mut query = sqlx::query_scalar(sqlx::AssertSqlSafe(text));
            for value in binds {
                query = query.bind(*value);
            }
            Ok(query.fetch_one(pool).await?)
        }
    }
}

pub async fn repository(db: &Database, url: &str, name: &str) -> Result<i64> {
    insert_id(
        db,
        "insert into t_repository (url, branch, name) values (?, 'main', ?)",
        &[url, name],
    )
    .await
}

pub async fn team(db: &Database, name: &str, now: Instant) -> Result<i64> {
    match db.pool() {
        Pool::MySql(pool) => {
            let done = sqlx::query("insert into t_team (name, created_at) values (?, ?)")
                .bind(name)
                .bind(now.offset_date_time())
                .execute(pool)
                .await?;
            Ok(i64::try_from(done.last_insert_id()).unwrap_or(i64::MAX))
        }
        Pool::Postgres(pool) => Ok(sqlx::query_scalar(
            "insert into t_team (name, created_at) values ($1, $2) returning id",
        )
        .bind(name)
        .bind(now.offset_date_time())
        .fetch_one(pool)
        .await?),
    }
}

/// A target granted to an account (`team: None`) or to a team.
pub async fn grant(
    db: &Database,
    user: Option<i64>,
    team: Option<i64>,
    kind: &str,
    target: i64,
) -> Result<()> {
    on!(db, |pool, engine| {
        match (user, team) {
            (Some(user), _) => {
                sqlx::query(&engine.sql(
                    "insert into t_user_target (user_id, target_kind, target_id) values (?, ?, ?)",
                ))
                .bind(user)
                .bind(kind)
                .bind(target)
                .execute(pool)
                .await?;
            }
            (None, Some(team)) => {
                sqlx::query(&engine.sql(
                    "insert into t_team_target (team_id, target_kind, target_id) values (?, ?, ?)",
                ))
                .bind(team)
                .bind(kind)
                .bind(target)
                .execute(pool)
                .await?;
            }
            (None, None) => {}
        }
        Ok(())
    })
}

pub async fn member(db: &Database, team: i64, user: i64) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("insert into t_team_member (team_id, user_id) values (?, ?)"))
            .bind(team)
            .bind(user)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// An issue on a repository, as a scan would have filed it.
#[derive(Debug, Clone)]
pub struct IssueFixture<'a> {
    pub repository: i64,
    pub fingerprint: &'a str,
    pub kind: &'a str,
    pub severity: &'a str,
    pub identifier: &'a str,
    pub kev: bool,
    pub fix_versions: Option<&'a str>,
    pub triage_status: &'a str,
    pub state: &'a str,
}

pub async fn issue(db: &Database, issue: &IssueFixture<'_>, now: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_issue (repo_id, fingerprint, type, severity, identifier, is_kev, fix_versions, triage_status, state,
                                  first_seen_at, last_seen_at)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(issue.repository)
        .bind(issue.fingerprint)
        .bind(issue.kind)
        .bind(issue.severity)
        .bind(issue.identifier)
        .bind(issue.kev)
        .bind(issue.fix_versions)
        .bind(issue.triage_status)
        .bind(issue.state)
        .bind(now.offset_date_time())
        .bind(now.offset_date_time())
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A scan of a repository in the given status.
pub async fn scan(db: &Database, repository: i64, status: &str, now: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_scan (repo_id, branch, status, created_at) values (?, 'main', ?, ?)",
        ))
        .bind(repository)
        .bind(status)
        .bind(now.offset_date_time())
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// An integration key, as the key administration issues it: `prefix` is the key's first twelve
/// characters, `hash` its Argon2id.
pub async fn api_key(
    db: &Database,
    id: &str,
    prefix: &str,
    hash: &str,
    scopes: &str,
    expires_at: Option<Instant>,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("insert into t_api_key (id, name, key_hash, prefix, created_at, scopes, expires_at) values (?, ?, ?, ?, ?, ?, ?)"))
            .bind(id)
            .bind(format!("key {id}"))
            .bind(hash)
            .bind(prefix)
            .bind(now.offset_date_time())
            .bind(scopes)
            .bind(expires_at.map(Instant::offset_date_time))
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// An agent registered with an integration key, optionally with its signing key pinned.
#[derive(Debug, Clone, Copy)]
pub struct AgentFixture<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub key_id: &'a str,
    pub enabled: bool,
    pub max_concurrent: Option<i32>,
    pub signing_public_key: Option<&'a str>,
}

pub async fn agent(db: &Database, agent: &AgentFixture<'_>, now: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_agent (id, name, kind, credentials_mode, enabled, max_concurrent, api_key_id, signing_public_key,
                                  contract_version, created_at)
             values (?, ?, 'remote', 'sealed', ?, ?, ?, ?, ?, ?)",
        ))
        .bind(agent.id)
        .bind(agent.name)
        .bind(agent.enabled)
        .bind(agent.max_concurrent)
        .bind(agent.key_id)
        .bind(agent.signing_public_key)
        // As after its hello: a claim is refused to an agent whose contract was never announced.
        .bind(vectispire_domain::agent::CURRENT.to_string())
        .bind(now.offset_date_time())
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A scan a worker holds at an attempt, its lease running until `lease_until`; its id.
pub async fn claimed_scan(
    db: &Database,
    repository: i64,
    worker: &str,
    attempts: i32,
    lease_until: Instant,
    now: Instant,
) -> Result<i64> {
    scan(db, repository, "scanning", now).await?;
    let id = scalar(db, "select max(id) from t_scan").await?;
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_scan set claimed_by = ?, claimed_at = ?, lease_expires_at = ?, attempts = ? where id = ?"))
            .bind(worker)
            .bind(now.offset_date_time())
            .bind(lease_until.offset_date_time())
            .bind(attempts)
            .bind(id)
            .execute(pool)
            .await?;
        Ok::<_, crate::StorageError>(())
    })?;
    Ok(id)
}

/// An image to scan; its id.
pub async fn container(db: &Database, image_name: &str, tag: &str) -> Result<i64> {
    insert_id(
        db,
        "insert into t_container (image_name, tag) values (?, ?)",
        &[image_name, tag],
    )
    .await
}

/// A scan waiting in the queue, of a repository, an image or — to test a broken row — neither.
#[derive(Debug, Clone, Copy)]
pub struct PendingScan<'a> {
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub required_label: Option<&'a str>,
    pub created_at: Instant,
    pub not_before: Option<Instant>,
}

pub async fn pending_scan(db: &Database, scan: &PendingScan<'_>) -> Result<i64> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_scan (repo_id, container_id, branch, status, required_agent_label, created_at, not_before)
             values (?, ?, '', 'pending', ?, ?, ?)",
        ))
        .bind(scan.repository)
        .bind(scan.container)
        .bind(scan.required_label)
        .bind(scan.created_at.offset_date_time())
        .bind(scan.not_before.map(Instant::offset_date_time))
        .execute(pool)
        .await?;
        Ok::<_, crate::StorageError>(())
    })?;
    scalar(db, "select max(id) from t_scan").await
}

/// A manifest row as the plugin registration stores it — `manifest` is the JSON, `digest` its key
/// (whatever it hashes to: a suite tampering with one writes it so).
pub async fn plugin_manifest(
    db: &Database,
    digest: &str,
    plugin: &str,
    manifest: &str,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_plugin_manifest (digest, plugin_id, manifest, created_at) values (?, ?, ?, ?)",
        ))
        .bind(digest)
        .bind(plugin)
        .bind(manifest)
        .bind(now.offset_date_time())
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A person's triage of an issue, as the triage service writes it: the status, the justification, the
/// author, and the revision raised (V89) — committed.
pub async fn triage(
    db: &Database,
    issue_id: i64,
    status: &str,
    justification: Option<&str>,
    by: &str,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_issue set triage_status = ?, triage_justification = ?, triaged_by = ?, triaged_at = ?,
                                revision = revision + 1
              where id = ?",
        ))
        .bind(status)
        .bind(justification)
        .bind(by)
        .bind(now.offset_date_time())
        .bind(issue_id)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A person's triage written in a transaction left open: the issue's row stays locked, and the
/// revision raised, until [`HeldTriage::commit`] — what a writer racing a scan's fold does.
#[derive(Debug)]
pub enum HeldTriage {
    MySql(sqlx::Transaction<'static, sqlx::MySql>),
    Postgres(sqlx::Transaction<'static, sqlx::Postgres>),
}

const HELD_TRIAGE: &str =
    "update t_issue set triage_status = ?, triaged_by = ?, revision = revision + 1 where id = ?";

pub async fn triage_held(
    db: &Database,
    issue_id: i64,
    status: &str,
    by: &str,
) -> Result<HeldTriage> {
    Ok(match db.pool() {
        Pool::MySql(pool) => {
            let mut transaction = pool.begin().await?;
            sqlx::query(HELD_TRIAGE)
                .bind(status)
                .bind(by)
                .bind(issue_id)
                .execute(&mut *transaction)
                .await?;
            HeldTriage::MySql(transaction)
        }
        Pool::Postgres(pool) => {
            let mut transaction = pool.begin().await?;
            sqlx::query(&Engine::Postgres.sql(HELD_TRIAGE))
                .bind(status)
                .bind(by)
                .bind(issue_id)
                .execute(&mut *transaction)
                .await?;
            HeldTriage::Postgres(transaction)
        }
    })
}

impl HeldTriage {
    pub async fn commit(self) -> Result<()> {
        match self {
            Self::MySql(transaction) => transaction.commit().await?,
            Self::Postgres(transaction) => transaction.commit().await?,
        }
        Ok(())
    }
}

/// A statement run in a transaction left open — another instance's write, holding its row locks until
/// `commit`. No parameters: a test's literal, spelled for the engine.
pub async fn held_statement(db: &Database, sql: &str) -> Result<HeldTriage> {
    Ok(match db.pool() {
        Pool::MySql(pool) => {
            let mut transaction = pool.begin().await?;
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&mut *transaction)
                .await?;
            HeldTriage::MySql(transaction)
        }
        Pool::Postgres(pool) => {
            let mut transaction = pool.begin().await?;
            sqlx::raw_sql(unchecked(Engine::Postgres, sql))
                .execute(&mut *transaction)
                .await?;
            HeldTriage::Postgres(transaction)
        }
    })
}

/// How many statements on this database wait for a row lock — to know a racing writer has read and is
/// now blocked, rather than sleeping and hoping. Narrowed to this database: the server is shared.
pub async fn lock_waits(db: &Database) -> Result<i64> {
    let sql = match db.engine() {
        Engine::MySql => {
            // `performance_schema` rather than `information_schema.innodb_trx`: the latter is a cache that
            // several suites polling at once kept from refreshing, and a waiting statement never showed.
            "select count(*) from performance_schema.data_lock_waits w
               join performance_schema.data_locks l on l.engine_lock_id = w.requesting_engine_lock_id
              where l.object_schema = database()"
        }
        Engine::Postgres => {
            "select count(*) from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'"
        }
    };
    scalar(db, sql).await
}

/// A team's own webhook (`t_team_webhook`), the URL bound — it may hold anything a test needs.
pub async fn team_webhook(db: &Database, team: i64, url: &str) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("insert into t_team_webhook (team_id, url) values (?, ?)"))
            .bind(team)
            .bind(url)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// A project in a solution of its own, both named `name`; the project's id.
pub async fn project(db: &Database, name: &str, now: Instant) -> Result<i64> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("insert into t_solution (name, created_at) values (?, ?)"))
            .bind(name)
            .bind(now.offset_date_time())
            .execute(pool)
            .await?;
        sqlx::query(&engine.sql(
            "insert into t_project (solution_id, name, created_at)
             select id, ?, ? from t_solution where name = ?",
        ))
        .bind(name)
        .bind(now.offset_date_time())
        .bind(name)
        .execute(pool)
        .await?;
        Ok(sqlx::query_scalar(&engine.sql(
            "select p.id from t_project p join t_solution s on s.id = p.solution_id where s.name = ?",
        ))
        .bind(name)
        .fetch_one(pool)
        .await?)
    })
}

/// Files a repository (`repository: true`) or an image in a project.
pub async fn file_in_project(
    db: &Database,
    repository: bool,
    target: i64,
    project: i64,
) -> Result<()> {
    let table = if repository {
        "t_repository"
    } else {
        "t_container"
    };
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(&text!(
            "update {table} set project_id = ? where id = ?",
            table
        )))
        .bind(project)
        .bind(target)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// Queues an outbox message in a transaction of its own — for a suite that routes a scan's notifications
/// without the scan's transaction around them.
pub async fn enqueue(
    db: &Database,
    message: &vectispire_domain::outbox::Outgoing,
    team_id: Option<i64>,
    now: Instant,
) -> Result<uuid::Uuid> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let id = crate::outbox::enqueue_in(&mut transaction, message, team_id, now).await?;
        transaction.commit().await?;
        Ok(id)
    })
}

/// A build SBOM accepted for a repository (`t_build_sbom`), stating `branch` or none, with its
/// components in order — what the import route writes; its id.
pub async fn build_sbom(
    db: &Database,
    repository: i64,
    branch: Option<&str>,
    components: &[vectispire_domain::inventory::completion::Stated],
    now: Instant,
) -> Result<i64> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_build_sbom (source_id, source_slug, repo_id, spec_version, tool, components_count, commit_sha,
                                       branch_name, document_sha256, imported_at, imported_by, api_key_id)
             values (1, 'ci', ?, '1.6', 'cyclonedx-maven-plugin', ?, null, ?, ?, ?, 'pipeline',
                     '00000000-0000-0000-0000-000000000001')",
        ))
        .bind(repository)
        .bind(i32::try_from(components.len()).unwrap_or(i32::MAX))
        .bind(branch)
        .bind("0".repeat(64))
        .bind(now.offset_date_time())
        .execute(pool)
        .await?;
        Ok::<_, crate::StorageError>(())
    })?;
    let id = scalar(db, "select max(id) from t_build_sbom").await?;
    for component in components {
        on!(db, |pool, engine| {
            sqlx::query(&engine.sql(
                "insert into t_build_sbom_component (import_id, name, version, purl, type, license) values (?, ?, ?, ?, ?, ?)",
            ))
            .bind(id)
            .bind(&component.name)
            .bind(&component.version)
            .bind(&component.purl)
            .bind(&component.kind)
            .bind(&component.license)
            .execute(pool)
            .await?;
            Ok::<_, crate::StorageError>(())
        })?;
    }
    Ok(id)
}

/// A row of `t_component`, every column, as stored.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ComponentRow {
    pub id: i64,
    pub scan_id: i64,
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub scan_created_at: Instant,
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub purl_type: Option<String>,
    pub kind: Option<String>,
    pub is_direct: Option<i64>,
    pub origin: Option<String>,
    pub build_sbom_id: Option<i64>,
    pub scanned_version: Option<String>,
    pub scanned_purl: Option<String>,
    pub declared_license: Option<String>,
}

/// A scan's inventory rows, in the order they were written.
pub async fn components(db: &Database, scan_id: i64) -> Result<Vec<ComponentRow>> {
    on!(db, |pool, engine| {
        let text = text!(
            "select id, scan_id, repo_id, container_id, scan_created_at, name, version, purl, purl_type, type as kind,
                    {} as is_direct, origin, build_sbom_id, scanned_version, scanned_purl, declared_license
               from t_component where scan_id = ? order by id", engine.flag("is_direct"));
        Ok(sqlx::query_as::<_, ComponentRow>(&engine.sql(&text))
            .bind(scan_id)
            .fetch_all(pool)
            .await?)
    })
}

/// An integration key acting for `owner`, optionally restricted to one target (`(kind, id)`), as the
/// key administration issues it.
#[derive(Debug, Clone, Copy)]
pub struct OwnedKey<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub prefix: &'a str,
    pub hash: &'a str,
    pub scopes: &'a str,
    pub owner: Option<i64>,
    pub target: Option<(&'a str, i64)>,
    pub expires_at: Option<Instant>,
}

pub async fn owned_key(db: &Database, key: &OwnedKey<'_>, now: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_api_key (id, name, key_hash, prefix, created_at, scopes, target_kind, target_id, expires_at, owner_user_id)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(key.id)
        .bind(key.name)
        .bind(key.hash)
        .bind(key.prefix)
        .bind(now.offset_date_time())
        .bind(key.scopes)
        .bind(key.target.map(|(kind, _)| kind))
        .bind(key.target.map(|(_, id)| id))
        .bind(key.expires_at.map(Instant::offset_date_time))
        .bind(key.owner)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// An issue on a repository or an image, every column the backlog filters on; its id.
#[derive(Debug, Clone, Copy)]
pub struct BacklogIssue<'a> {
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub fingerprint: &'a str,
    pub kind: &'a str,
    pub severity: Option<&'a str>,
    pub identifier: &'a str,
    pub package_name: Option<&'a str>,
    pub file_path: Option<&'a str>,
    pub owasp_category: Option<&'a str>,
    pub kev: bool,
    pub direct: Option<bool>,
    pub epss: Option<f64>,
    pub triage_status: &'a str,
    pub state: &'a str,
    pub first_seen_at: Instant,
    pub last_seen_at: Instant,
    pub resolved_at: Option<Instant>,
}

pub async fn backlog_issue(db: &Database, issue: &BacklogIssue<'_>) -> Result<i64> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_issue (repo_id, container_id, fingerprint, type, severity, identifier, package_name, file_path,
                                  owasp_category, is_kev, is_direct_dependency, epss_score, triage_status, state,
                                  first_seen_at, last_seen_at, resolved_at, source)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'grype')",
        ))
        .bind(issue.repository)
        .bind(issue.container)
        .bind(issue.fingerprint)
        .bind(issue.kind)
        .bind(issue.severity)
        .bind(issue.identifier)
        .bind(issue.package_name)
        .bind(issue.file_path)
        .bind(issue.owasp_category)
        .bind(issue.kev)
        .bind(issue.direct)
        .bind(issue.epss)
        .bind(issue.triage_status)
        .bind(issue.state)
        .bind(issue.first_seen_at.offset_date_time())
        .bind(issue.last_seen_at.offset_date_time())
        .bind(issue.resolved_at.map(Instant::offset_date_time))
        .execute(pool)
        .await?;
        Ok::<_, crate::StorageError>(())
    })?;
    scalar(db, "select max(id) from t_issue").await
}

/// A scan of a repository or an image at `created_at`, in `status`, with its SBOM when given; its id.
#[derive(Debug, Clone, Copy)]
pub struct HistoryScan<'a> {
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub status: &'a str,
    pub created_at: Instant,
    pub sbom: Option<&'a str>,
    pub examined_types: Option<&'a str>,
    pub plugin_steps: Option<&'a str>,
    pub version: Option<&'a str>,
    pub detected_languages: Option<&'a str>,
}

pub async fn history_scan(db: &Database, scan: &HistoryScan<'_>) -> Result<i64> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_scan (repo_id, container_id, branch, status, created_at, sbom, examined_types, plugin_steps,
                                 version, detected_languages, findings_count, new_issues_count, resolved_issues_count, attempts)
             values (?, ?, 'main', ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0)",
        ))
        .bind(scan.repository)
        .bind(scan.container)
        .bind(scan.status)
        .bind(scan.created_at.offset_date_time())
        .bind(scan.sbom)
        .bind(scan.examined_types)
        .bind(scan.plugin_steps)
        .bind(scan.version)
        .bind(scan.detected_languages)
        .execute(pool)
        .await?;
        Ok::<_, crate::StorageError>(())
    })?;
    scalar(db, "select max(id) from t_scan").await
}

/// A finding a scan recorded, tied to an issue when given.
pub async fn finding(
    db: &Database,
    scan: i64,
    issue: Option<i64>,
    severity: &str,
    identifier: &str,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_finding (scan_id, issue_id, type, severity, identifier, source, is_kev, created_at)
             values (?, ?, 'vulnerability', ?, ?, 'grype', ?, ?)",
        ))
        .bind(scan)
        .bind(issue)
        .bind(severity)
        .bind(identifier)
        .bind(false)
        .bind(now.offset_date_time())
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A triage transition recorded on an issue; `previous_resolved_at` for a reopening.
pub async fn triage_event(
    db: &Database,
    issue: i64,
    origin: &str,
    to_status: &str,
    occurred_at: Instant,
    previous_resolved_at: Option<Instant>,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_issue_triage_event (issue_id, from_status, to_status, actor, origin, occurred_at, previous_resolved_at)
             values (?, 'under_review', ?, 'alice', ?, ?, ?)",
        ))
        .bind(issue)
        .bind(to_status)
        .bind(origin)
        .bind(occurred_at.offset_date_time())
        .bind(previous_resolved_at.map(Instant::offset_date_time))
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A verdict in the gate's register, written as a restore would write it — any pair of target columns,
/// neither included.
#[derive(Debug, Clone, Copy)]
pub struct VerdictFixture<'a> {
    pub id: &'a str,
    pub repository: Option<i64>,
    pub container: Option<i64>,
    pub passed: bool,
    /// Critical, high, medium, low.
    pub counts: [i64; 4],
    pub decided_at: Instant,
    pub decided_by: Option<&'a str>,
}

pub async fn verdict(db: &Database, verdict: &VerdictFixture<'_>) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_gate_verdict (id, repo_id, container_id, passed, evaluated, violations, critical_count,
                                         high_count, medium_count, low_count, fail_on_severity, policy_source,
                                         policy_version, relaxations_ignored, decided_at, decided_by)
             values (?, ?, ?, ?, 5, ?, ?, ?, ?, ?, 'high', 'GLOBAL', 3, ?, ?, ?)",
        ))
        .bind(verdict.id)
        .bind(verdict.repository)
        .bind(verdict.container)
        .bind(verdict.passed)
        .bind(if verdict.passed { 0_i32 } else { 1_i32 })
        .bind(verdict.counts[0])
        .bind(verdict.counts[1])
        .bind(verdict.counts[2])
        .bind(verdict.counts[3])
        .bind(false)
        .bind(verdict.decided_at.offset_date_time())
        .bind(verdict.decided_by)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// One timestamp column of one row (`id`), bound — for a suite that dates a triage or a sighting the
/// fixtures above leave empty.
pub async fn set_instant(
    db: &Database,
    table: &str,
    column: &str,
    id: i64,
    at: Option<Instant>,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(unchecked(
            engine,
            &format!("update {table} set {column} = ? where id = ?"),
        ))
        .bind(at.map(Instant::offset_date_time))
        .bind(id)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A source the platform governor declared (`t_sarif_source`): its key, kinds, SARIF tools and the one
/// project or repository it reports on — what the sources' administration writes; its id.
#[derive(Debug, Clone, Copy)]
pub struct SourceFixture<'a> {
    pub slug: &'a str,
    pub api_key_id: &'a str,
    pub project: Option<i64>,
    pub repository: Option<i64>,
    /// Stored as declared: stripped, lowercased, comma-separated.
    pub tools: &'a str,
    /// Comma-separated wire names.
    pub kinds: &'a str,
    pub enabled: bool,
}

pub async fn sarif_source(db: &Database, source: &SourceFixture<'_>, now: Instant) -> Result<i64> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_sarif_source (slug, name, api_key_id, project_id, repository_id, tools, kinds, enabled,
                                         created_at, created_by)
             values (?, 'Team CI', ?, ?, ?, ?, ?, ?, ?, 'governor')",
        ))
        .bind(source.slug)
        .bind(source.api_key_id)
        .bind(source.project)
        .bind(source.repository)
        .bind(source.tools)
        .bind(source.kinds)
        .bind(source.enabled)
        .bind(now.offset_date_time())
        .execute(pool)
        .await?;
        Ok::<_, crate::StorageError>(())
    })?;
    scalar(db, "select max(id) from t_sarif_source").await
}

/// The scanner's inventory of a scan, written from its SBOM as a result writes it — in a transaction
/// of its own, completed by the newest build SBOM of its branch.
pub async fn scanned_inventory(
    db: &Database,
    scan_id: i64,
    sbom: &vectispire_domain::scan_artifacts::Sbom,
) -> Result<Option<usize>> {
    let graph = vectispire_domain::dependency_graph::DependencyGraph::of_sbom(Some(sbom));
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let written =
            crate::inventory::components_in(&mut transaction, scan_id, Some(sbom), &graph).await?;
        transaction.commit().await?;
        Ok(written)
    })
}

/// What an administrator did to an account (`t_account_administration`), as the accounts'
/// administration records it — for a suite that needs an approver the requester made.
pub async fn account_gesture(
    db: &Database,
    account: i64,
    administrator: i64,
    gesture: &str,
    at: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_account_administration (account_id, administrator_id, gesture, held_role, occurred_at)
             values (?, ?, ?, null, ?)",
        ))
        .bind(account)
        .bind(administrator)
        .bind(gesture)
        .bind(at.offset_date_time())
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// A target deleted as before the keys were enforced: the row goes, what names it stays — the orphans the
/// maintenance sweeps. On one connection, since the switch is per session: MySQL's `foreign_key_checks`,
/// PostgreSQL's `session_replication_role` (the test servers' user is a superuser).
pub async fn delete_bypassing_keys(db: &Database, table: &str, id: i64) -> Result<()> {
    let delete = format!("delete from {table} where id = {id}");
    match db.pool() {
        Pool::MySql(pool) => {
            let mut connection = pool.acquire().await?;
            sqlx::raw_sql("set foreign_key_checks = 0")
                .execute(&mut *connection)
                .await?;
            let deleted = sqlx::raw_sql(sqlx::AssertSqlSafe(delete))
                .execute(&mut *connection)
                .await;
            sqlx::raw_sql("set foreign_key_checks = 1")
                .execute(&mut *connection)
                .await?;
            deleted?;
        }
        Pool::Postgres(pool) => {
            let mut transaction = pool.begin().await?;
            sqlx::raw_sql("set local session_replication_role = replica")
                .execute(&mut *transaction)
                .await?;
            sqlx::raw_sql(sqlx::AssertSqlSafe(delete))
                .execute(&mut *transaction)
                .await?;
            transaction.commit().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_database_carries_the_run_and_stays_within_both_engines_names() {
        let run = run().expect("a run");
        assert!(is_run(run), "{run}");
        let short = database_name("vectispire_rust_ci_case").expect("name");
        assert_eq!(short, format!("vectispire_rust_ci_case_z{run}"));
        // Too long to carry the suffix whole: cut, told apart by a digest, never truncated by the server.
        let long = "vectispire_rust_checklists_store_a_case_with_a_long_long_name";
        let other = "vectispire_rust_checklists_store_a_case_with_a_long_long_nam_";
        let (a, b) = (
            database_name(long).expect("name"),
            database_name(other).expect("name"),
        );
        assert!(
            a.len() <= LONGEST_NAME && b.len() <= LONGEST_NAME,
            "{a} {b}"
        );
        assert!(
            a.ends_with(&format!("_z{run}")) && a.starts_with("vectispire_rust_"),
            "{a}"
        );
        assert_ne!(a, b);
        assert_eq!(
            database_name(long).expect("name"),
            a,
            "the same in one process"
        );
        assert_eq!(
            database_url(
                "mysql://u:p@127.0.0.1:3317/vectispire_test",
                "vectispire_rust_x"
            )
            .expect("url"),
            format!("mysql://u:p@127.0.0.1:3317/vectispire_rust_x_z{run}")
        );
    }

    #[test]
    fn a_run_is_fourteen_hex_digits_starting_with_its_start() {
        let drawn = drawn_run();
        assert!(is_run(&drawn), "{drawn}");
        let started = u64::from_str_radix(&drawn[..8], 16).expect("hex");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        assert!(now.abs_diff(started) < 60, "{drawn}");
        for refused in [
            "",
            "6912ab3c00ff0",
            "6912AB3C00FF00",
            "6912ab3c00ff00;",
            "../x",
        ] {
            assert!(!is_run(refused), "{refused:?}");
        }
    }
}
