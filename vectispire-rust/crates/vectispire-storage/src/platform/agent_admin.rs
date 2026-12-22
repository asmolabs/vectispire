//! The agents as their administration reads and changes them (`t_agent`, the agent's key in
//! `t_api_key`, the scans it runs in `t_scan`).

use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Engine, Result, StorageError, flag, on};
use vectispire_domain::agent::Executors;
use vectispire_domain::agent_admin::{Declaration, KEY_NAME_PREFIX, Settings};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::scan::ScanStatus;
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::instant::Instant;

/// One agent, every column the screen shows.
#[derive(Debug, Clone, PartialEq)]
pub struct Listed {
    pub id: AgentId,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub enabled: bool,
    pub credentials_mode: String,
    pub labels: Option<String>,
    pub max_concurrent: Option<i32>,
    pub sealing_public_key: Option<String>,
    pub signing_public_key: Option<String>,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    pub version: Option<String>,
    pub contract_version: Option<String>,
    pub last_seen_at: Option<Instant>,
    pub executors: Option<Executors>,
    pub executors_reported_at: Option<Instant>,
    pub api_key_id: Option<String>,
    /// The scans it runs now.
    pub running: i64,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    name: String,
    description: Option<String>,
    kind: String,
    enabled: i64,
    credentials_mode: String,
    labels: Option<String>,
    max_concurrent: Option<i32>,
    sealing_public_key: Option<String>,
    signing_public_key: Option<String>,
    hostname: Option<String>,
    platform: Option<String>,
    version: Option<String>,
    contract_version: Option<String>,
    last_seen_at: Option<time::OffsetDateTime>,
    executors: Option<String>,
    executors_reported_at: Option<time::OffsetDateTime>,
    api_key_id: Option<String>,
    running: i64,
}

fn blank_is_none(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

impl TryFrom<Row> for Listed {
    type Error = StorageError;

    fn try_from(row: Row) -> Result<Self> {
        Ok(Self {
            id: AgentId(
                uuid::Uuid::parse_str(row.id.trim())
                    .map_err(|_| StorageError::Corrupt(format!("agent id {:?}", row.id)))?,
            ),
            name: row.name,
            description: row.description,
            kind: row.kind,
            enabled: flag(row.enabled),
            credentials_mode: row.credentials_mode,
            labels: row.labels,
            max_concurrent: row.max_concurrent,
            sealing_public_key: blank_is_none(row.sealing_public_key),
            signing_public_key: blank_is_none(row.signing_public_key),
            hostname: row.hostname,
            platform: row.platform,
            version: row.version,
            contract_version: row.contract_version,
            last_seen_at: row.last_seen_at.map(Instant::from),
            executors: Executors::read(row.executors.as_deref()),
            executors_reported_at: row.executors_reported_at.map(Instant::from),
            api_key_id: row.api_key_id.map(|k| k.trim_end().to_owned()),
            running: row.running,
        })
    }
}

fn select(engine: Engine, condition: impl crate::Fragment) -> crate::Sql<'static> {
    let sql = text!(
        "select a.id, a.name, a.description, a.kind, {} as enabled, a.credentials_mode, a.labels, a.max_concurrent,
                a.sealing_public_key, a.signing_public_key, a.hostname, a.platform, a.version, a.contract_version,
                a.last_seen_at, a.executors, a.executors_reported_at, a.api_key_id,
                (select count(*) from t_scan s where s.status = '{}' and s.claimed_by = a.id) as running
           from t_agent a {condition}", engine.flag("a.enabled"), ScanStatus::Scanning.wire_name(), condition);
    engine.sql(&sql).into_owned()
}

/// The fleet by name, a window of it.
pub async fn list(db: &Database, window: ListWindow) -> Result<Vec<Listed>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let sql = text!(
            "{} order by a.name asc, a.id asc limit {} offset {}",
            select(engine, ""),
            window.limit(),
            window.offset()
        );
        sqlx::query_as::<_, Row>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?
    });
    rows.into_iter().map(Listed::try_from).collect()
}

/// What each enabled agent said it runs on, one text per agent that said anything — for
/// `agent_admin::unpinned_architectures`. A disabled agent scans nothing and is left out.
pub async fn enabled_platforms(db: &Database) -> Result<Vec<String>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(&text!(
            "select platform from t_agent where {} = 1 and platform is not null order by platform",
            engine.flag("enabled")
        )))
        .fetch_all(pool)
        .await?)
    })
}

pub async fn find(db: &Database, id: AgentId) -> Result<Option<Listed>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "where a.id = ?"))
            .bind(id.to_string())
            .fetch_optional(pool)
            .await?
    });
    row.map(Listed::try_from).transpose()
}

/// Declares an agent with its key — **together**: an agent pointing at a key that was rolled back is
/// a row that can never authenticate. The key's only scope is `agent`.
pub async fn declare(
    db: &Database,
    declaration: &Declaration,
    key_hash: &str,
    key_prefix: &str,
    now: Instant,
) -> Result<AgentId> {
    let agent = AgentId(uuid::Uuid::new_v4());
    let key = uuid::Uuid::new_v4().to_string();
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql("insert into t_api_key (id, name, key_hash, prefix, created_at, scopes) values (?, ?, ?, ?, ?, 'agent')"))
            .bind(&key)
            .bind(format!("{KEY_NAME_PREFIX}{}", declaration.name))
            .bind(key_hash)
            .bind(key_prefix)
            .bind(now.offset_date_time())
            .execute(&mut *transaction)
            .await?;
        sqlx::query(&engine.sql(
            "insert into t_agent (id, name, description, kind, credentials_mode, labels, enabled, max_concurrent, api_key_id, created_at)
             values (?, ?, ?, 'remote', ?, ?, true, ?, ?, ?)",
        ))
        .bind(agent.to_string())
        .bind(&declaration.name)
        .bind(&declaration.description)
        .bind(declaration.credentials_mode.wire_name())
        .bind(&declaration.labels)
        .bind(declaration.max_concurrent)
        .bind(&key)
        .bind(now.offset_date_time())
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok::<_, StorageError>(())
    })?;
    Ok(agent)
}

pub async fn change(db: &Database, id: AgentId, settings: &Settings) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(
            &engine
                .sql("update t_agent set enabled = ?, labels = ?, max_concurrent = ? where id = ?"),
        )
        .bind(settings.enabled)
        .bind(&settings.labels)
        .bind(settings.max_concurrent)
        .bind(id.to_string())
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// Pins (or removes) the signing key — **and forgets the sealing key it vouched for**, in one
/// transaction: a sealing key believed on a key no longer pinned would go on receiving credentials.
pub async fn pin_signing_key(db: &Database, id: AgentId, key: Option<&str>) -> Result<()> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql("update t_agent set signing_public_key = ? where id = ?"))
            .bind(key)
            .bind(id.to_string())
            .execute(&mut *transaction)
            .await?;
        sqlx::query(&engine.sql("update t_agent set sealing_public_key = null, sealing_key_generation = null where id = ?"))
            .bind(id.to_string())
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(())
    })
}

/// No credential is handed to the agent until it announces a new sealing key.
pub async fn forget_sealing_key(db: &Database, id: AgentId) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_agent set sealing_public_key = null, sealing_key_generation = null where id = ?"))
            .bind(id.to_string())
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// Deletes the agent **and revokes its key**, together: a key left behind is an open door to the
/// protocol with no agent behind it.
pub async fn remove(db: &Database, id: AgentId, key: Option<&str>) -> Result<()> {
    rerun_on_eviction(|| remove_once(db, id, key)).await
}

async fn remove_once(db: &Database, id: AgentId, key: Option<&str>) -> Result<()> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql("delete from t_agent where id = ?"))
            .bind(id.to_string())
            .execute(&mut *transaction)
            .await?;
        if let Some(key) = key {
            let key = crate::eviction::stored_key_literal(key)?;
            sqlx::Executor::execute(
                &mut *transaction,
                sqlx::raw_sql(&engine.sql(&text!("delete from t_api_key where id = {key}", key))),
            )
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    })
}
