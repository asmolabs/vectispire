//! Agents (`t_agent`) and the integration keys they authenticate with (`t_api_key`).

use crate::eviction::rerun_on_eviction;
use crate::{Database, Result, StorageError, flag, on};
use vectispire_domain::agent::{self, Executors};
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::truncate_utf16;

/// An agent as the protocol reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    pub id: AgentId,
    pub name: String,
    pub enabled: bool,
    pub max_concurrent: Option<i32>,
    pub credentials_mode: String,
    /// The Ed25519 key an administrator pinned: when set, every report must be signed with it.
    pub signing_public_key: Option<String>,
    pub last_seen_at: Option<Instant>,
    /// Normalized: what a scan's required label is compared with.
    pub labels: Vec<String>,
    /// What it last said it can run; `None` when it never said, or the column is unreadable.
    pub executors: Option<Executors>,
    /// The X25519 key the agent announced and its pinned key vouched for: what credentials are sealed for.
    pub sealing_public_key: Option<String>,
    /// The contract its last hello announced, as written; `None` before its first hello. A claim is
    /// checked against it, since a claim announces nothing.
    pub contract_version: Option<String>,
}

#[derive(sqlx::FromRow)]
struct AgentRow {
    id: String,
    name: String,
    enabled: i64,
    max_concurrent: Option<i32>,
    credentials_mode: String,
    signing_public_key: Option<String>,
    last_seen_at: Option<time::OffsetDateTime>,
    labels: Option<String>,
    executors: Option<String>,
    sealing_public_key: Option<String>,
    contract_version: Option<String>,
}

impl TryFrom<AgentRow> for Agent {
    type Error = StorageError;

    fn try_from(row: AgentRow) -> Result<Self> {
        Ok(Self {
            id: AgentId(
                uuid::Uuid::parse_str(row.id.trim())
                    .map_err(|_| StorageError::Corrupt(format!("agent id {:?}", row.id)))?,
            ),
            name: row.name,
            enabled: flag(row.enabled),
            max_concurrent: row.max_concurrent,
            credentials_mode: row.credentials_mode,
            signing_public_key: row.signing_public_key.filter(|k| !k.trim().is_empty()),
            last_seen_at: row.last_seen_at.map(Instant::from),
            labels: agent::labels(row.labels.as_deref()),
            executors: Executors::read(row.executors.as_deref()),
            sealing_public_key: row.sealing_public_key.filter(|k| !k.trim().is_empty()),
            contract_version: row.contract_version,
        })
    }
}

/// An integration key that could be the one presented: same prefix. Its hash is Argon2id, verified
/// by the caller.
#[derive(Clone)]
pub struct KeyCandidate {
    pub id: String,
    pub key_hash: String,
    pub expires_at: Option<Instant>,
    pub scopes: String,
}

impl std::fmt::Debug for KeyCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyCandidate")
            .field("id", &self.id)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

impl KeyCandidate {
    /// `scopes` is comma-separated: `read,scan,export`, `agent`…
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.split(',').map(str::trim).any(|s| s == scope)
    }
}

pub async fn key_candidates(db: &Database, prefix: &str) -> Result<Vec<KeyCandidate>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        key_hash: String,
        expires_at: Option<time::OffsetDateTime>,
        scopes: String,
    }
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(
            &engine.sql("select id, key_hash, expires_at, scopes from t_api_key where prefix = ?"),
        )
        .bind(prefix)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| KeyCandidate {
            id: r.id.trim().to_owned(),
            key_hash: r.key_hash,
            expires_at: r.expires_at.map(Instant::from),
            scopes: r.scopes,
        })
        .collect())
}

/// The only trace that lets an operator spot a key issued for a use that never happened.
pub async fn mark_key_used(db: &Database, key_id: &str, at: Instant) -> Result<()> {
    rerun_on_eviction(|| mark_key_used_once(db, key_id, at)).await
}

async fn mark_key_used_once(db: &Database, key_id: &str, at: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_api_key set last_used_at = ? where id = ?"))
            .bind(at.offset_date_time())
            .bind(key_id)
            .execute(pool)
            .await?;
        Ok(())
    })
}

pub async fn agent_for_key(db: &Database, key_id: &str) -> Result<Option<Agent>> {
    let row: Option<AgentRow> = on!(db, |pool, engine| {
        let sql = format!(
            "select id, name, {} as enabled, max_concurrent, credentials_mode, signing_public_key, last_seen_at, labels, executors, sealing_public_key, contract_version
               from t_agent where api_key_id = ?",
            engine.flag("enabled")
        );
        sqlx::query_as::<_, AgentRow>(&engine.sql(&sql))
            .bind(key_id)
            .fetch_optional(pool)
            .await?
    });
    row.map(Agent::try_from).transpose()
}

/// What an agent says about itself at its `hello`.
#[derive(Debug, Clone, Copy)]
pub struct Announcement<'a> {
    pub hostname: Option<&'a str>,
    pub platform: Option<&'a str>,
    pub version: Option<&'a str>,
    pub scanner_engine: Option<&'a str>,
    pub capabilities: Option<&'a str>,
    pub contract_version: &'a str,
    /// `None` is written as absent: an older agent claims as it always did.
    pub executors: Option<&'a str>,
}

/// Clipped to the columns, never refused — Java's `BoundedText.clip`.
fn clip(value: Option<&str>, max: usize) -> Option<&str> {
    value.map(|v| truncate_utf16(v, max))
}

pub async fn record_heartbeat(
    db: &Database,
    id: AgentId,
    at: Instant,
    said: &Announcement<'_>,
) -> Result<()> {
    let executors_at = said.executors.map(|_| at.offset_date_time());
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_agent set last_seen_at = ?, hostname = ?, platform = ?, version = ?, scanner_engine = ?, capabilities = ?,
                                contract_version = ?, executors = ?, executors_reported_at = ?
              where id = ?",
        ))
        .bind(at.offset_date_time())
        .bind(clip(said.hostname, 255))
        .bind(clip(said.platform, 255))
        .bind(clip(said.version, 50))
        .bind(clip(said.scanner_engine, 50))
        .bind(clip(said.capabilities, 16_000))
        .bind(said.contract_version)
        .bind(said.executors)
        .bind(executors_at)
        .bind(id.to_string())
        .execute(pool)
        .await?;
        Ok(())
    })
}

pub async fn record_executors(
    db: &Database,
    id: AgentId,
    executors: &str,
    at: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_agent set executors = ?, executors_reported_at = ?, last_seen_at = ? where id = ?"))
            .bind(executors)
            .bind(at.offset_date_time())
            .bind(at.offset_date_time())
            .bind(id.to_string())
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// A sign of life, written at most once per granule: an agent polling every few seconds must not
/// turn every poll into a write.
pub async fn record_seen(
    db: &Database,
    id: AgentId,
    at: Instant,
    stale_before: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_agent set last_seen_at = ? where id = ? and (last_seen_at is null or last_seen_at < ?)"))
            .bind(at.offset_date_time())
            .bind(id.to_string())
            .bind(stale_before.offset_date_time())
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// Takes a sealing key the agent's pinned key vouched for, **unless an equal or newer generation is
/// already held** — a replayed announcement cannot bring back a key whose private half may have
/// leaked. The same key at the same generation is accepted again: an agent repeating itself is not
/// refused for being consistent. `false` when refused (or the agent is gone).
pub async fn accept_sealing_key(
    db: &Database,
    id: AgentId,
    key: &str,
    generation: i64,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_agent set sealing_public_key = ?, sealing_key_generation = ?
              where id = ?
                and (sealing_key_generation is null
                     or sealing_key_generation < ?
                     or (sealing_key_generation = ? and sealing_public_key = ?))",
        ))
        .bind(key)
        .bind(generation)
        .bind(id.to_string())
        .bind(generation)
        .bind(generation)
        .bind(key)
        .execute(pool)
        .await?;
        Ok(done.rows_affected() > 0)
    })
}
