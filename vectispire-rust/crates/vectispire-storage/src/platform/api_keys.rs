//! `t_api_key` as authentication reads it: the candidates a presented key's prefix selects, and the
//! trace of its use. One lookup for both kinds of key — an agent's and an integration's — so the two
//! cannot come to disagree about what a usable key is.

use crate::eviction::rerun_on_eviction;
use crate::{Database, Result, on};
use vectispire_domain::api_key::{Scopes, restriction};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;

/// A stored key, before its secret is verified. The hash never leaves through `Debug`.
#[derive(Clone)]
pub struct StoredKey {
    pub id: String,
    pub name: String,
    pub key_hash: String,
    pub expires_at: Option<Instant>,
    pub scopes: Scopes,
    target_kind: Option<String>,
    target_id: Option<i64>,
    /// The account it acts for; `None` for an agent's key and a key issued before keys had an owner.
    pub owner_user_id: Option<i64>,
    /// When it was last used, as recorded — read so that the trace is written at most once a minute.
    pub last_used_at: Option<Instant>,
}

impl std::fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

impl StoredKey {
    /// The key's own narrowing, intersected with its account's visibility by every route.
    #[must_use]
    pub fn restriction(&self) -> Visibility {
        restriction(self.target_kind.as_deref(), self.target_id)
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    name: String,
    key_hash: String,
    expires_at: Option<time::OffsetDateTime>,
    scopes: String,
    target_kind: Option<String>,
    target_id: Option<i64>,
    owner_user_id: Option<i64>,
    last_used_at: Option<time::OffsetDateTime>,
}

/// The keys whose stored prefix is `prefix`: one or two, so a presented key costs one or two
/// verifications rather than one per key in the table. Read on **every** request, the verification cache's
/// hits included: the row is what says a key is still there, unexpired, and whose it is.
pub async fn candidates(db: &Database, prefix: &str) -> Result<Vec<StoredKey>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&engine.sql(
            "select id, name, key_hash, expires_at, scopes, target_kind, target_id, owner_user_id, last_used_at
               from t_api_key where prefix = ?",
        ))
        .bind(prefix)
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| StoredKey {
            // `char(36)`: blank-padded on PostgreSQL, and an id bound again padded matches nothing.
            id: r.id.trim().to_owned(),
            name: r.name,
            key_hash: r.key_hash,
            expires_at: r.expires_at.map(Instant::from),
            scopes: Scopes::read(&r.scopes),
            target_kind: r.target_kind,
            target_id: r.target_id,
            owner_user_id: r.owner_user_id,
            last_used_at: r.last_used_at.map(Instant::from),
        })
        .collect())
}

/// The only trace that lets an operator spot a key issued for a use that never happened.
pub async fn mark_used(db: &Database, key_id: &str, at: Instant) -> Result<()> {
    rerun_on_eviction(|| mark_used_once(db, key_id, at)).await
}

async fn mark_used_once(db: &Database, key_id: &str, at: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_api_key set last_used_at = ? where id = ?"))
            .bind(at.offset_date_time())
            .bind(key_id)
            .execute(pool)
            .await?;
        Ok(())
    })
}
