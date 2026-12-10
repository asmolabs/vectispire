//! Integration API keys as their administration lists, issues and revokes them (`t_api_key`) — Java's
//! `ApiKeyAdministrationService`'s queries. Authentication reads the same table through [`crate::api_keys`].
//!
//! **Only the hash is written**, with the first twelve characters: nothing here can return a secret,
//! because nothing here was ever given one.

use crate::{Database, Result, StorageError, flag, on};
use vectispire_domain::api_key::{ApiKeyScope, Scopes};
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::Instant;

/// A key as its administration reads it, with its owner. `Debug` has no hash to leave out: none is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdministeredKey {
    pub id: uuid::Uuid,
    pub name: String,
    pub prefix: Option<String>,
    /// As stored.
    pub scopes: String,
    pub target_kind: Option<String>,
    pub target_id: Option<i64>,
    pub owner: Option<KeyOwner>,
    pub created_at: Instant,
    pub last_used_at: Option<Instant>,
    pub expires_at: Option<Instant>,
}

impl AdministeredKey {
    /// An agent's key belongs to its agent and to the agents' administration, never to this one.
    #[must_use]
    pub fn is_agents(&self) -> bool {
        Scopes::read(&self.scopes).contains(ApiKeyScope::Agent)
    }
}

/// The account a key acts for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOwner {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub active: bool,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    name: String,
    prefix: Option<String>,
    scopes: String,
    target_kind: Option<String>,
    target_id: Option<i64>,
    created_at: time::OffsetDateTime,
    last_used_at: Option<time::OffsetDateTime>,
    expires_at: Option<time::OffsetDateTime>,
    owner_id: Option<i64>,
    owner_name: Option<String>,
    owner_role: Option<String>,
    owner_active: Option<i64>,
}

impl TryFrom<Row> for AdministeredKey {
    type Error = StorageError;

    fn try_from(row: Row) -> Result<Self> {
        // `char(36)`: blank-padded on PostgreSQL.
        let id = uuid::Uuid::parse_str(row.id.trim())
            .map_err(|_| StorageError::Corrupt(format!("API key id {:?}", row.id)))?;
        let owner = match (row.owner_id, row.owner_name, row.owner_role) {
            (Some(owner), Some(username), Some(role)) => Some(KeyOwner {
                id: owner,
                username,
                role: Role::from_wire(&role).ok_or_else(|| {
                    StorageError::Corrupt(format!("account {owner} has the unknown role {role:?}"))
                })?,
                active: row.owner_active.is_some_and(flag),
            }),
            _ => None,
        };
        Ok(Self {
            id,
            name: row.name,
            prefix: row.prefix,
            scopes: row.scopes,
            target_kind: row.target_kind,
            target_id: row.target_id,
            owner,
            created_at: row.created_at.into(),
            last_used_at: row.last_used_at.map(Instant::from),
            expires_at: row.expires_at.map(Instant::from),
        })
    }
}

fn select(engine: crate::Engine, tail: &str) -> crate::Sql<'static> {
    let sql = format!(
        "select k.id, k.name, k.prefix, k.scopes, k.target_kind, k.target_id, k.created_at, k.last_used_at,
                k.expires_at, u.id as owner_id, u.username as owner_name, u.role as owner_role,
                {} as owner_active
           from t_api_key k left join t_user u on u.id = k.owner_user_id {tail}",
        engine.flag("u.is_active"),
    );
    engine.sql(&sql).into_owned()
}

/// Every key, newest first.
pub async fn list(db: &Database) -> Result<Vec<AdministeredKey>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "order by k.created_at desc, k.id desc"))
            .fetch_all(pool)
            .await?
    });
    rows.into_iter().map(AdministeredKey::try_from).collect()
}

pub async fn find(db: &Database, id: uuid::Uuid) -> Result<Option<AdministeredKey>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "where k.id = ?"))
            .bind(id.to_string())
            .fetch_optional(pool)
            .await?
    });
    row.map(AdministeredKey::try_from).transpose()
}

/// A key to write: its hash and prefix, never its secret.
#[derive(Debug, Clone)]
pub struct NewKey<'a> {
    pub id: uuid::Uuid,
    pub name: &'a str,
    pub hash: &'a str,
    pub prefix: &'a str,
    pub scopes: &'a str,
    pub owner: i64,
    pub restriction: Option<ScanTarget>,
    pub expires_at: Option<Instant>,
}

pub async fn insert(db: &Database, key: &NewKey<'_>, now: Instant) -> Result<()> {
    let (kind, target) = match key.restriction {
        Some(ScanTarget::Repository(id)) => (Some("repository"), Some(id.0)),
        Some(ScanTarget::Container(id)) => (Some("container"), Some(id.0)),
        None => (None, None),
    };
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_api_key (id, name, key_hash, prefix, created_at, scopes, target_kind, target_id, expires_at, owner_user_id)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(key.id.to_string())
        .bind(key.name)
        .bind(key.hash)
        .bind(key.prefix)
        .bind(now.offset_date_time())
        .bind(key.scopes)
        .bind(kind)
        .bind(target)
        .bind(key.expires_at.map(Instant::offset_date_time))
        .bind(key.owner)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// Revokes by deleting the row: a "disabled" key something could re-enable by accident would be worse
/// than an absent one. The audit trail keeps the record.
pub async fn delete(db: &Database, id: uuid::Uuid) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql("delete from t_api_key where id = ?"))
            .bind(id.to_string())
            .execute(pool)
            .await?;
        Ok(done.rows_affected() > 0)
    })
}
