//! Integration API keys as their administration lists, issues and revokes them (`t_api_key`) — Java's
//! `ApiKeyAdministrationService`'s queries. Authentication reads the same table through [`crate::api_keys`].
//!
//! **Only the hash is written**, with the first twelve characters: nothing here can return a secret,
//! because nothing here was ever given one.

use crate::audit::{Held, Record};
use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Engine, Result, StorageError, flag, on};
use vectispire_domain::api_key::{ApiKeyScope, Scopes};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::role::Role;
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// A key as its administration reads it, with its owner. `Debug` has no hash to leave out: none is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdministeredKey {
    pub id: uuid::Uuid,
    pub name: String,
    pub prefix: Option<String>,
    /// As stored.
    pub scopes: String,
    /// As stored: a kind this version does not know is kept, and restricts to nothing it can name.
    pub target_kind: Option<Lenient<TargetKind>>,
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

    /// The target the key is restricted to, when its kind is one this version knows and it names an id.
    #[must_use]
    pub fn restricted_to(&self) -> Option<ScanTarget> {
        let kind = self.target_kind.as_ref()?.known()?;
        Some(ScanTarget::of(kind, self.target_id?))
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
            target_kind: row.target_kind.map(Lenient::read),
            target_id: row.target_id,
            owner,
            created_at: row.created_at.into(),
            last_used_at: row.last_used_at.map(Instant::from),
            expires_at: row.expires_at.map(Instant::from),
        })
    }
}

fn select(engine: crate::Engine, tail: impl crate::Fragment) -> crate::Sql<'static> {
    let sql = text!(
        "select k.id, k.name, k.prefix, k.scopes, k.target_kind, k.target_id, k.created_at, k.last_used_at,
                k.expires_at, u.id as owner_id, u.username as owner_name, u.role as owner_role,
                {} as owner_active
           from t_api_key k left join t_user u on u.id = k.owner_user_id {tail}", engine.flag("u.is_active"), tail);
    engine.sql(&sql).into_owned()
}

/// A predicate true of an agent's key — [`AdministeredKey::is_agents`] said in SQL, so that the integration
/// keys are paged by the statement and not cut from every key: the scopes column split on commas, and one
/// member that is `agent` once Java's `String.trim` (every character up to U+0020) has taken its ends.
/// **Exact, both ways**: `AGENT`, `agents`, `x-agent` or `\u{a0}agent` are not the agent scope to
/// `Scopes::read` and are not here; a key the SQL called an agent's would vanish from this screen, and one it
/// missed would be revocable here behind its agent's back (`tests/database.rs` holds the two readings equal
/// on hostile columns). The pattern is bound with [`agents_key_pattern`], never written in.
///
/// MySQL's `regexp_like` (ICU) and PostgreSQL's `~` (Spencer's ARE) spell a code point differently, and
/// PostgreSQL's `text` cannot hold U+0000 at all, so its class starts at U+0001; `'c'` makes MySQL's match
/// case-sensitive whatever the column's collation.
fn agents_key(engine: Engine) -> &'static str {
    match engine {
        Engine::MySql => "regexp_like(concat(',', coalesce(k.scopes, ''), ','), ?, 'c')",
        Engine::Postgres => "(',' || coalesce(k.scopes, '') || ',') ~ ?",
    }
}

fn agents_key_pattern(engine: Engine) -> String {
    let blank = match engine {
        Engine::MySql => r"[\x{0}-\x{20}]*",
        Engine::Postgres => r"[\x01-\x20]*",
    };
    format!(",{blank}{}{blank},", ApiKeyScope::Agent.wire_name())
}

/// Every key, agents' included, newest first — the whole table, which the screen no longer reads
/// ([`integration_keys`] pages it); the storage suite holds the paged read against it.
pub async fn list(db: &Database) -> Result<Vec<AdministeredKey>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(&select(engine, "order by k.created_at desc, k.id desc"))
            .fetch_all(pool)
            .await?
    });
    rows.into_iter().map(AdministeredKey::try_from).collect()
}

/// The integration keys — every key but an agent's — newest first: one page of them, or all of them
/// without a window. Paged by the statement, after the agents' keys are left out, so a page is never short.
pub async fn integration_keys(
    db: &Database,
    window: Option<ListWindow>,
) -> Result<Vec<AdministeredKey>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let tail = text!(
            "where not {} order by k.created_at desc, k.id desc{}",
            agents_key(engine),
            if window.is_some() {
                " limit ? offset ?"
            } else {
                ""
            }
        );
        let sql = select(engine, &tail);
        let mut query = sqlx::query_as::<_, Row>(&sql).bind(agents_key_pattern(engine));
        if let Some(window) = window {
            query = query
                .bind(i64::from(window.limit()))
                .bind(i64::from(window.offset()));
        }
        query.fetch_all(pool).await?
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

pub async fn insert(
    db: &Database,
    key: &NewKey<'_>,
    now: Instant,
    audit: &[Record],
) -> Result<Vec<Held>> {
    let (kind, target) = match key.restriction {
        Some(ScanTarget::Repository(id)) => (Some("repository"), Some(id.0)),
        Some(ScanTarget::Container(id)) => (Some("container"), Some(id.0)),
        None => (None, None),
    };
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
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
        .execute(&mut *transaction)
        .await?;
        // A credential issued commits with its entry, or neither does (A-4).
        let held = crate::audit::hold_all(&mut (&mut transaction).into(), audit, now).await?;
        transaction.commit().await?;
        Ok(held)
    })
}

/// Revokes by deleting the row: a "disabled" key something could re-enable by accident would be worse
/// than an absent one. The audit trail keeps the record, held with the deletion; `None`, no such key and
/// nothing written.
pub async fn delete(
    db: &Database,
    id: uuid::Uuid,
    audit: &[Record],
    now: Instant,
) -> Result<Option<Vec<Held>>> {
    rerun_on_eviction(|| delete_once(db, id, audit, now)).await
}

async fn delete_once(
    db: &Database,
    id: uuid::Uuid,
    audit: &[Record],
    now: Instant,
) -> Result<Option<Vec<Held>>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let done = sqlx::Executor::execute(
            &mut *transaction,
            sqlx::raw_sql(&engine.sql(&text!("delete from t_api_key where id = '{id}'", id))),
        )
        .await?;
        if done.rows_affected() == 0 {
            return Ok(None);
        }
        let held = crate::audit::hold_all(&mut (&mut transaction).into(), audit, now).await?;
        transaction.commit().await?;
        Ok(Some(held))
    })
}
