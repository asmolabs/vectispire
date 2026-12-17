//! Sessions (`t_session`). The key is the token's SHA-256: the table holds no usable token. A session is
//! named to its owner by `public_id`, never by that key ([`SessionId`]).

use crate::eviction::rerun_on_eviction;
use crate::{Database, Result, StorageError, flag, on};
use vectispire_domain::session::{Assurance, LiveSession};
use vectispire_kernel::ids::{SessionId, UserId};
use vectispire_kernel::instant::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub token_hash: String,
    /// What the screen names it by.
    pub id: SessionId,
    pub user_id: i64,
    pub created_at: Instant,
    pub last_seen_at: Instant,
    pub expires_at: Instant,
    /// What the sign-in that opened it proved.
    pub assurance: Assurance,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    token_hash: String,
    public_id: String,
    user_id: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    last_seen_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    expires_at: Instant,
    second_factor: i64,
}

/// A stored id that is not one is reported, never matched loosely.
fn session_id(raw: &str) -> Result<SessionId> {
    SessionId::parse(raw)
        .map_err(|_| StorageError::Corrupt(format!("a session's public id is {raw:?}")))
}

impl TryFrom<SessionRow> for Session {
    type Error = StorageError;

    fn try_from(row: SessionRow) -> Result<Self> {
        Ok(Self {
            id: session_id(&row.public_id)?,
            token_hash: row.token_hash,
            user_id: row.user_id,
            created_at: row.created_at,
            last_seen_at: row.last_seen_at,
            expires_at: row.expires_at,
            assurance: Assurance::from_flag(flag(row.second_factor)),
        })
    }
}

/// What a new session records about where it came from.
#[derive(Debug, Clone, Copy)]
pub struct Origin<'a> {
    pub user_agent: Option<&'a str>,
    pub ip_address: Option<&'a str>,
}

pub async fn insert(db: &Database, session: &Session, origin: Origin<'_>) -> Result<()> {
    use vectispire_kernel::text::truncate_utf16;
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            sqlx::query(&engine.sql(
                "insert into t_session (token_hash, public_id, user_id, created_at, last_seen_at, expires_at, user_agent, ip_address, second_factor)
                 values (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ))
            .bind(&session.token_hash)
            .bind(session.id.as_str())
            .bind(session.user_id)
            .bind(session.created_at.offset_date_time())
            .bind(session.last_seen_at.offset_date_time())
            .bind(session.expires_at.offset_date_time())
            .bind(origin.user_agent.map(|v| truncate_utf16(v, 255)))
            .bind(origin.ip_address.map(|v| truncate_utf16(v, 64)))
            .bind(session.assurance.second_factor())
            .execute(pool)
            .await?;
            Ok(())
        })
    })
    .await
}

/// The prefix of a single sign-on hand-off's key (`vectispire_crypto::handoff_hash_of`): hand-offs share this
/// table with sessions, under keys no session hash can take.
pub(crate) const HANDOFF: &str = "handoff:%";

/// The session stored under `token_hash` — **never a hand-off**, whatever hash is asked for: a hand-off is
/// traded once through the exchange, and is no bearer token.
pub async fn find(db: &Database, token_hash: &str) -> Result<Option<Session>> {
    let row = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(sqlx::query_as::<_, SessionRow>(&engine.sql(&format!(
                "select token_hash, public_id, user_id, created_at, last_seen_at, expires_at, {} as second_factor
                   from t_session where token_hash = ? and token_hash not like ?",
                engine.flag("second_factor")
            )))
            .bind(token_hash)
            .bind(HANDOFF)
            .fetch_optional(pool)
            .await?)
        })
    })
    .await?;
    row.map(Session::try_from).transpose()
}

#[derive(sqlx::FromRow)]
struct LiveRow {
    public_id: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    last_seen_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    expires_at: Instant,
    user_agent: Option<String>,
    ip_address: Option<String>,
}

/// The account's live sessions, the newest first — neither expired (`expires_at`) nor idle past
/// `idle_since`, and **never a hand-off**, which is no session. Nothing that opens one is read: the hash
/// stays in the table.
pub async fn live(
    db: &Database,
    user_id: UserId,
    now: Instant,
    idle_since: Instant,
) -> Result<Vec<LiveSession>> {
    let rows = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(sqlx::query_as::<_, LiveRow>(&engine.sql(
                "select public_id, created_at, last_seen_at, expires_at, user_agent, ip_address from t_session
                  where user_id = ? and token_hash not like ? and expires_at > ? and last_seen_at > ?
                  order by created_at desc, public_id",
            ))
            .bind(user_id.0)
            .bind(HANDOFF)
            .bind(now.offset_date_time())
            .bind(idle_since.offset_date_time())
            .fetch_all(pool)
            .await?)
        })
    })
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(LiveSession {
                id: session_id(&row.public_id)?,
                created_at: row.created_at,
                last_seen_at: row.last_seen_at,
                expires_at: row.expires_at,
                client_address: row.ip_address,
                user_agent: row.user_agent,
            })
        })
        .collect()
}

/// Ends the account's session named `id`, **answering whether it did**: an id of another account's session
/// — or of a hand-off — ends nothing, and the route answers that as an absence.
pub async fn end(db: &Database, user_id: UserId, id: &SessionId) -> Result<bool> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = sqlx::query(&engine.sql(
                "delete from t_session where user_id = ? and public_id = ? and token_hash not like ?",
            ))
            .bind(user_id.0)
            .bind(id.as_str())
            .bind(HANDOFF)
            .execute(pool)
            .await?;
            Ok(done.rows_affected() == 1)
        })
    })
    .await
}

pub async fn touch(db: &Database, token_hash: &str, now: Instant) -> Result<()> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            sqlx::query(&engine.sql("update t_session set last_seen_at = ? where token_hash = ?"))
                .bind(now.offset_date_time())
                .bind(token_hash)
                .execute(pool)
                .await?;
            Ok(())
        })
    })
    .await
}

/// Signing out deletes the row: a tab left open elsewhere is signed out too.
pub async fn delete(db: &Database, token_hash: &str) -> Result<()> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            sqlx::query(&engine.sql("delete from t_session where token_hash = ?"))
                .bind(token_hash)
                .execute(pool)
                .await?;
            Ok(())
        })
    })
    .await
}

/// Every session of the account but `keep`. Two statements rather than `? is null or …`: an
/// untyped null parameter is a type error on PostgreSQL.
pub async fn delete_others(db: &Database, user_id: UserId, keep: Option<&str>) -> Result<u64> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = match keep {
                Some(kept) => {
                    sqlx::query(
                        &engine.sql("delete from t_session where user_id = ? and token_hash <> ?"),
                    )
                    .bind(user_id.0)
                    .bind(kept)
                    .execute(pool)
                    .await?
                }
                None => {
                    sqlx::query(&engine.sql("delete from t_session where user_id = ?"))
                        .bind(user_id.0)
                        .execute(pool)
                        .await?
                }
            };
            Ok(done.rows_affected())
        })
    })
    .await
}

/// A single sign-on's hand-off as stored: whose, since when, and from where — the session it is traded
/// for is recorded as opened from there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handoff {
    pub user_id: i64,
    pub created_at: Instant,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    /// What the provider stated, carried into the session it is traded for.
    pub assurance: Assurance,
}

#[derive(sqlx::FromRow)]
struct HandoffRow {
    user_id: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
    user_agent: Option<String>,
    ip_address: Option<String>,
    second_factor: i64,
}

/// The hand-off stored under `hash` — `handoff_hash_of`'s key, `handoff:` and Base64, which no session hash
/// (64 hexadecimal characters) can be; and a session's row is never read as one.
pub async fn handoff(db: &Database, hash: &str) -> Result<Option<Handoff>> {
    let row = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(sqlx::query_as::<_, HandoffRow>(&engine.sql(&format!(
                "select user_id, created_at, user_agent, ip_address, {} as second_factor from t_session
                  where token_hash = ? and token_hash like ?",
                engine.flag("second_factor")
            )))
            .bind(hash)
            .bind(HANDOFF)
            .fetch_optional(pool)
            .await?)
        })
    })
    .await?;
    Ok(row.map(|row| Handoff {
        user_id: row.user_id,
        created_at: row.created_at,
        user_agent: row.user_agent,
        ip_address: row.ip_address,
        assurance: Assurance::from_flag(flag(row.second_factor)),
    }))
}

/// Deletes the row, **answering whether this call did**: of two exchanges of one hand-off, only the one
/// whose delete removed it gets a session.
pub async fn consume(db: &Database, hash: &str) -> Result<bool> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = sqlx::query(
                &engine.sql("delete from t_session where token_hash = ? and token_hash like ?"),
            )
            .bind(hash)
            .bind(HANDOFF)
            .execute(pool)
            .await?;
            Ok(done.rows_affected() == 1)
        })
    })
    .await
}
