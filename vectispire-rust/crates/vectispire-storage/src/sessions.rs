//! Sessions (`t_session`). The key is the token's SHA-256: the table holds no usable token.

use crate::{Database, Result, on};
use vectispire_domain::instant::Instant;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Session {
    pub token_hash: String,
    pub user_id: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub created_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub last_seen_at: Instant,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub expires_at: Instant,
}

/// What a new session records about where it came from.
#[derive(Debug, Clone, Copy)]
pub struct Origin<'a> {
    pub user_agent: Option<&'a str>,
    pub ip_address: Option<&'a str>,
}

pub async fn insert(db: &Database, session: &Session, origin: Origin<'_>) -> Result<()> {
    use vectispire_domain::text::truncate_utf16;
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_session (token_hash, user_id, created_at, last_seen_at, expires_at, user_agent, ip_address)
             values (?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&session.token_hash)
        .bind(session.user_id)
        .bind(session.created_at.offset_date_time())
        .bind(session.last_seen_at.offset_date_time())
        .bind(session.expires_at.offset_date_time())
        .bind(origin.user_agent.map(|v| truncate_utf16(v, 255)))
        .bind(origin.ip_address.map(|v| truncate_utf16(v, 64)))
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// The prefix of a single sign-on hand-off's key (`vectispire_crypto::handoff_hash_of`): hand-offs share this
/// table with sessions, under keys no session hash can take.
const HANDOFF: &str = "handoff:%";

/// The session stored under `token_hash` — **never a hand-off**, whatever hash is asked for: a hand-off is
/// traded once through the exchange, and is no bearer token.
pub async fn find(db: &Database, token_hash: &str) -> Result<Option<Session>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, Session>(&engine.sql(
            "select token_hash, user_id, created_at, last_seen_at, expires_at from t_session
              where token_hash = ? and token_hash not like ?",
        ))
        .bind(token_hash)
        .bind(HANDOFF)
        .fetch_optional(pool)
        .await?)
    })
}

pub async fn touch(db: &Database, token_hash: &str, now: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("update t_session set last_seen_at = ? where token_hash = ?"))
            .bind(now.offset_date_time())
            .bind(token_hash)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// Signing out deletes the row: a tab left open elsewhere is signed out too.
pub async fn delete(db: &Database, token_hash: &str) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("delete from t_session where token_hash = ?"))
            .bind(token_hash)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// Every session of the account but `keep`. Two statements rather than `? is null or …`: an
/// untyped null parameter is a type error on PostgreSQL.
pub async fn delete_others(db: &Database, user_id: i64, keep: Option<&str>) -> Result<u64> {
    on!(db, |pool, engine| {
        let done = match keep {
            Some(kept) => {
                sqlx::query(
                    &engine.sql("delete from t_session where user_id = ? and token_hash <> ?"),
                )
                .bind(user_id)
                .bind(kept)
                .execute(pool)
                .await?
            }
            None => {
                sqlx::query(&engine.sql("delete from t_session where user_id = ?"))
                    .bind(user_id)
                    .execute(pool)
                    .await?
            }
        };
        Ok(done.rows_affected())
    })
}

/// A single sign-on's hand-off as stored: whose, since when, and from where — the session it is traded
/// for is recorded as opened from there.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Handoff {
    pub user_id: i64,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub created_at: Instant,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
}

/// The hand-off stored under `hash` — `handoff_hash_of`'s key, `handoff:` and Base64, which no session hash
/// (64 hexadecimal characters) can be; and a session's row is never read as one.
pub async fn handoff(db: &Database, hash: &str) -> Result<Option<Handoff>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, Handoff>(&engine.sql(
            "select user_id, created_at, user_agent, ip_address from t_session where token_hash = ? and token_hash like ?",
        ))
        .bind(hash)
        .bind(HANDOFF)
        .fetch_optional(pool)
        .await?)
    })
}

/// Deletes the row, **answering whether this call did**: of two exchanges of one hand-off, only the one
/// whose delete removed it gets a session.
pub async fn consume(db: &Database, hash: &str) -> Result<bool> {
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
}
