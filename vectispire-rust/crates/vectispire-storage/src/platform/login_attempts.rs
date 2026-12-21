//! The sign-in throttle's rows — `t_login_attempt`, one row per failure and counter — and the clients that
//! signed in to an account, `t_sign_in_client`: Java's `LoginAttemptRepository` and
//! `SignInClientRepository`. Every instance counts the same rows, so a guesser spreading attempts across
//! the instances behind a balancer meets one ceiling, not one per instance.
//!
//! **Each statement commits on its own**, as Java's `separately` template has it: a failure still
//! uncommitted when a concurrent attempt counts is a failure that attempt does not see — the race itself.

use crate::Stored as _;
use crate::eviction::rerun_on_eviction;
use crate::text;
use crate::{Database, Result, on};
use uuid::Uuid;
use vectispire_kernel::instant::Instant;

/// Writes one failure under each key, in one transaction, and answers the rows' ids — the attempt's
/// reservation, which a success or a refusal takes back ([`release`]).
pub async fn reserve(db: &Database, keys: &[String], now: Instant) -> Result<Vec<String>> {
    rerun_on_eviction(|| async {
        let ids: Vec<String> = keys.iter().map(|_| Uuid::new_v4().to_string()).collect();
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            for (id, key) in ids.iter().zip(keys) {
                sqlx::query(&engine.sql(
                    "insert into t_login_attempt (id, counter_key, occurred_at) values (?, ?, ?)",
                ))
                .bind(id)
                .bind(key)
                .bind(now.offset_date_time())
                .execute(&mut *transaction)
                .await?;
            }
            transaction.commit().await?;
            Ok::<_, sqlx::Error>(())
        })?;
        Ok(ids)
    })
    .await
}

#[derive(sqlx::FromRow)]
struct Occurrence {
    id: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    occurred_at: Instant,
}

/// `findByCounterKeyAndOccurredAtAfter`: the failures under `key` after `after`, but the attempt's own
/// (`excluding`) — each attempt counts those written before it.
pub async fn occurrences(
    db: &Database,
    key: &str,
    after: Instant,
    excluding: &[String],
) -> Result<Vec<Instant>> {
    let rows: Vec<Occurrence> = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            sqlx::query_as::<_, Occurrence>(&engine.sql(
                "select id, occurred_at from t_login_attempt where counter_key = ? and occurred_at > ?",
            ))
            .bind(key)
            .bind(after.offset_date_time())
            .fetch_all(pool)
            .await
        })
        .stored()
    })
    .await?;
    // `char(36)` comes back blank-padded on PostgreSQL only past its width; trimmed all the same.
    Ok(rows
        .into_iter()
        .filter(|row| !excluding.iter().any(|own| own == row.id.trim()))
        .map(|row| row.occurred_at)
        .collect())
}

/// Takes a reservation's rows back — a refused attempt, or one that was no failure. One statement; an
/// empty list asks nothing (an empty `in ()` is refused by one engine and matches nothing on the other).
pub async fn release(db: &Database, ids: &[String]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    rerun_on_eviction(|| async {
        let placeholders = crate::marks(ids.len());
        on!(db, |pool, engine| {
            let sql = text!(
                "delete from t_login_attempt where id in ({placeholders})",
                placeholders
            );
            let statement = engine.sql(&sql);
            let mut query = sqlx::query(&statement);
            for id in ids {
                query = query.bind(id);
            }
            query.execute(pool).await?;
            Ok(())
        })
    })
    .await
}

/// `deleteByCounterKey`: a counter emptied — what a right password proves, or a right code.
pub async fn clear(db: &Database, key: &str) -> Result<u64> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            Ok(
                sqlx::query(&engine.sql("delete from t_login_attempt where counter_key = ?"))
                    .bind(key)
                    .execute(pool)
                    .await?
                    .rows_affected(),
            )
        })
    })
    .await
}

/// `existsByClientKeyAndLastSignedInAtAfter`: whether this client signed in to the account after `after`.
pub async fn is_known_client(db: &Database, client_key: &str, after: Instant) -> Result<bool> {
    let found: Option<i64> = rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            sqlx::query_scalar(&engine.sql(&text!(
                "select {} from t_sign_in_client where client_key = ? and last_signed_in_at > ?",
                engine.as_bigint("1")
            )))
            .bind(client_key)
            .bind(after.offset_date_time())
            .fetch_optional(pool)
            .await
        })
        .stored()
    })
    .await?;
    Ok(found.is_some())
}

/// Records the client a session was just opened for: the row refreshed — every sign-in from a usual place —
/// or written. Two sign-ins inserting the same key at once are the same record: the second's refusal by
/// the primary key is not an error.
pub async fn remember_client(
    db: &Database,
    client_key: &str,
    account: i64,
    now: Instant,
) -> Result<()> {
    rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let touched = sqlx::query(
                &engine
                    .sql("update t_sign_in_client set last_signed_in_at = ? where client_key = ?"),
            )
            .bind(now.offset_date_time())
            .bind(client_key)
            .execute(pool)
            .await?
            .rows_affected();
            if touched > 0 {
                return Ok(());
            }
            match sqlx::query(&engine.sql(
                "insert into t_sign_in_client (client_key, account_id, last_signed_in_at) values (?, ?, ?)",
            ))
            .bind(client_key)
            .bind(account)
            .bind(now.offset_date_time())
            .execute(pool)
            .await
            {
                Err(sqlx::Error::Database(error)) if error.is_unique_violation() => Ok(()),
                other => other.map(|_| ()).stored(),
            }
        })
    })
    .await
}
