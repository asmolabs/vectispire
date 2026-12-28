//! The shared request counters, `t_rate_window` — Java's `RateWindowRepository`, one row per limited
//! subject and fixed window (`vectispire_domain::rate_window`). The closed ones go with the
//! authentication purge (`retention::AuthTable::RateWindows`).
//!
//! **One transaction, two statements, and the hit's own position.** The upsert creates the window's row
//! or increments it, atomically, and holds its row lock until commit; the read that follows in the same
//! transaction therefore sees this hit's count and nobody else's. Java ran an update, an insert the
//! primary key arbitrated, a second update on a lost insert and a read, each committing on its own: the
//! read could see hits made after its own and refuse a request that was within the ceiling.

use crate::text;
use crate::{Database, Engine, Result, StorageError, is_lock_failure, on};
use vectispire_domain::rate_window::Window;

/// How often a deadlock between two first hits is retried before the failure is the caller's.
const ATTEMPTS: usize = 3;

/// Counts one hit in `window` and answers its position — 1 for the window's first.
pub async fn hit(db: &Database, window: &Window) -> Result<u32> {
    let mut attempt = 1;
    loop {
        match hit_once(db, window).await {
            Err(StorageError::Database(error)) if is_lock_failure(&error) && attempt < ATTEMPTS => {
                attempt += 1;
            }
            outcome => return outcome,
        }
    }
}

/// The upsert is the one statement whose spelling the engines do not share.
const fn upsert(engine: Engine) -> &'static str {
    match engine {
        Engine::MySql => {
            "insert into t_rate_window (window_key, hits, expires_at) values (?, 1, ?)
             on duplicate key update hits = hits + 1"
        }
        Engine::Postgres => {
            "insert into t_rate_window (window_key, hits, expires_at) values (?, 1, ?)
             on conflict (window_key) do update set hits = t_rate_window.hits + 1"
        }
    }
}

/// One attempt: a function of its own, so that a `?` inside `on!` leaves it and not the retry loop.
async fn hit_once(db: &Database, window: &Window) -> Result<u32> {
    let hits: i64 = on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        sqlx::query(&engine.sql(upsert(engine)))
            .bind(window.key())
            .bind(window.closes().offset_date_time())
            .execute(&mut *transaction)
            .await?;
        let hits: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_rate_window where window_key = ?",
            engine.as_bigint("hits")
        )))
        .bind(window.key())
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok::<_, sqlx::Error>(hits)
    })?;
    u32::try_from(hits)
        .map_err(|_| StorageError::Corrupt(format!("t_rate_window: {hits} hits in one window")))
}
