//! Settings (`t_setting`).
//!
//! **Absent is not empty.** No row means the catalogue's default; a row holding `""` means an
//! operator cleared the value on purpose. Substituting the default for the second is how a
//! cleared webhook URL comes back to life — so [`get`] answers the two apart.

use crate::{Database, Engine, Result, on};

/// `None`: no row. `Some("")`: a row, cleared.
pub async fn get(db: &Database, key: &str) -> Result<Option<String>> {
    on!(db, |pool, engine| {
        let row: Option<Option<String>> =
            sqlx::query_scalar(&engine.sql("select value from t_setting where `key` = ?"))
                .bind(key)
                .fetch_optional(pool)
                .await?;
        Ok(row.map(Option::unwrap_or_default))
    })
}

pub async fn put(db: &Database, key: &str, value: &str) -> Result<()> {
    on!(db, |pool, engine| {
        let upsert = match engine {
            Engine::MySql => {
                "insert into t_setting (`key`, value) values (?, ?) on duplicate key update value = values(value)"
            }
            Engine::Postgres => {
                "insert into t_setting (\"key\", value) values ($1, $2) on conflict (\"key\") do update set value = excluded.value"
            }
        };
        sqlx::query(upsert)
            .bind(key)
            .bind(value)
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// Replaces `key`'s value only while it still holds `expected` — a sealed setting re-sealed by `vectispire
/// reseal-secrets`, never over a value saved since it was read; `true` when this call wrote it.
pub async fn replace(db: &Database, key: &str, expected: &str, value: &str) -> Result<bool> {
    crate::eviction::rerun_on_eviction(|| async move {
        on!(db, |pool, engine| {
            let written = sqlx::query(
                &engine.sql("update t_setting set value = ? where `key` = ? and value = ?"),
            )
            .bind(value)
            .bind(key)
            .bind(expected)
            .execute(pool)
            .await?
            .rows_affected();
            Ok(written == 1)
        })
    })
    .await
}
