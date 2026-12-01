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
