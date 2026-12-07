//! The document signing key's internal rows of `t_setting` — Java's `SettingsService.internalValue`,
//! `storeInternalIfAbsent` and `resealInternal`, for `vectispire_domain::signing`'s three keys only: no
//! catalogue setting can be written through here.
//!
//! **Insert-if-absent, never overwrite.** Two instances starting together can each generate a key: the
//! first insert wins, the second writes nothing and reads back the row that won. A merge would replace the
//! key an instance already signs with. **A re-seal is conditional** on the value read: of two instances
//! re-sealing or recording a rotation together, one writes, the other re-reads.

use crate::{Database, Engine, Result, on};
use vectispire_domain::signing::{KNOWN_KEYS, SEALED_KNOWN_KEYS, STORED_KEY};

/// One of the signing key's rows. A type, so that nothing else in `t_setting` is reachable from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    /// The generated private key, sealed.
    StoredKey,
    /// The record of published keys, sealed.
    SealedRecord,
    /// The unsealed record of a pre-1.0 build: read only.
    UnsealedRecord,
}

impl Row {
    const fn key(self) -> &'static str {
        match self {
            Self::StoredKey => STORED_KEY,
            Self::SealedRecord => SEALED_KNOWN_KEYS,
            Self::UnsealedRecord => KNOWN_KEYS,
        }
    }
}

/// The row's value; `None` without a row.
pub async fn read(db: &Database, row: Row) -> Result<Option<String>> {
    crate::settings::get(db, row.key()).await
}

/// Stores `value` unless the row exists; `true` when this call wrote it. Never the unsealed record.
pub async fn store_if_absent(db: &Database, row: Row, value: &str) -> Result<bool> {
    if row == Row::UnsealedRecord {
        return Ok(false);
    }
    on!(db, |pool, engine| {
        let insert = match engine {
            Engine::MySql => "insert ignore into t_setting (`key`, value) values (?, ?)",
            Engine::Postgres => {
                "insert into t_setting (\"key\", value) values ($1, $2) on conflict (\"key\") do nothing"
            }
        };
        let written = sqlx::query(insert)
            .bind(row.key())
            .bind(value)
            .execute(pool)
            .await?
            .rows_affected();
        Ok(written == 1)
    })
}

/// Replaces the row's value only while it still holds `expected`; `true` when this call wrote it.
pub async fn replace(db: &Database, row: Row, expected: &str, value: &str) -> Result<bool> {
    if row == Row::UnsealedRecord {
        return Ok(false);
    }
    on!(db, |pool, engine| {
        let written = sqlx::query(
            &engine.sql("update t_setting set value = ? where `key` = ? and value = ?"),
        )
        .bind(value)
        .bind(row.key())
        .bind(expected)
        .execute(pool)
        .await?
        .rows_affected();
        Ok(written == 1)
    })
}
