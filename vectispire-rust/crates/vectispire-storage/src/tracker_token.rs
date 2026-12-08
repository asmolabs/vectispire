//! What is known and said of the tracker token — `TrackerTokenState`'s internal rows of `t_setting`
//! (`ticket_token_reported_expiry`, `_refused`, `_checked_at`, `_announced`), outside the catalogue: what the
//! tracker said is not a setting anybody writes.
//!
//! **The announcement is a conditional update**: of two instances noticing the same change, the one whose
//! update finds the row still holding what it read announces it — and queues the alert's audit entry in the
//! same transaction, so the record that it was said and what it causes commit together.

use crate::{Database, Engine, InTransaction, Result, on, within};
use vectispire_domain::instant::Instant;
use vectispire_domain::outbox::Outgoing;
use vectispire_domain::tickets::token::ANNOUNCED;

/// The row's value, `None` without a row.
pub async fn internal(db: &Database, key: &str) -> Result<Option<String>> {
    crate::settings::get(db, key).await
}

/// Writes an internal row.
pub async fn set_internal(db: &Database, key: &str, value: &str) -> Result<()> {
    crate::settings::put(db, key, value).await
}

/// What was last announced; the row created empty — "nothing said" — when there is none, since the
/// conditional update needs a row to arbitrate on.
pub async fn announced(db: &Database) -> Result<String> {
    if let Some(stored) = internal(db, ANNOUNCED).await? {
        return Ok(stored);
    }
    on!(db, |pool, engine| {
        let insert = match engine {
            Engine::MySql => "insert ignore into t_setting (`key`, value) values (?, '')",
            Engine::Postgres => {
                "insert into t_setting (\"key\", value) values ($1, '') on conflict (\"key\") do nothing"
            }
        };
        sqlx::query(insert).bind(ANNOUNCED).execute(pool).await?;
    });
    Ok(internal(db, ANNOUNCED).await?.unwrap_or_default())
}

/// Moves what was announced from `expected` to `current` and queues `alerts` — the audit entry and one
/// message per channel, committing with the record that they were said — `false`, nothing written, when
/// another instance said it first or something moved since the read.
pub async fn announce(
    db: &Database,
    expected: &str,
    current: &str,
    alerts: &[Outgoing],
    now: Instant,
) -> Result<bool> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let said = announce_in(
            &mut (&mut transaction).into(),
            expected,
            current,
            alerts,
            now,
        )
        .await?;
        if said {
            transaction.commit().await?;
        }
        Ok(said)
    })
}

async fn announce_in(
    tx: &mut InTransaction<'_, '_>,
    expected: &str,
    current: &str,
    alerts: &[Outgoing],
    now: Instant,
) -> Result<bool> {
    let moved = within!(tx, |connection, engine| {
        sqlx::query(
            &engine
                .sql("update t_setting set value = ? where `key` = ? and coalesce(value, '') = ?"),
        )
        .bind(current)
        .bind(ANNOUNCED)
        .bind(expected)
        .execute(&mut *connection)
        .await?
        .rows_affected()
    });
    if moved != 1 {
        return Ok(false);
    }
    for alert in alerts {
        crate::outbox::enqueue_in(reborrow(tx), alert, None, now).await?;
    }
    Ok(true)
}

/// The caller's transaction again, for a callee that takes it by value.
fn reborrow<'a, 'c>(tx: &'a mut InTransaction<'_, 'c>) -> InTransaction<'a, 'c> {
    match tx {
        InTransaction::MySql(transaction) => InTransaction::MySql(transaction),
        InTransaction::Postgres(transaction) => InTransaction::Postgres(transaction),
    }
}
