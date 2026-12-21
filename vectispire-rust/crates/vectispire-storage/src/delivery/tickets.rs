//! What the tracker webhook reads and writes — the replay table (`t_webhook_delivery`), the issues
//! carrying a reference (`IssueRepository.findByTicketRefOrIid`) and a tracker's switch (`t_integration`).
//! The triage it queues is [`crate::triage::request`]'s.

use crate::Stored as _;
use crate::text;
use crate::{Database, Result, flag, on};
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::TicketedIssue;
use vectispire_kernel::instant::Instant;

/// Whether a delivery's body was new.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remembered {
    /// Recorded now: act on it.
    New,
    /// Already recorded — a replay, or the tracker's own redelivery.
    Seen,
}

/// Forgets the bodies received before `cutoff`.
pub async fn forget_deliveries_before(db: &Database, cutoff: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql("delete from t_webhook_delivery where received_at < ?"))
            .bind(cutoff.offset_date_time())
            .execute(pool)
            .await?;
        Ok(())
    })
}

/// Records a body by its hash, once. **The row is asked for rather than the error's kind trusted**: the
/// insert fails for more than a duplicate — a lock timeout, a dropped connection — and a database that is
/// down is not a replay.
pub async fn remember_delivery(
    db: &Database,
    hash: &str,
    provider: TicketProvider,
    at: Instant,
) -> Result<Remembered> {
    let inserted: Result<()> = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "insert into t_webhook_delivery (body_hash, provider, received_at) values (?, ?, ?)",
        ))
        .bind(hash)
        .bind(provider.wire_name())
        .bind(at.offset_date_time())
        .execute(pool)
        .await
        .map(|_| ())
        .stored()
    });
    match inserted {
        Ok(()) => Ok(Remembered::New),
        Err(refused) => {
            let seen: Option<i64> = on!(db, |pool, engine| {
                sqlx::query_scalar(&engine.sql(&text!(
                    "select {} from t_webhook_delivery where body_hash = ?",
                    engine.as_bigint("1")
                )))
                .bind(hash)
                .fetch_optional(pool)
                .await?
            });
            match seen {
                Some(_) => Ok(Remembered::Seen),
                None => Err(refused),
            }
        }
    }
}

#[derive(sqlx::FromRow)]
struct TicketedRow {
    id: i64,
    ticket_url: Option<String>,
    triage_status: Option<String>,
}

/// Every issue carrying the reference, as stored or behind the `#` GitLab and GitHub references are
/// kept with — oldest first. A list: one ticket may stand for several findings.
pub async fn issues_with_ticket(db: &Database, reference: &str) -> Result<Vec<TicketedIssue>> {
    let rows: Vec<TicketedRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, ticket_url, triage_status from t_issue where ticket_ref = ? or ticket_ref = ? order by id",
        ))
        .bind(reference)
        .bind(format!("#{reference}"))
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| TicketedIssue {
            id: row.id,
            ticket_url: row.ticket_url,
            triage_status: row.triage_status,
        })
        .collect())
}

/// Whether the integration a key names is on. **No row is off** (decision 0040 §5).
pub async fn integration_enabled(db: &Database, key: &str) -> Result<bool> {
    on!(db, |pool, engine| {
        let enabled: Option<i64> = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_integration where integration_key = ?",
            engine.flag("enabled")
        )))
        .bind(key)
        .fetch_optional(pool)
        .await?;
        Ok(enabled.is_some_and(flag))
    })
}
