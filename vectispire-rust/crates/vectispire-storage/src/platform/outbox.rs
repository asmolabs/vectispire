//! `t_outbox_message`: messages written in the transaction of the state they describe, and relayed
//! later — Java's `OutboxService` and its repository. The rows are a data contract with Java's relay.

use crate::text;
use crate::{Database, InTransaction, Result, on, within};
use vectispire_domain::outbox::{Outgoing, Status};
use vectispire_kernel::instant::Instant;

/// Adds a message to **the caller's open transaction** — never one of its own: committed apart, it
/// would announce what a rollback then removed, or be lost by the very crash it exists to survive.
///
/// The message's id is stamped into the payload as `message_id`, after its own fields, as Java's
/// relay stamps it: delivery is at least once, and the receiver is where a repeat is recognised.
///
pub async fn enqueue_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    message: &Outgoing,
    team_id: Option<i64>,
    now: Instant,
) -> Result<uuid::Uuid> {
    let id = uuid::Uuid::new_v4();
    let body = message.stamped(&id.to_string());
    let mut transaction = transaction.into();
    within!(&mut transaction, |connection, engine| {
        sqlx::query(&engine.sql(
            "insert into t_outbox_message (id, message_type, payload, team_id, status, attempts, next_attempt_at, last_error,
                                           created_at, sent_at)
             values (?, ?, ?, ?, ?, 0, null, null, ?, null)",
        ))
        .bind(id.to_string())
        .bind(message.message_type())
        .bind(&body)
        .bind(team_id)
        .bind(Status::Pending.wire_name())
        .bind(now.offset_date_time())
        .execute(connection)
        .await?;
    });
    Ok(id)
}

/// A message due for an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: String,
    pub message_type: String,
    pub payload: String,
    pub team_id: Option<i64>,
    pub attempts: i32,
}

/// The pending messages due by `at`, oldest first — **of the types this relay can deliver only**. A
/// type it does not know is left to a relay that does: on an installation where Java's control plane
/// still runs beside this one, taking its scan notifications only to fail them would spend their
/// attempts and abandon them.
pub async fn due(db: &Database, types: &[&str], at: Instant, limit: i64) -> Result<Vec<Message>> {
    if types.is_empty() {
        return Ok(Vec::new());
    }
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        message_type: String,
        payload: String,
        team_id: Option<i64>,
        attempts: i32,
    }
    let text = text!(
        "select id, message_type, payload, team_id, attempts from t_outbox_message
          where status = ? and (next_attempt_at is null or next_attempt_at <= ?) and message_type in ({})
          order by created_at asc, id asc limit {limit}", crate::marks(types.len()), limit);
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, Row>(&sql)
            .bind(Status::Pending.wire_name())
            .bind(at.offset_date_time());
        for kind in types {
            query = query.bind(*kind);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|r| Message {
            id: r.id.trim_end().to_owned(),
            message_type: r.message_type,
            payload: r.payload,
            team_id: r.team_id,
            attempts: r.attempts,
        })
        .collect())
}

/// Claims a due message for `until`: every instance reads the same due rows, and without the claim
/// each of them delivered each message. `false` when another instance took it first.
pub async fn claim(db: &Database, id: &str, at: Instant, until: Instant) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_outbox_message set next_attempt_at = ?
              where id = ? and status = ? and (next_attempt_at is null or next_attempt_at <= ?)",
        ))
        .bind(until.offset_date_time())
        .bind(id)
        .bind(Status::Pending.wire_name())
        .bind(at.offset_date_time())
        .execute(pool)
        .await?;
        Ok(done.rows_affected() > 0)
    })
}

/// Settles an attempt that did not deliver: pending again from `next`, or failed for good.
pub async fn record_attempt(
    db: &Database,
    id: &str,
    attempts: i32,
    error: &str,
    status: Status,
    next: Option<Instant>,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_outbox_message set attempts = ?, last_error = ?, status = ?, next_attempt_at = ? where id = ?",
        ))
        .bind(attempts)
        .bind(error)
        .bind(status.wire_name())
        .bind(next.map(Instant::offset_date_time))
        .bind(id)
        .execute(pool)
        .await?;
        Ok(())
    })
}

pub async fn mark_sent(db: &Database, id: &str, attempts: i32, at: Instant) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_outbox_message set attempts = ?, status = ?, sent_at = ?, next_attempt_at = null, last_error = null
              where id = ?",
        ))
        .bind(attempts)
        .bind(Status::Sent.wire_name())
        .bind(at.offset_date_time())
        .bind(id)
        .execute(pool)
        .await?;
        Ok(())
    })
}

/// Deletes the messages delivered before `cutoff`: the table is written on every scan.
pub async fn delete_sent_before(db: &Database, cutoff: Instant) -> Result<u64> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "delete from t_outbox_message where status = ? and sent_at is not null and sent_at < ?",
        ))
        .bind(Status::Sent.wire_name())
        .bind(cutoff.offset_date_time())
        .execute(pool)
        .await?;
        Ok(done.rows_affected())
    })
}
