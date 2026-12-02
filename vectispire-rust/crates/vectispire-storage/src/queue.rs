//! The scan queue's writes an agent's reports make (`t_scan`) — claimed scans are `scanning`, owned
//! by `claimed_by` (the worker's id), with a lease that lapses unless renewed.

use crate::{Database, Result, on};
use vectispire_domain::instant::Instant;
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::text::truncate_utf16;

/// `t_scan.error` holds this many characters at most.
const ERROR_MAX_LENGTH: usize = 2_000;

/// Pushes the lease of a scan the worker still owns to `until`; `false` when it does not own it any
/// more — the lease was taken over while it worked.
pub async fn renew_lease(
    db: &Database,
    scan_id: i64,
    worker: &str,
    until: Instant,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_scan set lease_expires_at = ? where id = ? and status = ? and claimed_by = ?",
        ))
        .bind(until.offset_date_time())
        .bind(scan_id)
        .bind(ScanStatus::Scanning.wire_name())
        .bind(worker)
        .execute(pool)
        .await?;
        Ok(done.rows_affected() > 0)
    })
}

/// The attempt a worker is running on a scan it owns, or `None`.
pub async fn held_attempt(db: &Database, scan_id: i64, worker: &str) -> Result<Option<i32>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(
            &engine
                .sql("select attempts from t_scan where id = ? and status = ? and claimed_by = ?"),
        )
        .bind(scan_id)
        .bind(ScanStatus::Scanning.wire_name())
        .bind(worker)
        .fetch_optional(pool)
        .await?)
    })
}

/// Lets go of a scan at the attempt the worker ran: back to `pending` not before a time, or `failed`.
/// **The condition read before is repeated by the statement**: between the two, the lease may have
/// lapsed and the scan been taken again — by this very worker, at the next attempt.
pub async fn release_attempt(
    db: &Database,
    scan_id: i64,
    worker: &str,
    attempt: i32,
    to: ScanStatus,
    error: &str,
    not_before: Option<Instant>,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let done = sqlx::query(&engine.sql(
            "update t_scan set status = ?, error = ?, claimed_by = null, claimed_at = null, lease_expires_at = null, not_before = ?
              where id = ? and status = ? and claimed_by = ? and attempts = ?",
        ))
        .bind(to.wire_name())
        .bind(truncate_utf16(error, ERROR_MAX_LENGTH))
        .bind(not_before.map(Instant::offset_date_time))
        .bind(scan_id)
        .bind(ScanStatus::Scanning.wire_name())
        .bind(worker)
        .bind(attempt)
        .execute(pool)
        .await?;
        Ok(done.rows_affected() > 0)
    })
}
