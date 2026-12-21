//! The scan queue's writes an agent's reports make (`t_scan`) — claimed scans are `scanning`, owned
//! by `claimed_by` (the worker's id), with a lease that lapses unless renewed.

use crate::SqlText;
use crate::text;
use crate::{Database, Result, StorageError, on};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::task::ImageReference;
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::truncate_utf16;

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
    crate::eviction::rerun_on_eviction(|| async {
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
    })
    .await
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
    crate::eviction::rerun_on_eviction(|| async {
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
    })
    .await
}

/// How many waiting scans one read of the claim's selection carries.
pub const PAGE: i64 = 256;

/// A pending scan in claim order: oldest first, then by id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub id: i64,
    /// `None` for an image scan.
    pub repository: Option<i64>,
    pub created_at: Instant,
}

/// The scans this worker holds **and is still renewing** — a lapsed lease is a scan nobody runs, and
/// counting it would keep a restarted agent from claiming until the reclaim ran.
pub async fn count_held(db: &Database, worker: &str, as_of: Instant) -> Result<i64> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(
            "select count(*) from t_scan
              where status = ? and claimed_by = ? and lease_expires_at is not null and lease_expires_at >= ?",
        ))
        .bind(ScanStatus::Scanning.wire_name())
        .bind(worker)
        .bind(as_of.offset_date_time())
        .fetch_one(pool)
        .await?)
    })
}

/// One page of the pending scans an agent with these labels may take, due by `as_of`, after
/// `after` in claim order. A scan requiring a label is offered only to an agent carrying it.
pub async fn candidates(
    db: &Database,
    labels: &[String],
    as_of: Instant,
    after: Option<Candidate>,
) -> Result<Vec<Candidate>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        repo_id: Option<i64>,
        created_at: time::OffsetDateTime,
    }
    // The labels are bound, one placeholder each; none at all is the unlabelled query, never an
    // empty `in ()`.
    let labelled = if labels.is_empty() {
        SqlText::from("required_agent_label is null")
    } else {
        text!(
            "(required_agent_label is null or required_agent_label in ({}))",
            crate::marks(labels.len())
        )
    };
    let resume = if after.is_some() {
        "and (created_at > ? or (created_at = ? and id > ?))"
    } else {
        ""
    };
    let text = text!(
        "select id, repo_id, created_at from t_scan
          where status = ? and {labelled} and (not_before is null or not_before <= ?) {resume}
          order by created_at asc, id asc limit {PAGE}",
        labelled,
        resume,
        PAGE
    );
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, Row>(&sql).bind(ScanStatus::Pending.wire_name());
        for label in labels {
            query = query.bind(label);
        }
        query = query.bind(as_of.offset_date_time());
        if let Some(last) = after {
            query = query
                .bind(last.created_at.offset_date_time())
                .bind(last.created_at.offset_date_time())
                .bind(last.id);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|row| Candidate {
            id: row.id,
            repository: row.repo_id,
            created_at: Instant::from(row.created_at),
        })
        .collect())
}

/// What one take behind the agent's lock came back with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// The scan, now this worker's, and the attempt the take counted.
    Scan { id: i64, attempt: i32 },
    /// The agent already runs its limit — counted behind the lock, so final — or no longer exists.
    Full,
    /// Every candidate was taken by somebody else meanwhile: worth another read.
    Lost,
}

/// Takes the first of `candidates` still pending for the agent, **unless it already runs `limit`**.
///
/// The count and the take commit together behind the agent's own row: two polls of one agent (two
/// processes sharing its key, two control planes) would otherwise both count below the limit and
/// both take. The lock is the transaction's first statement, which is also what makes the count
/// fresh on MySQL, whose REPEATABLE READ snapshot is fixed at the first plain read. The candidates
/// are read outside, by [`candidates`], for the same reason.
pub async fn take_within_limit(
    db: &Database,
    agent: AgentId,
    limit: i32,
    candidates: &[i64],
    now: Instant,
    lease_until: Instant,
) -> Result<Taken> {
    let worker = agent.to_string();
    let attempt = || async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            let locked =
                sqlx::query(&engine.sql("update t_agent set last_seen_at = ? where id = ?"))
                    .bind(now.offset_date_time())
                    .bind(&worker)
                    .execute(&mut *transaction)
                    .await?;
            if locked.rows_affected() == 0 {
                return Ok(Taken::Full);
            }
            let held: i64 = sqlx::query_scalar(&engine.sql(
                "select count(*) from t_scan
                  where status = ? and claimed_by = ? and lease_expires_at is not null and lease_expires_at >= ?",
            ))
            .bind(ScanStatus::Scanning.wire_name())
            .bind(&worker)
            .bind(now.offset_date_time())
            .fetch_one(&mut *transaction)
            .await?;
            if held >= i64::from(limit) {
                return Ok(Taken::Full);
            }
            for &candidate in candidates {
                // The wait is in the condition too: between the read and this take the scan may have
                // been taken, failed and requeued with a delay — still pending, and not due.
                let taken = sqlx::query(&engine.sql(
                    "update t_scan set status = ?, claimed_by = ?, claimed_at = ?, lease_expires_at = ?,
                                       attempts = attempts + 1, not_before = null
                      where id = ? and status = ? and (not_before is null or not_before <= ?)",
                ))
                .bind(ScanStatus::Scanning.wire_name())
                .bind(&worker)
                .bind(now.offset_date_time())
                .bind(lease_until.offset_date_time())
                .bind(candidate)
                .bind(ScanStatus::Pending.wire_name())
                .bind(now.offset_date_time())
                .execute(&mut *transaction)
                .await?;
                if taken.rows_affected() == 1 {
                    let attempt: i32 =
                        sqlx::query_scalar(&engine.sql("select attempts from t_scan where id = ?"))
                            .bind(candidate)
                            .fetch_one(&mut *transaction)
                            .await?;
                    transaction.commit().await?;
                    return Ok(Taken::Scan {
                        id: candidate,
                        attempt,
                    });
                }
            }
            Ok(Taken::Lost)
        })
    };
    match crate::eviction::rerun_on_eviction(attempt).await {
        // A competitor holding the row, spelled by the engine rather than by a zero row count: the
        // same event as losing the update, so another read.
        Err(StorageError::Database(error)) if crate::is_lock_failure(&error) => Ok(Taken::Lost),
        other => other,
    }
}

/// Takes one pending scan for a worker that is no row of `t_agent` — the control plane's built-in worker,
/// Java's `ScanQueue.claim`: how many it may take was counted before ([`count_held`]), by this process
/// alone, so there is no agent row to lock. The attempt the take counted, or `None` when somebody else took
/// the scan meanwhile — a zero row count, or the engine's lock failure, which is the same event spelt
/// differently.
pub async fn take(
    db: &Database,
    scan_id: i64,
    worker: &str,
    now: Instant,
    lease_until: Instant,
) -> Result<Option<i32>> {
    let attempt = || async {
        on!(db, |pool, engine| {
            let mut transaction = pool.begin().await?;
            // The wait is in the condition too: between the read and this take the scan may have been
            // taken, failed and requeued with a delay — still pending, and not due.
            let taken = sqlx::query(&engine.sql(
                "update t_scan set status = ?, claimed_by = ?, claimed_at = ?, lease_expires_at = ?,
                                   attempts = attempts + 1, not_before = null
                  where id = ? and status = ? and (not_before is null or not_before <= ?)",
            ))
            .bind(ScanStatus::Scanning.wire_name())
            .bind(worker)
            .bind(now.offset_date_time())
            .bind(lease_until.offset_date_time())
            .bind(scan_id)
            .bind(ScanStatus::Pending.wire_name())
            .bind(now.offset_date_time())
            .execute(&mut *transaction)
            .await?;
            if taken.rows_affected() != 1 {
                return Ok(None);
            }
            let attempts: i32 =
                sqlx::query_scalar(&engine.sql("select attempts from t_scan where id = ?"))
                    .bind(scan_id)
                    .fetch_one(&mut *transaction)
                    .await?;
            transaction.commit().await?;
            Ok(Some(attempts))
        })
    };
    match crate::eviction::rerun_on_eviction(attempt).await {
        Err(StorageError::Database(error)) if crate::is_lock_failure(&error) => Ok(None),
        other => other,
    }
}

/// Puts back a scan claimed for an agent that never received it — the attempt stays counted, or a
/// scan that keeps going undelivered would circulate for ever.
pub async fn requeue(db: &Database, scan_id: i64, worker: &str) -> Result<bool> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = sqlx::query(&engine.sql(
                "update t_scan set status = ?, error = null, claimed_by = null, claimed_at = null, lease_expires_at = null,
                                   not_before = null
                  where id = ? and status = ? and claimed_by = ?",
            ))
            .bind(ScanStatus::Pending.wire_name())
            .bind(scan_id)
            .bind(ScanStatus::Scanning.wire_name())
            .bind(worker)
            .execute(pool)
            .await?;
            Ok(done.rows_affected() > 0)
        })
    })
    .await
}

/// What a claimed scan names: a repository or an image, and the branch it was queued for.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ScanTarget {
    pub repo_id: Option<i64>,
    pub container_id: Option<i64>,
    pub branch: Option<String>,
}

pub async fn scan_target(db: &Database, scan_id: i64) -> Result<Option<ScanTarget>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, ScanTarget>(
            &engine.sql("select repo_id, container_id, branch from t_scan where id = ?"),
        )
        .bind(scan_id)
        .fetch_optional(pool)
        .await?)
    })
}

/// An image as its scan's task names it.
pub async fn image(db: &Database, container_id: i64) -> Result<Option<ImageReference>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        registry: Option<String>,
        image_name: String,
        tag: String,
    }
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Row>(
            &engine.sql("select registry, image_name, tag from t_container where id = ?"),
        )
        .bind(container_id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|r| ImageReference {
        registry: r.registry,
        image_name: r.image_name,
        tag: r.tag,
    }))
}

/// Puts this worker's scan back **and refunds the attempt its claim counted** — only for a claim that
/// could never have been honoured and cannot repeat: a credential withheld because the repository
/// gained its key between the selection and the delivery. The next selection leaves it out, so the
/// refund is paid once; anywhere else a refund lets a scan circulate for ever.
pub async fn requeue_refunded(db: &Database, scan_id: i64, worker: &str) -> Result<bool> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = sqlx::query(&engine.sql(
                "update t_scan set status = ?, error = null, claimed_by = null, claimed_at = null, lease_expires_at = null,
                                   not_before = null, attempts = case when attempts > 0 then attempts - 1 else 0 end
                  where id = ? and status = ? and claimed_by = ?",
            ))
            .bind(ScanStatus::Pending.wire_name())
            .bind(scan_id)
            .bind(ScanStatus::Scanning.wire_name())
            .bind(worker)
            .execute(pool)
            .await?;
            Ok(done.rows_affected() > 0)
        })
    })
    .await
}

/// The scans whose lease lapsed: still `scanning`, their worker no longer renewing — dead, or cut off.
/// With the attempts each has spent.
pub async fn lapsed(db: &Database, as_of: Instant) -> Result<Vec<(i64, i32)>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, (i64, i32)>(&engine.sql(
            "select id, attempts from t_scan where status = ? and (lease_expires_at is null or lease_expires_at < ?)",
        ))
        .bind(ScanStatus::Scanning.wire_name())
        .bind(as_of.offset_date_time())
        .fetch_all(pool)
        .await?)
    })
}

/// Releases a lapsed scan — back to the queue not before a time, or failed with the reason. **The
/// lapse is checked again by the statement**: the owner may have renewed or finished since it was
/// read, and that scan is not reclaimed. `false` then.
pub async fn release_lapsed(
    db: &Database,
    scan_id: i64,
    as_of: Instant,
    to: ScanStatus,
    error: Option<&str>,
    not_before: Option<Instant>,
) -> Result<bool> {
    crate::eviction::rerun_on_eviction(|| async {
        on!(db, |pool, engine| {
            let done = sqlx::query(&engine.sql(
                "update t_scan set status = ?, error = ?, claimed_by = null, claimed_at = null, lease_expires_at = null,
                                   not_before = ?
                  where id = ? and status = ? and (lease_expires_at is null or lease_expires_at < ?)",
            ))
            .bind(to.wire_name())
            .bind(error)
            .bind(not_before.map(Instant::offset_date_time))
            .bind(scan_id)
            .bind(ScanStatus::Scanning.wire_name())
            .bind(as_of.offset_date_time())
            .execute(pool)
            .await?;
            Ok(done.rows_affected() > 0)
        })
    })
    .await
}
