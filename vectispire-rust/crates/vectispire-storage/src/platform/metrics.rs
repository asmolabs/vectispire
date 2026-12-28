//! What the metrics endpoint reads from the database (`vectispire_server::metrics`): counts only, over the whole
//! installation — never a row, a name or anything an account owns. Two statements a scrape, each a count over a
//! table whose size is the fleet's or the queue's.

use crate::text;
use crate::{Database, Result, on};
use vectispire_domain::scan::ScanStatus;
use vectispire_kernel::instant::Instant;

/// The scans waiting for a worker and the scans a worker holds — the queue, `t_scan`'s in-flight statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanQueue {
    pub pending: i64,
    pub scanning: i64,
}

/// The agents declared, those an administrator enabled, and the enabled ones heard from since a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AgentCounts {
    pub known: i64,
    pub enabled: i64,
    pub online: i64,
}

/// The queue's depth by status. Only the in-flight statuses: `completed` and `failed` are the history, which only
/// grows — counting it on every scrape would be a scan of the largest table for a number a rate says better.
pub async fn scan_queue(db: &Database) -> Result<ScanQueue> {
    let rows: Vec<(String, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine
                .sql("select status, count(*) from t_scan where status in (?, ?) group by status"),
        )
        .bind(ScanStatus::Pending.wire_name())
        .bind(ScanStatus::Scanning.wire_name())
        .fetch_all(pool)
        .await?
    });
    // A status with no row is absent from the grouping: zero, since the statement ran.
    let mut queue = ScanQueue::default();
    for (status, count) in rows {
        match ScanStatus::from_wire(status.trim()) {
            Some(ScanStatus::Pending) => queue.pending = count,
            Some(ScanStatus::Scanning) => queue.scanning = count,
            _ => {}
        }
    }
    Ok(queue)
}

/// Every agent declared, the enabled ones, and the enabled ones whose last contact is after `online_since` — the
/// administration screen's rule (`agent_admin::ONLINE_TTL` back from now), so the two never disagree on who is
/// online. A disabled agent still polling is not online: it is handed no work.
pub async fn agent_counts(db: &Database, online_since: Instant) -> Result<AgentCounts> {
    let (known, enabled, online): (i64, i64, i64) = on!(db, |pool, engine| {
        // `count(case …)` rather than `sum(…)`: a count is a bigint on both engines, MySQL's sum a decimal.
        let enabled = engine.flag("enabled");
        let sql = text!(
            "select count(*), count(case when {enabled} = 1 then 1 end),
                    count(case when {enabled} = 1 and last_seen_at > ? then 1 end)
               from t_agent",
            enabled
        );
        sqlx::query_as(&engine.sql(&sql))
            .bind(online_since.offset_date_time())
            .fetch_one(pool)
            .await?
    });
    Ok(AgentCounts {
        known,
        enabled,
        online,
    })
}
