//! The periodic rescan's queries — Java's `SchedulerService`, `LeaderElection` and `LeaderLeaseRepository`.
//!
//! **Two guards, for two neighbours.** The lease (`t_leader_lease`, row `scheduler`) is Java's: one
//! instance schedules, chosen by conditional statements whose affected row count names the winner — so a
//! Java control plane beside this one and this one never both schedule. And each target is queued in a
//! transaction that **locks its row and judges it again**: an instance whose lease lapsed mid-tick, or two
//! of this build, find the stamp the other wrote and queue nothing. Java has only the first.
//!
//! **Stamped before the queue is looked at**, and stamped when nothing is queued: without it, a target
//! whose scan is dragging would be reconsidered on every tick.

use crate::scans::{INSERT_CONTAINER_SCAN, INSERT_REPOSITORY_SCAN, NewScan, insert_scan};
use crate::text;
use crate::{Database, Result, flag, on};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::schedule::{Schedulable, Scheduled};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::{Duration, Instant};

/// `LeaderElection.JOB_SCHEDULER`: the lease Java's scheduler takes too.
pub const SCHEDULER_LEASE: &str = "scheduler";

#[derive(sqlx::FromRow)]
struct LeaseRow {
    holder: Option<String>,
    expires_at: Option<time::OffsetDateTime>,
}

/// `LeaderElection.acquire`: takes or renews the lease; whether `holder` holds it until `at + lease`.
///
/// Not one transaction, as in Java: the read is followed by a conditional write whose `where` carries what
/// was read, so the arbitration is in the statement. A first acquisition is a bare insert and the primary
/// key arbitrates; the loser's failure is the answer "not leader", not an error.
pub async fn acquire_lease(
    db: &Database,
    name: &str,
    holder: &str,
    at: Instant,
    lease: Duration,
) -> Result<bool> {
    let expires_at = (at + lease).offset_date_time();
    let now = at.offset_date_time();
    let existing: Option<LeaseRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select holder, expires_at from t_leader_lease where name = ?"))
            .bind(name)
            .fetch_optional(pool)
            .await?
    });
    let Some(existing) = existing else {
        let inserted = on!(db, |pool, engine| {
            sqlx::query(&engine.sql(
                "insert into t_leader_lease (name, holder, acquired_at, expires_at, updated_at) values (?, ?, ?, ?, ?)",
            ))
            .bind(name)
            .bind(holder)
            .bind(now)
            .bind(expires_at)
            .bind(now)
            .execute(pool)
            .await
            .map(drop)
        });
        // The primary key arbitrated: another instance inserted first. Any other failure is a lease
        // table this instance cannot vouch for — not leader either way (fail closed).
        return Ok(inserted.is_ok());
    };
    let mine = existing.holder.as_deref() == Some(holder);
    let expired = existing.expires_at.is_none_or(|expiry| expiry <= now);
    if !mine && !expired {
        return Ok(false);
    }
    let updated = on!(db, |pool, engine| {
        // Three statements, as Java's: renewing, taking over an expired lease conditioned on the holder
        // and the expiry just read, and taking a released one (both columns null). A single statement
        // comparing a bound parameter with null is untyped on PostgreSQL.
        const RENEW: &str = "update t_leader_lease set expires_at = ?, updated_at = ? where name = ? and holder = ?";
        const TAKE_OVER: &str =
            "update t_leader_lease set holder = ?, expires_at = ?, acquired_at = ?, updated_at = ?
              where name = ? and holder = ? and expires_at = ?";
        const TAKE_RELEASED: &str =
            "update t_leader_lease set holder = ?, expires_at = ?, acquired_at = ?, updated_at = ?
              where name = ? and holder is null and expires_at is null";
        let (renew, take_over, take_released) = (
            engine.sql(RENEW),
            engine.sql(TAKE_OVER),
            engine.sql(TAKE_RELEASED),
        );
        let query = if mine {
            sqlx::query(&renew)
                .bind(expires_at)
                .bind(now)
                .bind(name)
                .bind(holder)
        } else if let (Some(previous), Some(previous_expiry)) =
            (existing.holder.as_deref(), existing.expires_at)
        {
            sqlx::query(&take_over)
                .bind(holder)
                .bind(expires_at)
                .bind(now)
                .bind(now)
                .bind(name)
                .bind(previous)
                .bind(previous_expiry)
        } else {
            sqlx::query(&take_released)
                .bind(holder)
                .bind(expires_at)
                .bind(now)
                .bind(now)
                .bind(name)
        };
        query.execute(pool).await?.rows_affected()
    });
    if updated > 0 && !mine {
        tracing::info!(holder, lease = name, "this instance took the lease");
    }
    Ok(updated > 0)
}

/// A target's schedule as its row states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRow {
    pub target: ScanTarget,
    pub manual_only: bool,
    pub cron: Option<String>,
    pub interval_minutes: Option<i32>,
    pub last_scheduled_at: Option<Instant>,
}

impl ScheduleRow {
    #[must_use]
    pub fn scheduled(&self) -> Scheduled<'_> {
        Scheduled {
            target: self.target,
            schedule: Schedulable {
                manual_only: self.manual_only,
                cron: self.cron.as_deref(),
                interval_minutes: self.interval_minutes,
            },
            last_scheduled_at: self.last_scheduled_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    manual_only: i64,
    scan_cron: Option<String>,
    scan_interval_minutes: Option<i32>,
    last_scheduled_scan_at: Option<time::OffsetDateTime>,
}

impl Row {
    fn into_schedule(self, target: ScanTarget) -> ScheduleRow {
        ScheduleRow {
            target,
            manual_only: flag(self.manual_only),
            cron: self.scan_cron,
            interval_minutes: self.scan_interval_minutes,
            last_scheduled_at: self.last_scheduled_scan_at.map(Instant::from),
        }
    }
}

fn select(engine: crate::Engine, table: &'static str, tail: &'static str) -> crate::Sql<'static> {
    engine
        .sql(&text!(
            "select id, {} as manual_only, scan_cron, scan_interval_minutes, last_scheduled_scan_at
               from {table} {tail}",
            engine.flag("scan_manual_only"),
            table,
            tail
        ))
        .into_owned()
}

/// Every target's schedule, repositories then images — `TargetCatalog.repositories()` and `containers()`.
pub async fn schedules(db: &Database) -> Result<Vec<ScheduleRow>> {
    let mut every = Vec::new();
    for (table, repository) in [("t_repository", true), ("t_container", false)] {
        let rows: Vec<Row> = on!(db, |pool, engine| {
            sqlx::query_as(&select(engine, table, "order by id"))
                .fetch_all(pool)
                .await?
        });
        every.extend(rows.into_iter().map(|row| {
            let target = if repository {
                ScanTarget::Repository(RepositoryId(row.id))
            } else {
                ScanTarget::Container(ContainerId(row.id))
            };
            row.into_schedule(target)
        }));
    }
    Ok(every)
}

/// What one target's round did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Round {
    /// A scan queued, its id.
    Queued(i64),
    /// Stamped; a scan of it is already waiting or running, so none is stacked behind it.
    AlreadyUnderWay,
    /// No longer due once its row was locked: another instance took it up, or its schedule changed.
    NotDue,
    /// Deleted meanwhile.
    Gone,
}

#[derive(sqlx::FromRow)]
struct LockedRow {
    id: i64,
    manual_only: i64,
    scan_cron: Option<String>,
    scan_interval_minutes: Option<i32>,
    last_scheduled_scan_at: Option<time::OffsetDateTime>,
    branch: String,
    sub_path: Option<String>,
    required_agent_label: Option<String>,
}

/// Takes one target up: its row locked, judged again, stamped `at`, and queued unless a scan of it is
/// pending or running. The scan carries what the manual trigger writes — the branch, sub-path and label,
/// `n/a` for an image — so a scheduled scan and a manual one are alike downstream.
pub async fn take_up(
    db: &Database,
    target: ScanTarget,
    default_interval: Duration,
    at: Instant,
) -> Result<Round> {
    let (table, extra, scan_column, insert) = match target {
        ScanTarget::Repository(_) => (
            "t_repository",
            "branch, sub_path, required_agent_label",
            "repo_id",
            INSERT_REPOSITORY_SCAN,
        ),
        ScanTarget::Container(_) => (
            "t_container",
            "'n/a' as branch, cast(null as char(1)) as sub_path, required_agent_label",
            "container_id",
            INSERT_CONTAINER_SCAN,
        ),
    };
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let row: Option<LockedRow> = sqlx::query_as(&engine.sql(&text!(
            "select id, {} as manual_only, scan_cron, scan_interval_minutes, last_scheduled_scan_at, {extra}
               from {table} where id = ? for update", engine.flag("scan_manual_only"), extra, table)))
        .bind(target.id())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(Round::Gone);
        };
        let schedule = Row {
            id: row.id,
            manual_only: row.manual_only,
            scan_cron: row.scan_cron,
            scan_interval_minutes: row.scan_interval_minutes,
            last_scheduled_scan_at: row.last_scheduled_scan_at,
        }
        .into_schedule(target);
        if !schedule.scheduled().is_due(default_interval, at) {
            return Ok(Round::NotDue);
        }
        sqlx::query(&engine.sql(&text!(
            "update {table} set last_scheduled_scan_at = ? where id = ?",
            table
        )))
        .bind(at.offset_date_time())
        .bind(target.id())
        .execute(&mut *tx)
        .await?;
        let under_way: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_scan where status in (?, ?) and {scan_column} = ?",
            engine.as_bigint("count(id)"),
            scan_column
        )))
        .bind(ScanStatus::Pending.wire_name())
        .bind(ScanStatus::Scanning.wire_name())
        .bind(target.id())
        .fetch_one(&mut *tx)
        .await?;
        if under_way > 0 {
            tx.commit().await?;
            return Ok(Round::AlreadyUnderWay);
        }
        let scan = NewScan {
            target,
            branch: &row.branch,
            sub_path: row.sub_path.as_deref(),
            label: row.required_agent_label.as_deref(),
            now: at,
        };
        let id = insert_scan((&mut tx).into(), insert, &scan).await?;
        tx.commit().await?;
        Ok(Round::Queued(id))
    })
}
