//! The hourly purges — Java's `RetentionService` (the scans' raw payloads), `GateVerdictRepository
//! .deleteBefore`, `BuildSbomInventory.purgeImportedBefore` and `SessionCleanupService`'s five tables.
//!
//! **Every write is idempotent, so every instance runs them**: dropping a payload twice, or deleting a row
//! another instance already deleted, costs nothing and changes nothing — no election is needed.
//!
//! **Bounded, on the tables that grow with use.** A long-neglected database is exactly the case these exist
//! for: the payloads go `PAYLOAD_BATCH` identifiers to a statement, the verdicts and the build SBOMs
//! `PURGE_BATCH` to a statement and at most `PURGE_BATCHES` statements a turn — the next turn takes what
//! this one left. The authentication tables hold what a few minutes or days of sign-ins wrote, and go in
//! one statement each, as in Java.

use crate::text;
use crate::{Database, Result, on};
use vectispire_domain::login_throttle::{SECOND_FACTOR_LONG_PREFIX, SECOND_FACTOR_LONG_WINDOW};
use vectispire_domain::retention::{Candidate, RetentionPolicy};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::{Duration, Instant};

/// Identifiers to one `in (…)` of the payload purge — Java's `RetentionService.BATCH_SIZE`: far under every
/// driver's parameter ceiling.
const PAYLOAD_BATCH: usize = 500;

/// Rows to one statement of an evidence purge — `BuildSbomInventory.PURGE_BATCH`.
pub const PURGE_BATCH: usize = 1_000;

/// Statements an evidence purge runs a turn — `BuildSbomInventory.PURGE_BATCHES`.
pub const PURGE_BATCHES: usize = 50;

use crate::marks;

#[derive(sqlx::FromRow)]
struct PayloadRow {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
}

impl From<PayloadRow> for Candidate {
    /// A scan with neither target is grouped as repository 0, as in Java: no code path writes one, and one
    /// impossible row must not stop the purge.
    fn from(row: PayloadRow) -> Self {
        let target = match (row.repo_id, row.container_id) {
            (Some(id), _) => ScanTarget::Repository(RepositoryId(id)),
            (None, Some(id)) => ScanTarget::Container(ContainerId(id)),
            (None, None) => ScanTarget::Repository(RepositoryId(0)),
        };
        Self {
            scan_id: row.id,
            target,
            created_at: row.created_at,
        }
    }
}

/// Drops the raw payloads (`sbom`, `cves`) of every scan `policy` lets go, and answers how many —
/// `RetentionService.prune`. The summary, the findings and the issues stay.
///
/// **Only the deciding columns are read**, never the payloads: loading them to decide to erase them is
/// what the purge exists to stop. **Newest first**, which gives the policy's rank its meaning. The columns
/// are set to SQL `NULL` — `has_sbom` is generated from `sbom` (V98), so a dropped scan is not read again.
pub async fn drop_payloads(db: &Database, policy: &RetentionPolicy, now: Instant) -> Result<usize> {
    if !policy.is_enabled() {
        return Ok(0);
    }
    on!(db, |pool, engine| {
        let candidates: Vec<PayloadRow> = sqlx::query_as(&engine.sql(&text!(
            "select id, repo_id, container_id, created_at from t_scan
              where {} = 1 or cves is not null
                 or exists (select 1 from t_scan_evidence e where e.scan_id = t_scan.id and e.raw_absent_reason is null)
              order by created_at desc, id desc", engine.flag("has_sbom"))))
        .fetch_all(pool)
        .await?;
        let candidates: Vec<Candidate> = candidates.into_iter().map(Candidate::from).collect();
        let ids = policy.prunable(&candidates, now);
        if ids.is_empty() {
            return Ok(0);
        }
        // Each record whose output goes says when: a bundle downloaded afterwards states why a file is missing
        // rather than leaving it to be guessed. The provenance itself stays — a few hundred bytes a run.
        let date = now.offset_date_time().date();
        let removed = format!(
            "Removed by retention on {:04}-{:02}-{:02}.",
            date.year(),
            u8::from(date.month()),
            date.day()
        );
        // One transaction, as Java's: a turn that fails half-way leaves the payloads for the next.
        let mut tx = pool.begin().await?;
        for batch in ids.chunks(PAYLOAD_BATCH) {
            let text = text!(
                "update t_scan_evidence set raw = null, raw_absent_reason = ?
                  where scan_id in ({}) and raw_absent_reason is null",
                marks(batch.len())
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql).bind(&removed);
            for id in batch {
                query = query.bind(*id);
            }
            query.execute(&mut *tx).await?;
            let text = text!(
                "update t_scan set sbom = null, cves = null where id in ({})",
                marks(batch.len())
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(ids.len())
    })
}

/// The gate's verdicts decided before `cutoff`, removed; how many. The register grows with the build rate —
/// a pipeline asks on every push — so it goes [`PURGE_BATCH`] rows a statement, [`PURGE_BATCHES`] a turn,
/// oldest first: a register purged half-way is still a register with no hole in it.
pub async fn purge_verdicts_before(db: &Database, cutoff: Instant) -> Result<u64> {
    let mut purged = 0;
    for _ in 0..PURGE_BATCHES {
        let batch = purge_verdict_batch(db, cutoff).await?;
        purged += batch.removed;
        // Stopped by what was listed, not by what this statement removed: another instance purging at
        // once takes some of the rows, and the turn must still go on while the backlog is long.
        if batch.listed < PURGE_BATCH {
            break;
        }
    }
    Ok(purged)
}

async fn purge_verdict_batch(db: &Database, cutoff: Instant) -> Result<Batch> {
    on!(db, |pool, engine| {
        let ids: Vec<String> = sqlx::query_scalar(&engine.sql(&text!(
            "select id from t_gate_verdict where decided_at < ? order by decided_at, id limit {PURGE_BATCH}"
        , PURGE_BATCH)))
        .bind(cutoff.offset_date_time())
        .fetch_all(pool)
        .await?;
        if ids.is_empty() {
            return Ok(Batch::EMPTY);
        }
        let text = text!(
            "delete from t_gate_verdict where id in ({})",
            marks(ids.len())
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query(&sql);
        for id in &ids {
            // `t_gate_verdict.id` is `char(36)`: PostgreSQL returns shorter ids blank-padded, and binding a
            // padded `text` value back against `bpchar` matches nothing.
            query = query.bind(id.trim());
        }
        Ok(Batch {
            listed: ids.len(),
            removed: query.execute(pool).await?.rows_affected(),
        })
    })
}

/// One statement's work: the rows it listed, and those it removed.
struct Batch {
    listed: usize,
    removed: u64,
}

impl Batch {
    const EMPTY: Self = Self {
        listed: 0,
        removed: 0,
    };
}

/// The build SBOMs imported before `cutoff`, and their components, removed; how many imports —
/// `BuildSbomInventory.purgeImportedBefore`. **The import, not what it gave**: a scan's inventory keeps
/// the rows it was completed with, which name the import as a reference only.
pub async fn purge_build_sboms_before(db: &Database, cutoff: Instant) -> Result<u64> {
    let mut purged = 0;
    for _ in 0..PURGE_BATCHES {
        let batch = purge_build_sbom_batch(db, cutoff).await?;
        purged += batch.removed;
        if batch.listed < PURGE_BATCH {
            break;
        }
    }
    Ok(purged)
}

/// One batch, children before parents in one transaction: a component never outlives its import.
async fn purge_build_sbom_batch(db: &Database, cutoff: Instant) -> Result<Batch> {
    on!(db, |pool, engine| {
        let ids: Vec<i64> = sqlx::query_scalar(&engine.sql(&text!(
            "select id from t_build_sbom where imported_at < ? order by id limit {PURGE_BATCH}",
            PURGE_BATCH
        )))
        .bind(cutoff.offset_date_time())
        .fetch_all(pool)
        .await?;
        if ids.is_empty() {
            return Ok(Batch::EMPTY);
        }
        let mut tx = pool.begin().await?;
        let mut removed = 0;
        for table in [
            "t_build_sbom_component where import_id",
            "t_build_sbom where id",
        ] {
            let text = text!("delete from {table} in ({})", marks(ids.len()), table);
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for id in &ids {
                query = query.bind(*id);
            }
            removed = query.execute(&mut *tx).await?.rows_affected();
        }
        tx.commit().await?;
        Ok(Batch {
            listed: ids.len(),
            removed,
        })
    })
}

/// The account requests decided before `cutoff`, removed; how many — the evidence window's dial, as for the
/// gate's verdicts. **Decided ones only**: a pending request is work an administrator has not done yet,
/// whatever its age. A request holds a person's username, address and display name (its password hash is
/// already cleared at the decision, `account_requests::approve`), and once decided nothing reads it but the
/// history; the audit log keeps the filing and the decision. Java kept them for ever. A small table — a
/// request per account change under four-eyes — so one statement.
pub async fn purge_account_requests_before(db: &Database, cutoff: Instant) -> Result<u64> {
    on!(db, |pool, engine| {
        Ok(sqlx::query(&engine.sql(
            "delete from t_account_request where status <> 'pending' and decided_at is not null and decided_at < ?",
        ))
        .bind(cutoff.offset_date_time())
        .execute(pool)
        .await?
        .rows_affected())
    })
}

/// The authentication tables' rows nobody will read again — `SessionCleanupService`'s five purges.
///
/// **Not a security control**: an expired session is already refused on read, an attempt outside the
/// window already not counted, a closed rate window never read again. They only stop five tables growing,
/// so each is a statement of its own, and one failing stops none of the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthTable {
    /// Past their absolute lifetime, whatever their idle state.
    Sessions,
    /// Past twice the throttle's window.
    Attempts,
    /// Sign-ins abandoned between the password and the code: the sweep on write only clears what a new
    /// sign-in pays for, and an instance nobody signs into would keep them.
    Challenges,
    /// The windows that have closed.
    RateWindows,
    /// Clients that have not signed in to their account for the retention.
    KnownClients,
}

/// How long a sign-in attempt is kept: **twice** the throttle's fifteen-minute window. A purge flush with
/// the window could remove a row a count in progress is reading, and lower a counter at the wrong moment
/// — open a window for whoever is trying passwords.
pub const ATTEMPT_RETENTION: Duration = Duration::minutes(30);
/// The same rule for the second factor's long counter, the one attempt counted over a day: purged with the
/// others, its ceiling would be the short one's alone.
pub const LONG_ATTEMPT_RETENTION: Duration = Duration::hours(48);
const _: () = assert!(
    LONG_ATTEMPT_RETENTION.whole_seconds() == 2 * SECOND_FACTOR_LONG_WINDOW.whole_seconds()
);

impl AuthTable {
    pub const ALL: [Self; 5] = [
        Self::Sessions,
        Self::Attempts,
        Self::Challenges,
        Self::RateWindows,
        Self::KnownClients,
    ];

    /// The table, and the column a row is judged by.
    #[must_use]
    pub const fn table(self) -> (&'static str, &'static str) {
        match self {
            Self::Sessions => ("t_session", "expires_at"),
            Self::Attempts => ("t_login_attempt", "occurred_at"),
            Self::Challenges => ("t_mfa_challenge", "expires_at"),
            Self::RateWindows => ("t_rate_window", "expires_at"),
            Self::KnownClients => ("t_sign_in_client", "last_signed_in_at"),
        }
    }

    /// The instant before which a row goes; `known_client_retention` is
    /// `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION` (30 days by default).
    #[must_use]
    pub fn cutoff(self, now: Instant, known_client_retention: Duration) -> Instant {
        match self {
            Self::Sessions | Self::Challenges | Self::RateWindows => now,
            Self::Attempts => now - ATTEMPT_RETENTION,
            Self::KnownClients => now - known_client_retention,
        }
    }
}

/// One authentication table's purge; how many rows went.
pub async fn purge_authentication(
    db: &Database,
    table: AuthTable,
    now: Instant,
    known_client_retention: Duration,
) -> Result<u64> {
    let (name, column) = table.table();
    if table == AuthTable::Attempts {
        // Two ages in one table: the long counter's rows outlive the others.
        return on!(db, |pool, engine| {
            Ok(sqlx::query(&engine.sql(
                "delete from t_login_attempt
                  where occurred_at < ? or (occurred_at < ? and counter_key not like ?)",
            ))
            .bind((now - LONG_ATTEMPT_RETENTION).offset_date_time())
            .bind(table.cutoff(now, known_client_retention).offset_date_time())
            .bind(format!("{SECOND_FACTOR_LONG_PREFIX}%"))
            .execute(pool)
            .await?
            .rows_affected())
        });
    }
    on!(db, |pool, engine| {
        Ok(sqlx::query(&engine.sql(&text!(
            "delete from {name} where {column} < ?",
            name,
            column
        )))
        .bind(table.cutoff(now, known_client_retention).offset_date_time())
        .execute(pool)
        .await?
        .rows_affected())
    })
}
