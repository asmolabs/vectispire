//! The two feeds' writes and the screens' reads — Java's `ThreatIntelFeedService` and `EpssFeed` over
//! `t_threat_intel_sync` (one row, id 1), `t_threat_intel_feed` (the KEV catalogue) and `t_epss_score` (the
//! EPSS file, by generation).
//!
//! **No transaction is open while a feed is fetched**: the caller fetches, then these write in short
//! transactions — the catalogue in one, the backlog a page per transaction, the file a batch at a time
//! under a lease.
//!
//! **The sync row is the lock.** Marking an attempt holds the row's write lock until the transaction ends,
//! so two synchronisations never re-evaluate the backlog at once, and each re-evaluation page takes it
//! before it reads its issues: a CVE newly listed is announced once per issue, whoever walks second.

use crate::SqlText;
use crate::text;
use crate::{Database, InTransaction, Result, on, within};
use std::collections::{HashMap, HashSet};
use vectispire_domain::siem::{CefEvent, SecurityEventType};
use vectispire_domain::threat_intel::ExploitationExt;
use vectispire_domain::threat_intel::{
    EpssFeedStatus, EpssScore, FeedState, Freshness, KevCatalog, KevRow, KnownScore, RankedRow,
    ThreatIntelStatus, UnreadableFeed, truncated,
};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;

/// Open issues re-evaluated per transaction.
pub const BACKLOG_PAGE: i64 = 500;
/// Scores written per statement: three parameters each, far under either engine's ceiling.
pub const WRITE_BATCH: usize = 5_000;
const LOOKUP_BATCH: usize = 500;
const DELETE_BATCH: i64 = 5_000;

#[derive(sqlx::FromRow)]
struct SyncRow {
    last_synced_at: Option<time::OffsetDateTime>,
    cve_count: i64,
    kev_count: i64,
    status: String,
    kev_catalog_version: Option<String>,
    kev_released_at: Option<time::OffsetDateTime>,
    last_attempt_at: Option<time::OffsetDateTime>,
    last_error: Option<String>,
    epss_status: String,
    epss_synced_at: Option<time::OffsetDateTime>,
    epss_model_version: Option<String>,
    epss_score_date: Option<time::OffsetDateTime>,
    epss_count: i64,
    epss_generation: Option<i64>,
    epss_previous_generation: Option<i64>,
    epss_attempt_at: Option<time::OffsetDateTime>,
    epss_lease_until: Option<time::OffsetDateTime>,
    epss_error: Option<String>,
}

const SYNC_COLUMNS: &str = "last_synced_at, cve_count, kev_count, status, kev_catalog_version, kev_released_at,
    last_attempt_at, last_error, epss_status, epss_synced_at, epss_model_version, epss_score_date, epss_count,
    epss_generation, epss_previous_generation, epss_attempt_at, epss_lease_until, epss_error";

fn at(value: Option<time::OffsetDateTime>) -> Option<Instant> {
    value.map(Instant::from)
}

impl SyncRow {
    fn epss(&self, now: Instant) -> EpssFeedStatus {
        EpssFeedStatus {
            status: FeedState::of_stored(Some(&self.epss_status)),
            last_synced_at: at(self.epss_synced_at),
            model_version: self.epss_model_version.clone(),
            score_date: at(self.epss_score_date),
            total_scored: if self.epss_generation.is_some() {
                self.epss_count
            } else {
                0
            },
            last_attempt_at: at(self.epss_attempt_at),
            last_error: self.epss_error.clone(),
            backlog_updated_count: 0,
            in_progress: at(self.epss_lease_until).is_some_and(|until| until > now),
        }
    }

    fn status(&self, now: Instant) -> ThreatIntelStatus {
        ThreatIntelStatus {
            last_synced_at: at(self.last_synced_at),
            total_cves: self.cve_count,
            total_kev: self.kev_count,
            status: FeedState::of_stored(Some(&self.status)),
            backlog_updated_count: 0,
            kev_catalog_version: self.kev_catalog_version.clone(),
            kev_released_at: at(self.kev_released_at),
            last_attempt_at: at(self.last_attempt_at),
            last_error: self.last_error.clone(),
            epss: self.epss(now),
        }
    }
}

async fn row(db: &Database) -> Result<Option<SyncRow>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, SyncRow>(&engine.sql(&text!(
            "select {SYNC_COLUMNS} from t_threat_intel_sync where id = 1",
            SYNC_COLUMNS
        )))
        .fetch_optional(pool)
        .await?)
    })
}

/// Where both feeds stand; never synchronised when the row is missing.
pub async fn status(db: &Database, now: Instant) -> Result<ThreatIntelStatus> {
    Ok(row(db)
        .await?
        .map_or_else(ThreatIntelStatus::never, |r| r.status(now)))
}

/// The row every attempt is recorded on, created when missing by whichever instance gets there first.
async fn ensure_row_in(tx: &mut InTransaction<'_, '_>) -> Result<()> {
    within!(tx, |conn, engine| {
        // The engines spell "insert unless there" differently; a second instance's insert is a no-op.
        let sql = match engine {
            crate::Engine::MySql => {
                "insert ignore into t_threat_intel_sync (id, cve_count, kev_count, status) values (1, 0, 0, 'NEVER_SYNCED')"
            }
            crate::Engine::Postgres => {
                "insert into t_threat_intel_sync (id, cve_count, kev_count, status) values (1, 0, 0, 'NEVER_SYNCED') on conflict (id) do nothing"
            }
        };
        sqlx::query(sql).execute(&mut *conn).await?;
    });
    Ok(())
}

/// The row with this attempt marked on it — which holds its write lock until the transaction ends.
async fn hold_in(tx: &mut InTransaction<'_, '_>, attempted: Instant) -> Result<SyncRow> {
    let marked = within!(tx, |conn, engine| {
        sqlx::query(&engine.sql("update t_threat_intel_sync set last_attempt_at = ? where id = 1"))
            .bind(attempted.offset_date_time())
            .execute(&mut *conn)
            .await?
            .rows_affected()
    });
    if marked == 0 {
        ensure_row_in(tx).await?;
        within!(tx, |conn, engine| {
            sqlx::query(
                &engine.sql("update t_threat_intel_sync set last_attempt_at = ? where id = 1"),
            )
            .bind(attempted.offset_date_time())
            .execute(&mut *conn)
            .await?;
        });
    }
    let held: SyncRow = within!(tx, |conn, engine| {
        sqlx::query_as::<_, SyncRow>(&engine.sql(&text!(
            "select {SYNC_COLUMNS} from t_threat_intel_sync where id = 1",
            SYNC_COLUMNS
        )))
        .fetch_one(&mut *conn)
        .await?
    });
    Ok(held)
}

async fn fail_in(tx: &mut InTransaction<'_, '_>, reason: &str) -> Result<()> {
    within!(tx, |conn, engine| {
        sqlx::query(
            &engine.sql(
                "update t_threat_intel_sync set status = 'FAILED', last_error = ? where id = 1",
            ),
        )
        .bind(truncated(reason))
        .execute(&mut *conn)
        .await?;
    });
    Ok(())
}

/// Claims the scheduled catalogue synchronisation: `true` when it is due by `freshness` — the catalogue in
/// use is stale or there is none, and nobody tried within the retry interval — and this caller marked the
/// attempt, `false` when it is not due or another instance marked it first — **the conditional update is
/// the election** (Java's `ThreatIntelSyncRepository.claimScheduled`). The row is created first when
/// missing, so that two instances starting on a new database elect one as well; Java's synchronised
/// whenever the row was missing, on each instance that found it so.
pub async fn kev_claim_scheduled(
    db: &Database,
    now: Instant,
    freshness: Freshness,
) -> Result<bool> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        ensure_row_in(&mut (&mut transaction).into()).await?;
        let claimed = sqlx::query(&engine.sql(
            "update t_threat_intel_sync set last_attempt_at = ?
              where id = 1
                and (last_synced_at is null or last_synced_at < ?)
                and (last_attempt_at is null or last_attempt_at < ?)",
        ))
        .bind(now.offset_date_time())
        .bind(freshness.stale_before(now).offset_date_time())
        .bind(freshness.retry_before(now).offset_date_time())
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        transaction.commit().await?;
        Ok(claimed == 1)
    })
}

/// A catalogue that could not be fetched: the one in use stays, the status says why.
pub async fn kev_failed(
    db: &Database,
    attempted: Instant,
    reason: &str,
    now: Instant,
) -> Result<ThreatIntelStatus> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
        hold_in(&mut tx, attempted).await?;
        fail_in(&mut tx, reason).await?;
        transaction.commit().await?;
        status(db, now).await
    })
}

/// The catalogue stored, whole, in one transaction: new entries inserted, changed ones updated, those it no
/// longer lists kept as rows and no longer exploited — or refused, and the failure recorded, when it is
/// older than the one in use.
pub async fn kev_apply(
    db: &Database,
    catalog: &KevCatalog,
    attempted: Instant,
    now: Instant,
) -> Result<ThreatIntelStatus> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
        let held = hold_in(&mut tx, attempted).await?;
        if let Err(UnreadableFeed(reason)) = catalog.require_not_older(at(held.kev_released_at)) {
            fail_in(&mut tx, &reason).await?;
            transaction.commit().await?;
            return status(db, now).await;
        }
        let stored: Vec<(String, i64, Option<time::OffsetDateTime>)> =
            within!(&mut tx, |conn, engine| {
                sqlx::query_as(&engine.sql(&text!(
                    "select cve_id, {} as kev, date_added from t_threat_intel_feed",
                    engine.flag("is_kev")
                )))
                .fetch_all(&mut *conn)
                .await?
            });
        let mut known: HashMap<String, (String, bool, Option<Instant>)> = HashMap::new();
        for (id, kev, added) in stored {
            known
                .entry(id.to_uppercase())
                .or_insert((id, crate::flag(kev), at(added)));
        }
        let listed: HashSet<&str> = catalog.added.iter().map(|(cve, _)| cve.as_str()).collect();
        let mut inserted = 0_usize;
        for (cve, added) in &catalog.added {
            match known.get(cve) {
                None => {
                    within!(&mut tx, |conn, engine| {
                        sqlx::query(&engine.sql(
                            "insert into t_threat_intel_feed (cve_id, is_kev, date_added, updated_at) values (?, ?, ?, ?)",
                        ))
                        .bind(cve)
                        .bind(true)
                        .bind(added.map(Instant::offset_date_time))
                        .bind(now.offset_date_time())
                        .execute(&mut *conn)
                        .await?;
                    });
                    inserted += 1;
                }
                Some((stored_id, kev, date)) if !*kev || date != added => {
                    within!(&mut tx, |conn, engine| {
                        sqlx::query(&engine.sql(
                            "update t_threat_intel_feed set is_kev = ?, date_added = ?, updated_at = ? where cve_id = ?",
                        ))
                        .bind(true)
                        .bind(added.map(Instant::offset_date_time))
                        .bind(now.offset_date_time())
                        .bind(stored_id)
                        .execute(&mut *conn)
                        .await?;
                    });
                }
                Some(_) => {}
            }
        }
        for (upper, (stored_id, kev, _)) in &known {
            if *kev && !listed.contains(upper.as_str()) {
                within!(&mut tx, |conn, engine| {
                    sqlx::query(&engine.sql("update t_threat_intel_feed set is_kev = ?, updated_at = ? where cve_id = ?"))
                        .bind(false)
                        .bind(now.offset_date_time())
                        .bind(stored_id)
                        .execute(&mut *conn)
                        .await?;
                });
            }
        }
        let total = i64::try_from(known.len() + inserted).unwrap_or(i64::MAX);
        within!(&mut tx, |conn, engine| {
            sqlx::query(&engine.sql(
                "update t_threat_intel_sync set last_synced_at = ?, cve_count = ?, kev_count = ?, status = 'SYNCED',
                        kev_catalog_version = ?, kev_released_at = ?, last_error = null
                  where id = 1",
            ))
            .bind(now.offset_date_time())
            .bind(total)
            .bind(i64::try_from(catalog.added.len()).unwrap_or(i64::MAX))
            .bind(catalog.version.as_deref())
            .bind(catalog.released.map(Instant::offset_date_time))
            .execute(&mut *conn)
            .await?;
        });
        transaction.commit().await?;
        status(db, now).await
    })
}

/// One page of the re-evaluation: how many issues were read, the last id, how many flags changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    pub read: i64,
    pub last: i64,
    pub updated: i64,
}

#[derive(sqlx::FromRow)]
struct Candidate {
    id: i64,
    identifier: String,
    kev: Option<i64>,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    package_name: Option<String>,
}

/// The open issues' exploitation against the stored catalogue, after `after` in id order — **in its own
/// transaction, behind the sync row's lock** — the flags written by a targeted update, and each issue newly
/// listed announced to the SIEM (`CRITICAL_KEV_DETECTED`) in the same transaction: a page that rolls back
/// announces nothing.
pub async fn kev_reevaluate_page(db: &Database, after: i64, now: Instant) -> Result<Page> {
    on!(db, |pool, _engine| {
        let mut transaction = pool.begin().await?;
        within!(&mut (&mut transaction).into(), |conn, engine| {
            sqlx::query(&engine.sql(
                "update t_threat_intel_sync set last_attempt_at = last_attempt_at where id = 1",
            ))
            .execute(&mut *conn)
            .await?;
        });
        let page: Vec<Candidate> =
            within!(&mut (&mut transaction).into(), |conn, engine| {
                sqlx::query_as(&engine.sql(&text!(
                "select id, identifier, {} as kev, repo_id, container_id, package_name from t_issue
                  where id > ? and identifier is not null and state not in ('closed', 'resolved')
                  order by id limit ?", engine.flag("is_kev"))))
                .bind(after)
                .bind(BACKLOG_PAGE)
                .fetch_all(&mut *conn)
                .await?
            });
        let Some(last) = page.last().map(|c| c.id) else {
            transaction.commit().await?;
            return Ok(Page {
                read: 0,
                last: after,
                updated: 0,
            });
        };
        let wanted: Vec<String> = page
            .iter()
            .map(|c| vectispire_kernel::text::java_trim(&c.identifier).to_lowercase())
            .filter(|id| !id.is_empty())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut listed: HashSet<String> = HashSet::new();
        for batch in wanted.chunks(LOOKUP_BATCH) {
            let found: Vec<String> = within!(&mut (&mut transaction).into(), |conn, engine| {
                let sql = text!(
                    "select cve_id from t_threat_intel_feed where {kev} = 1 and lower(cve_id) in ({})",
                    crate::marks(batch.len()),
                    kev = engine.flag("is_kev")
                );
                let sql = engine.sql(&sql);
                let mut query = sqlx::query_scalar::<_, String>(&sql);
                for id in batch {
                    query = query.bind(id);
                }
                query.fetch_all(&mut *conn).await?
            });
            listed.extend(found.into_iter().map(|id| id.to_uppercase()));
        }
        let mut updated = 0;
        for issue in &page {
            if vectispire_kernel::text::java_strip(&issue.identifier).is_empty() {
                continue;
            }
            let kev = listed
                .contains(&vectispire_kernel::text::java_trim(&issue.identifier).to_uppercase());
            if kev == issue.kev.is_some_and(crate::flag) {
                continue;
            }
            within!(&mut (&mut transaction).into(), |conn, engine| {
                sqlx::query(&engine.sql("update t_issue set is_kev = ? where id = ?"))
                    .bind(kev)
                    .bind(issue.id)
                    .execute(&mut *conn)
                    .await?;
            });
            updated += 1;
            if kev {
                tracing::warn!(
                    identifier = %issue.identifier,
                    "CVE newly listed as actively exploited in the CISA KEV catalogue. Notifying SOC/SIEM."
                );
                let target = match (issue.repo_id, issue.container_id) {
                    (Some(id), _) => Some(format!("repository {id}")),
                    (None, Some(id)) => Some(format!("container {id}")),
                    (None, None) => None,
                };
                let event = CefEvent::builder(SecurityEventType::CriticalKevDetected, now)
                    .message(Some(&format!(
                        "Vulnerability {} promoted to CISA Known Exploited Vulnerability (KEV)",
                        issue.identifier
                    )))
                    .target(target.as_deref())
                    .identifier(Some(&issue.identifier))
                    .component(issue.package_name.as_deref())
                    .build();
                crate::siem::queue_in(&mut transaction, &event, now).await?;
            }
        }
        transaction.commit().await?;
        Ok(Page {
            read: i64::try_from(page.len()).unwrap_or(i64::MAX),
            last,
            updated,
        })
    })
}

// ---------------------------------------------------------------------------------------------- EPSS

/// The file in use, as a synchronisation reads it before writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InUse {
    pub generation: Option<i64>,
    pub previous: Option<i64>,
    pub model_version: Option<String>,
    pub score_date: Option<Instant>,
    pub count: i64,
}

/// Claims the EPSS feed for `generation` until `lease_until`, unless another synchronisation holds an
/// unexpired claim — `None` then (busy). The row is created when missing.
pub async fn epss_claim(
    db: &Database,
    generation: i64,
    now: Instant,
    lease_until: Instant,
) -> Result<Option<InUse>> {
    claim_epss(db, generation, now, lease_until, None).await
}

/// The scheduled EPSS synchronisation's claim: as [`epss_claim`], and only when one is due by `freshness` —
/// the file in use stale or none, nobody tried within the retry interval. **The conditional update is
/// the election**: of several instances asking in the same turn, one is answered the file in use, the
/// others `None`.
pub async fn epss_claim_scheduled(
    db: &Database,
    generation: i64,
    now: Instant,
    lease_until: Instant,
    freshness: Freshness,
) -> Result<Option<InUse>> {
    claim_epss(db, generation, now, lease_until, Some(freshness)).await
}

async fn claim_epss(
    db: &Database,
    generation: i64,
    now: Instant,
    lease_until: Instant,
    due: Option<Freshness>,
) -> Result<Option<InUse>> {
    let text = text!(
        "update t_threat_intel_sync set epss_attempt_at = ?, epss_lease_until = ?, epss_claim = ?
          where id = 1{} and (epss_lease_until is null or epss_lease_until < ?)",
        if due.is_some() {
            " and (epss_synced_at is null or epss_synced_at < ?) and (epss_attempt_at is null or epss_attempt_at < ?)"
        } else {
            ""
        }
    );
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        ensure_row_in(&mut (&mut transaction).into()).await?;
        let sql = engine.sql(&text);
        let mut query = sqlx::query(&sql)
            .bind(now.offset_date_time())
            .bind(lease_until.offset_date_time())
            .bind(generation);
        if let Some(due) = due {
            query = query
                .bind(due.stale_before(now).offset_date_time())
                .bind(due.retry_before(now).offset_date_time());
        }
        let claimed = query
            .bind(now.offset_date_time())
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        transaction.commit().await?;
        if claimed == 0 {
            return Ok(None);
        }
        let held = row(db).await?;
        Ok(held.map(|r| InUse {
            generation: r.epss_generation,
            previous: r.epss_previous_generation,
            model_version: r.epss_model_version,
            score_date: at(r.epss_score_date),
            count: r.epss_count,
        }))
    })
}

/// Every stored generation but `keep`'s, each deleted a batch at a time.
pub async fn epss_discard_all_but(db: &Database, keep: &[i64]) -> Result<()> {
    let text = text!(
        "select distinct generation from t_epss_score where generation not in ({})",
        crate::marks(keep.len().max(1))
    );
    let others: Vec<i64> = on!(db, |pool, engine| {
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar::<_, i64>(&sql);
        if keep.is_empty() {
            // `not in ()` is refused by one engine and true of everything on others: nothing is kept.
            query = query.bind(i64::MIN);
        }
        for generation in keep {
            query = query.bind(*generation);
        }
        query.fetch_all(pool).await?
    });
    for generation in others {
        epss_discard(db, generation).await?;
    }
    Ok(())
}

/// One generation deleted [`DELETE_BATCH`] rows at a time, in key order: the row at the batch's end is the
/// boundary, everything up to it goes in one statement.
pub async fn epss_discard(db: &Database, generation: i64) -> Result<()> {
    loop {
        let boundary: Option<String> = on!(db, |pool, engine| {
            sqlx::query_scalar(&engine.sql(
                "select cve_id from t_epss_score where generation = ? order by cve_id limit 1 offset ?",
            ))
            .bind(generation)
            .bind(DELETE_BATCH - 1)
            .fetch_optional(pool)
            .await?
        });
        let deleted = on!(db, |pool, engine| {
            match &boundary {
                Some(up_to) => sqlx::query(
                    &engine.sql("delete from t_epss_score where generation = ? and cve_id <= ?"),
                )
                .bind(generation)
                .bind(up_to)
                .execute(pool)
                .await?
                .rows_affected(),
                None => sqlx::query(&engine.sql("delete from t_epss_score where generation = ?"))
                    .bind(generation)
                    .execute(pool)
                    .await?
                    .rows_affected(),
            }
        });
        if boundary.is_none() || deleted == 0 {
            return Ok(());
        }
    }
}

/// One batch of scores under `generation`.
pub async fn epss_insert(db: &Database, generation: i64, scores: &[EpssScore]) -> Result<()> {
    if scores.is_empty() {
        return Ok(());
    }
    let text = text!(
        "insert into t_epss_score (generation, cve_id, score, percentile) values {}",
        SqlText::joined(std::iter::repeat_n("(?, ?, ?, ?)", scores.len()), ", ")
    );
    on!(db, |pool, engine| {
        let sql = engine.sql(&text);
        let mut query = sqlx::query(&sql);
        for score in scores {
            query = query
                .bind(generation)
                .bind(&score.cve)
                .bind(score.score)
                .bind(score.percentile);
        }
        query.execute(pool).await?;
    });
    Ok(())
}

/// How many scores `generation` holds.
pub async fn epss_count(db: &Database, generation: i64) -> Result<i64> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_epss_score where generation = ?",
            engine.as_bigint("count(*)")
        )))
        .bind(generation)
        .fetch_one(pool)
        .await?)
    })
}

/// Puts `generation` in use, `current` becoming the previous — only under this claim; `false` when the claim
/// ran out.
#[allow(clippy::too_many_arguments)]
pub async fn epss_apply(
    db: &Database,
    generation: i64,
    current: Option<i64>,
    now: Instant,
    model_version: &str,
    score_date: Instant,
    count: i64,
) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_threat_intel_sync
                set epss_generation = ?, epss_previous_generation = ?, epss_status = 'SYNCED', epss_synced_at = ?,
                    epss_model_version = ?, epss_score_date = ?, epss_count = ?, epss_error = null,
                    epss_lease_until = null, epss_claim = null
              where id = 1 and epss_claim = ?",
        ))
        .bind(generation)
        .bind(current)
        .bind(now.offset_date_time())
        .bind(model_version)
        .bind(score_date.offset_date_time())
        .bind(count)
        .bind(generation)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

/// The file read is the one in use: confirmed, not rewritten — under this claim.
pub async fn epss_confirm(db: &Database, generation: i64, now: Instant) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_threat_intel_sync set epss_status = 'SYNCED', epss_synced_at = ?, epss_error = null,
                    epss_lease_until = null, epss_claim = null
              where id = 1 and epss_claim = ?",
        ))
        .bind(now.offset_date_time())
        .bind(generation)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

/// The attempt failed: recorded under this claim, or left to the one that took it over.
pub async fn epss_fail(db: &Database, generation: i64, reason: &str) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_threat_intel_sync set epss_status = 'FAILED', epss_error = ?, epss_lease_until = null,
                    epss_claim = null
              where id = 1 and epss_claim = ?",
        ))
        .bind(truncated(reason))
        .bind(generation)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

/// The scores `generation` holds for these identifiers, keyed upper-case — CVEs only.
pub async fn scores_of(
    db: &Database,
    generation: i64,
    identifiers: &[String],
) -> Result<HashMap<String, KnownScore>> {
    let wanted: Vec<String> = identifiers
        .iter()
        .map(|id| vectispire_kernel::text::java_trim(id).to_uppercase())
        .filter(|id| id.starts_with("CVE-"))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut found = HashMap::new();
    for batch in wanted.chunks(LOOKUP_BATCH) {
        let text = text!(
            "select cve_id, score, percentile from t_epss_score where generation = ? and cve_id in ({})",
            crate::marks(batch.len())
        );
        let rows: Vec<(String, f64, f64)> = on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (String, f64, f64)>(&sql).bind(generation);
            for id in batch {
                query = query.bind(id);
            }
            query.fetch_all(pool).await?
        });
        for (cve_id, score, percentile) in rows {
            found.insert(
                cve_id.clone(),
                KnownScore {
                    cve_id,
                    score,
                    percentile,
                },
            );
        }
    }
    Ok(found)
}

/// The open issues' scores from the file just applied, a page at a time in id order: **only a known score
/// replaces one** — a CVE the file no longer scores keeps the figure it had. How many were re-scored.
pub async fn epss_rescore(db: &Database, generation: i64) -> Result<i64> {
    let mut after = 0;
    let mut rescored = 0;
    loop {
        let page: Vec<(i64, String, Option<f64>)> = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(
                "select id, identifier, epss_score from t_issue
                  where id > ? and identifier is not null and state not in ('closed', 'resolved')
                  order by id limit ?",
            ))
            .bind(after)
            .bind(BACKLOG_PAGE)
            .fetch_all(pool)
            .await?
        });
        let Some(last) = page.last().map(|p| p.0) else {
            return Ok(rescored);
        };
        after = last;
        let ids: Vec<String> = page.iter().map(|p| p.1.clone()).collect();
        let known = scores_of(db, generation, &ids).await?;
        let changed: Vec<(i64, f64)> = page
            .iter()
            .filter_map(|(id, identifier, current)| {
                let score =
                    known.get(&vectispire_kernel::text::java_trim(identifier).to_uppercase())?;
                (Some(score.score) != *current).then_some((*id, score.score))
            })
            .collect();
        rescore_page(db, &changed).await?;
        rescored += i64::try_from(changed.len()).unwrap_or(i64::MAX);
        if i64::try_from(page.len()).unwrap_or(0) < BACKLOG_PAGE {
            return Ok(rescored);
        }
    }
}

/// One page's new scores in **one** statement — `update … set epss_score = case id when … end where id in (…)`.
/// It was one `update` per issue, each its own commit: the 2.0 load test's EPSS file re-scored 20,030 of
/// 100,000 issues as 20,030 round trips and commits, some fifty seconds on MySQL while the backlog was being
/// read, every daily file. At most a page ([`BACKLOG_PAGE`]) of rows, so three binds a row stay far inside
/// either engine's limit. Not cached as a prepared statement: its text is as long as its page.
async fn rescore_page(db: &Database, changed: &[(i64, f64)]) -> Result<()> {
    if changed.is_empty() {
        return Ok(());
    }
    on!(db, |pool, engine| {
        // PostgreSQL types a bare parameter in a `case` arm as text; MySQL takes it as it is bound.
        let score = match engine {
            crate::Engine::MySql => "?",
            crate::Engine::Postgres => "cast(? as double precision)",
        };
        let text = text!(
            "update t_issue set epss_score = case id {} end where id in ({})",
            SqlText::joined(
                std::iter::repeat_n(text!("when ? then {score}", score), changed.len()),
                " "
            ),
            crate::marks(changed.len())
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query(&sql).persistent(false);
        for (id, value) in changed {
            query = query.bind(*id).bind(*value);
        }
        for (id, _) in changed {
            query = query.bind(*id);
        }
        query.execute(pool).await?;
    });
    Ok(())
}

// ------------------------------------------------------------------------------------------- the reads

/// What the catalogue says of these identifiers (lower-cased), and the file in use's scores, and whether the
/// catalogue was ever read — `ThreatIntelFeedService.lookupCves`.
pub async fn lookup(
    db: &Database,
    identifiers: &[String],
) -> Result<(HashMap<String, KevRow>, HashMap<String, KnownScore>, bool)> {
    let wanted: Vec<String> = identifiers
        .iter()
        .map(|id| vectispire_kernel::text::java_trim(id).to_lowercase())
        .filter(|id| !id.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut listed = HashMap::new();
    for batch in wanted.chunks(LOOKUP_BATCH) {
        let rows: Vec<(String, i64, Option<time::OffsetDateTime>)> = on!(db, |pool, engine| {
            let sql = text!(
                "select cve_id, {kev} as kev, date_added from t_threat_intel_feed where lower(cve_id) in ({})",
                crate::marks(batch.len()),
                kev = engine.flag("is_kev")
            );
            let sql = engine.sql(&sql);
            let mut query = sqlx::query_as::<_, (String, i64, Option<time::OffsetDateTime>)>(&sql);
            for id in batch {
                query = query.bind(id);
            }
            query.fetch_all(pool).await?
        });
        for (cve_id, kev, added) in rows {
            listed.insert(
                cve_id.to_lowercase(),
                KevRow {
                    cve_id,
                    kev: crate::flag(kev),
                    date_added: at(added),
                },
            );
        }
    }
    let sync = row(db).await?;
    let read = sync.as_ref().is_some_and(|r| r.last_synced_at.is_some());
    let scores = match sync.and_then(|r| r.epss_generation) {
        Some(generation) => scores_of(db, generation, &wanted).await?,
        None => HashMap::new(),
    };
    Ok((listed, scores, read))
}

#[derive(sqlx::FromRow)]
struct Ranked {
    id: i64,
    kind: String,
    identifier: Option<String>,
    description: Option<String>,
    package_name: Option<String>,
    severity: Option<String>,
    cvss_score: Option<f64>,
    epss_score: Option<f64>,
    kev: Option<i64>,
    repo_id: Option<i64>,
    container_id: Option<i64>,
}

/// The open issues no settled triage dismissed that the caller may see — the EPSS ranking's rows, named.
pub async fn ranked_rows(
    db: &Database,
    visible: &Visibility,
    names: &vectispire_domain::target_names::TargetNames,
) -> Result<Vec<RankedRow>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let narrowed = visible.as_filter().map_or_else(
        || SqlText::from("1 = 1"),
        |targets| crate::narrowing::targets_in("repo_id", "container_id", targets),
    );
    let rows: Vec<Ranked> = on!(db, |pool, engine| {
        let sql = text!(
            "select id, type as kind, identifier, description, package_name, severity, cvss_score, epss_score,
                {kev} as kev, repo_id, container_id
           from t_issue
          where state not in ('closed', 'resolved')
            and (triage_status is null or triage_status not in ('not_affected', 'will_not_fix', 'fixed'))
            and {narrowed}
          order by id",
            kev = engine.flag("is_kev"),
            narrowed
        );
        sqlx::query_as::<_, Ranked>(&engine.sql(&sql))
            .fetch_all(pool)
            .await?
    });
    let named = |repository: Option<i64>, container: Option<i64>| -> Option<String> {
        match (repository, container) {
            (Some(id), _) => names.repositories.get(&id).cloned(),
            (None, Some(id)) => names.containers.get(&id).cloned(),
            (None, None) => None,
        }
    };
    Ok(rows
        .into_iter()
        .map(|row| RankedRow {
            target_name: named(row.repo_id, row.container_id),
            id: row.id,
            kind: row.kind.into(),
            identifier: row.identifier,
            description: row.description,
            package_name: row.package_name,
            severity: row.severity.map(Into::into),
            cvss: row.cvss_score,
            epss: row.epss_score,
            kev: row.kev.is_some_and(crate::flag),
            repository_id: row.repo_id,
            container_id: row.container_id,
        })
        .collect())
}

/// The scores an issue cannot tell, and the catalogue's word — `ThreatIntelFeedService.exploitationOf`:
/// `UNKNOWN` before the first synchronisation and for an identifier that is not a CVE.
pub async fn exploitation_of(
    db: &Database,
    identifier: Option<&str>,
) -> Result<vectispire_domain::threat_intel::Exploitation> {
    use vectispire_domain::threat_intel::{Exploitation, KevListing};
    if !Exploitation::names_a_cve(identifier) {
        return Ok(Exploitation::UNKNOWN);
    }
    let id = identifier.unwrap_or_default().to_owned();
    let (listed, scores, read) = lookup(db, std::slice::from_ref(&id)).await?;
    let lower = vectispire_kernel::text::java_trim(&id).to_lowercase();
    let kev = if !read {
        KevListing::Unknown
    } else if listed.get(&lower).is_some_and(|row| row.kev) {
        KevListing::Listed
    } else {
        KevListing::NotListed
    };
    Ok(Exploitation {
        kev,
        epss: scores.get(&lower.to_uppercase()).map(|s| s.score),
    })
}

/// The issues carrying exactly this identifier, by id, with their targets — the caller narrows them.
pub async fn issues_with_identifier(
    db: &Database,
    identifier: &str,
) -> Result<Vec<(i64, Option<i64>, Option<i64>)>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(
            &engine.sql(
                "select id, repo_id, container_id from t_issue where identifier = ? order by id",
            ),
        )
        .bind(identifier)
        .fetch_all(pool)
        .await?)
    })
}
