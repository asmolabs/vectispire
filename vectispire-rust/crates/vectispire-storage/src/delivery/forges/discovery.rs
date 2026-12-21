//! Forge discovery runs (`t_forge_discovery`) and their repository snapshot (`t_forge_repository`).

use super::{corrupt, uuid_of};
use crate::SqlText;
use crate::text;
use crate::{Database, Engine, InTransaction, Result, StorageError, flag, on, within};
use std::collections::HashMap;
use uuid::Uuid;
use vectispire_domain::forges::ForgeKind;
use vectispire_domain::forges::branches::{self, BranchQuestion, LastReading};
use vectispire_domain::forges::discovery::UnreadableNamespaceExt;
use vectispire_domain::forges::discovery::{
    DiscoveredRepository, DiscoveryReason, DiscoveryState, ForgeDiscoveryView, ForgeRepositoryView,
    UnreadableNamespace,
};
use vectispire_kernel::instant::Instant;

// ------------------------------------------------------------------------------------- discoveries

#[derive(sqlx::FromRow)]
struct DiscoveryRow {
    id: i64,
    connection_id: String,
    state: String,
    reason: Option<String>,
    detail: Option<String>,
    requested_at: time::OffsetDateTime,
    requested_by: String,
    claimed_by: Option<String>,
    attempts: i32,
    started_at: Option<time::OffsetDateTime>,
    finished_at: Option<time::OffsetDateTime>,
    namespaces_seen: i32,
    repositories_seen: i32,
    repositories_skipped: i32,
    requests_made: i32,
    rate_limit_wait_seconds: i64,
    rate_limit_reset_at: Option<time::OffsetDateTime>,
    new_count: Option<i32>,
    changed_count: Option<i32>,
    gone_count: Option<i32>,
    unreadable_namespaces: Option<String>,
}

const DISCOVERY_COLUMNS: &str = "select id, connection_id, state, reason, detail, requested_at, requested_by, claimed_by,
        attempts, started_at, finished_at, namespaces_seen, repositories_seen, repositories_skipped, requests_made,
        rate_limit_wait_seconds, rate_limit_reset_at, new_count, changed_count, gone_count, unreadable_namespaces
   from t_forge_discovery";

/// A run as stored, with who holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDiscovery {
    pub view: ForgeDiscoveryView,
    pub claimed_by: Option<String>,
}

impl TryFrom<DiscoveryRow> for StoredDiscovery {
    type Error = StorageError;

    fn try_from(row: DiscoveryRow) -> Result<Self> {
        Ok(Self {
            view: ForgeDiscoveryView {
                id: row.id,
                connection_id: uuid_of(&row.connection_id)?,
                state: DiscoveryState::from_wire(&row.state)
                    .ok_or_else(|| corrupt("discovery state", &row.state))?,
                reason: row
                    .reason
                    .as_deref()
                    .map(|r| {
                        DiscoveryReason::from_wire(r).ok_or_else(|| corrupt("discovery reason", r))
                    })
                    .transpose()?,
                detail: row.detail,
                requested_at: row.requested_at.into(),
                requested_by: row.requested_by,
                attempts: row.attempts,
                started_at: row.started_at.map(Instant::from),
                finished_at: row.finished_at.map(Instant::from),
                namespaces_seen: row.namespaces_seen,
                repositories_seen: row.repositories_seen,
                repositories_skipped: row.repositories_skipped,
                requests_made: row.requests_made,
                rate_limit_wait_seconds: row.rate_limit_wait_seconds,
                rate_limit_reset_at: row.rate_limit_reset_at.map(Instant::from),
                new_count: row.new_count,
                changed_count: row.changed_count,
                gone_count: row.gone_count,
                unreadable_namespaces: UnreadableNamespace::decode(
                    row.unreadable_namespaces.as_deref(),
                ),
            },
            claimed_by: row.claimed_by,
        })
    }
}

/// A run of the connection.
pub async fn discovery(
    db: &Database,
    connection: Uuid,
    id: i64,
) -> Result<Option<StoredDiscovery>> {
    let row: Option<DiscoveryRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "{DISCOVERY_COLUMNS} where id = ? and connection_id = ?",
            DISCOVERY_COLUMNS
        )))
        .bind(id)
        .bind(connection.to_string())
        .fetch_optional(pool)
        .await?
    });
    row.map(StoredDiscovery::try_from).transpose()
}

/// A run by its id alone — what the worker reads after the claim.
pub async fn discovery_by_id(db: &Database, id: i64) -> Result<Option<StoredDiscovery>> {
    let row: Option<DiscoveryRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "{DISCOVERY_COLUMNS} where id = ?",
            DISCOVERY_COLUMNS
        )))
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    row.map(StoredDiscovery::try_from).transpose()
}

/// The connection's runs, newest first, a window of them.
pub async fn discoveries(
    db: &Database,
    connection: Uuid,
    limit: u32,
    offset: u32,
) -> Result<Vec<ForgeDiscoveryView>> {
    let rows: Vec<DiscoveryRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "{DISCOVERY_COLUMNS} where connection_id = ? order by requested_at desc, id desc limit ? offset ?"
        , DISCOVERY_COLUMNS)))
        .bind(connection.to_string())
        .bind(i64::from(limit))
        .bind(i64::from(offset))
        .fetch_all(pool)
        .await?
    });
    rows.into_iter()
        .map(|row| StoredDiscovery::try_from(row).map(|d| d.view))
        .collect()
}

/// The latest run of each connection — for the connections' list, read once.
pub async fn latest_discoveries(db: &Database) -> Result<HashMap<Uuid, ForgeDiscoveryView>> {
    let rows: Vec<DiscoveryRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "{DISCOVERY_COLUMNS} d0 where not exists (
                 select 1 from t_forge_discovery d1 where d1.connection_id = d0.connection_id
                    and (d1.requested_at > d0.requested_at or (d1.requested_at = d0.requested_at and d1.id > d0.id)))"
        , DISCOVERY_COLUMNS)))
        .fetch_all(pool)
        .await?
    });
    rows.into_iter()
        .map(|row| StoredDiscovery::try_from(row).map(|d| (d.view.connection_id, d.view)))
        .collect()
}

/// The connection's latest run that ended with something to choose from.
pub async fn latest_selectable(db: &Database, connection: Uuid) -> Result<Option<i64>> {
    let id: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(
            "select id from t_forge_discovery where connection_id = ? and state in ('completed', 'partial')
              order by requested_at desc, id desc limit 1",
        ))
        .bind(connection.to_string())
        .fetch_optional(pool)
        .await?
    });
    Ok(id)
}

/// A request refused because a run of the connection is pending or running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InProgress {
    pub id: i64,
    pub state: DiscoveryState,
}

async fn active(db: &Database, connection: Uuid) -> Result<Option<InProgress>> {
    let row: Option<(i64, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select id, state from t_forge_discovery where active_key = ?"))
            .bind(connection.to_string())
            .fetch_optional(pool)
            .await?
    });
    row.map(|(id, state)| {
        Ok(InProgress {
            id,
            state: DiscoveryState::from_wire(&state)
                .ok_or_else(|| corrupt("discovery state", &state))?,
        })
    })
    .transpose()
}

/// Queues a run, `pending`; refused with the running one when one is pending or running. **A refused insert
/// is not read as that answer until the committed row says so** — a lock timeout fails an insert too.
pub async fn request(
    db: &Database,
    connection: Uuid,
    by: &str,
    now: Instant,
) -> Result<std::result::Result<ForgeDiscoveryView, InProgress>> {
    if let Some(running) = active(db, connection).await? {
        return Ok(Err(running));
    }
    const INSERT: &str = "insert into t_forge_discovery (connection_id, state, active_key, requested_at, requested_by,
            attempts, namespaces_seen, repositories_seen, repositories_skipped, requests_made, rate_limit_wait_seconds)
         values (?, 'pending', ?, ?, ?, 0, 0, 0, 0, 0, 0)";
    let key = connection.to_string();
    let inserted = crate::insert_returning_id!(db, INSERT, |q| q
        .bind(&key)
        .bind(&key)
        .bind(now.offset_date_time())
        .bind(by));
    match inserted {
        Ok(id) => Ok(Ok(discovery(db, connection, id)
            .await?
            .ok_or_else(|| StorageError::Corrupt("a discovery just queued".to_owned()))?
            .view)),
        Err(failure) => match active(db, connection).await? {
            Some(running) => Ok(Err(running)),
            None => Err(failure),
        },
    }
}

/// The oldest waiting runs of connections whose forge is not switched off.
pub async fn waiting(db: &Database, suspended: &[ForgeKind], limit: i64) -> Result<Vec<i64>> {
    let kinds: Vec<&str> = suspended.iter().map(|k| k.wire_name()).collect();
    let exclusion = if kinds.is_empty() {
        SqlText::new()
    } else {
        text!(
            "and not exists (select c.id from t_forge_connection c where c.id = d.connection_id and c.kind in ({}))",
            crate::marks(kinds.len())
        )
    };
    let ids: Vec<i64> = on!(db, |pool, engine| {
        let text = text!(
            "select d.id from t_forge_discovery d where d.state = 'pending' {exclusion}
              order by d.requested_at, d.id limit ?",
            exclusion
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar(&sql);
        for kind in &kinds {
            query = query.bind(*kind);
        }
        query.bind(limit).fetch_all(pool).await?
    });
    Ok(ids)
}

/// Takes a waiting run for `owner`: whether it is now `owner`'s. Its counters start again from nothing — a
/// resumed run lists from the first page.
pub async fn take(
    db: &Database,
    id: i64,
    owner: &str,
    now: Instant,
    until: Instant,
) -> Result<bool> {
    let taken = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_discovery set state = 'running', claimed_by = ?, lease_expires_at = ?, started_at = ?,
                    attempts = attempts + 1, namespaces_seen = 0, repositories_seen = 0, repositories_skipped = 0,
                    requests_made = 0, rate_limit_wait_seconds = 0
              where id = ? and state = 'pending'",
        ))
        .bind(owner)
        .bind(until.offset_date_time())
        .bind(now.offset_date_time())
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(taken == 1)
}

/// What a run has read so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    pub namespaces: i32,
    pub repositories: i32,
    pub skipped: i32,
    pub requests: i32,
    pub waited_seconds: i64,
}

async fn renew_in(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    owner: &str,
    until: Instant,
    progress: Progress,
) -> Result<bool> {
    let renewed = within!(tx, |connection, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_discovery set lease_expires_at = ?, namespaces_seen = ?, repositories_seen = ?,
                    repositories_skipped = ?, requests_made = ?, rate_limit_wait_seconds = ?
              where id = ? and state = 'running' and claimed_by = ?",
        ))
        .bind(until.offset_date_time())
        .bind(progress.namespaces)
        .bind(progress.repositories)
        .bind(progress.skipped)
        .bind(progress.requests)
        .bind(progress.waited_seconds)
        .bind(id)
        .bind(owner)
        .execute(&mut *connection)
        .await?
        .rows_affected()
    });
    Ok(renewed == 1)
}

/// Renews the lease and writes the progress; `false` when the run is no longer `owner`'s.
pub async fn renew(
    db: &Database,
    id: i64,
    owner: &str,
    until: Instant,
    progress: Progress,
) -> Result<bool> {
    on!(db, |pool, _engine| {
        let mut tx = pool.begin().await?;
        let renewed = renew_in(&mut (&mut tx).into(), id, owner, until, progress).await?;
        tx.commit().await?;
        Ok(renewed)
    })
}

/// Gives a run back as it was taken, the attempt not counted — its forge was switched off meanwhile.
pub async fn give_back(db: &Database, id: i64, owner: &str) -> Result<bool> {
    let given = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_discovery set state = 'pending', claimed_by = null, lease_expires_at = null,
                    attempts = attempts - 1
              where id = ? and state = 'running' and claimed_by = ?",
        ))
        .bind(id)
        .bind(owner)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(given == 1)
}

/// Puts back every run whose lease lapsed, or fails it once its attempts are spent; how many were moved.
pub async fn recover_lapsed(
    db: &Database,
    now: Instant,
    max_attempts: i32,
    failed_detail: &str,
) -> Result<u64> {
    let at = now.offset_date_time();
    on!(db, |pool, engine| {
        let requeued = sqlx::query(&engine.sql(
            "update t_forge_discovery set state = 'pending', claimed_by = null, lease_expires_at = null
              where state = 'running' and lease_expires_at < ? and attempts < ?",
        ))
        .bind(at)
        .bind(max_attempts)
        .execute(pool)
        .await?
        .rows_affected();
        let failed = sqlx::query(&engine.sql(
            "update t_forge_discovery set state = 'failed', reason = 'executor_lost', detail = ?, finished_at = ?,
                    active_key = null, claimed_by = null, lease_expires_at = null
              where state = 'running' and lease_expires_at < ? and attempts >= ?",
        ))
        .bind(failed_detail)
        .bind(at)
        .bind(at)
        .bind(max_attempts)
        .execute(pool)
        .await?
        .rows_affected();
        Ok(requeued + failed)
    })
}

/// How many runs wait on a connection of one of these kinds.
pub async fn waiting_on(db: &Database, suspended: &[ForgeKind]) -> Result<i64> {
    if suspended.is_empty() {
        return Ok(0);
    }
    let kinds: Vec<&str> = suspended.iter().map(|k| k.wire_name()).collect();
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from t_forge_discovery d where d.state = 'pending'
               and exists (select c.id from t_forge_connection c where c.id = d.connection_id and c.kind in ({}))", engine.as_bigint("count(*)"), crate::marks(kinds.len()));
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar(&sql);
        for kind in &kinds {
            query = query.bind(*kind);
        }
        Ok(query.fetch_one(pool).await?)
    })
}

// ------------------------------------------------------------------------------------------ snapshot

#[derive(sqlx::FromRow)]
struct RepositoryRow {
    id: i64,
    connection_id: String,
    forge_id: String,
    full_path: String,
    namespace_path: String,
    personal: i64,
    name: String,
    default_branch: Option<String>,
    archived: Option<i64>,
    fork: Option<i64>,
    visibility: Option<String>,
    last_activity_at: Option<time::OffsetDateTime>,
    language: Option<String>,
    size_bytes: Option<i64>,
    http_url: Option<String>,
    ssh_url: Option<String>,
    web_url: Option<String>,
    first_seen_by: i64,
    first_seen_at: time::OffsetDateTime,
    last_seen_by: i64,
    last_seen_at: time::OffsetDateTime,
    changed_by: Option<i64>,
    change_summary: Option<String>,
    gone_by: Option<i64>,
    gone_at: Option<time::OffsetDateTime>,
    tracked_branches: Option<String>,
    branches_asked: Option<String>,
    branches_read_activity_at: Option<time::OffsetDateTime>,
}

impl TryFrom<RepositoryRow> for ForgeRepositoryView {
    type Error = StorageError;

    fn try_from(row: RepositoryRow) -> Result<Self> {
        Ok(Self {
            id: row.id,
            connection_id: uuid_of(&row.connection_id)?,
            forge_id: row.forge_id,
            full_path: row.full_path,
            namespace_path: row.namespace_path,
            personal: flag(row.personal),
            name: row.name,
            default_branch: row.default_branch,
            archived: row.archived.map(flag),
            fork: row.fork.map(flag),
            visibility: row.visibility,
            last_activity_at: row.last_activity_at.map(Instant::from),
            language: row.language,
            tracked_branches: branches::decode(row.tracked_branches.as_deref())
                .map(|names| names.into_iter().collect()),
            branches_asked: row.branches_asked,
            branches_read_activity_at: row.branches_read_activity_at.map(Instant::from),
            size_bytes: row.size_bytes,
            http_url: row.http_url,
            ssh_url: row.ssh_url,
            web_url: row.web_url,
            first_seen_by: row.first_seen_by,
            first_seen_at: row.first_seen_at.into(),
            last_seen_by: row.last_seen_by,
            last_seen_at: row.last_seen_at.into(),
            changed_by: row.changed_by,
            change_summary: row.change_summary,
            gone_by: row.gone_by,
            gone_at: row.gone_at.map(Instant::from),
        })
    }
}

fn repository_columns(engine: Engine) -> SqlText {
    text!(
        "select id, connection_id, forge_id, full_path, namespace_path, {} as personal, name, default_branch,
                {} as archived, {} as fork, visibility, last_activity_at, language, size_bytes, http_url, ssh_url, web_url,
                first_seen_by, first_seen_at, last_seen_by, last_seen_at, changed_by, change_summary, gone_by, gone_at,
                tracked_branches, branches_asked, branches_read_activity_at
           from t_forge_repository", engine.flag("personal"), engine.flag("archived"), engine.flag("fork"))
}

/// A page of a run's repositories by full path, and how many there are — `change` the column it is read by.
pub async fn repositories_page(
    db: &Database,
    connection: Uuid,
    discovery: i64,
    column: SnapshotColumn,
    limit: u32,
    offset: u32,
) -> Result<(Vec<ForgeRepositoryView>, i64)> {
    let column = column.name();
    let (rows, total): (Vec<RepositoryRow>, i64) = on!(db, |pool, engine| {
        let rows = sqlx::query_as(&engine.sql(&text!(
            "{} where connection_id = ? and {column} = ? order by full_path, id limit ? offset ?",
            repository_columns(engine),
            column
        )))
        .bind(connection.to_string())
        .bind(discovery)
        .bind(i64::from(limit))
        .bind(i64::from(offset))
        .fetch_all(pool)
        .await?;
        let total = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_forge_repository where connection_id = ? and {column} = ?",
            engine.as_bigint("count(*)"),
            column
        )))
        .bind(connection.to_string())
        .bind(discovery)
        .fetch_one(pool)
        .await?;
        (rows, total)
    });
    Ok((
        rows.into_iter()
            .map(ForgeRepositoryView::try_from)
            .collect::<Result<_>>()?,
        total,
    ))
}

/// The snapshot column a reader's word selects by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotColumn {
    LastSeenBy,
    FirstSeenBy,
    ChangedBy,
    GoneBy,
}

impl SnapshotColumn {
    const fn name(self) -> &'static str {
        match self {
            Self::LastSeenBy => "last_seen_by",
            Self::FirstSeenBy => "first_seen_by",
            Self::ChangedBy => "changed_by",
            Self::GoneBy => "gone_by",
        }
    }
}

/// Every repository the run listed and that is not gone since — what the selection reads.
pub async fn listed_by(
    db: &Database,
    connection: Uuid,
    discovery: i64,
) -> Result<Vec<ForgeRepositoryView>> {
    let rows: Vec<RepositoryRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&text!(
            "{} where connection_id = ? and first_seen_by <= ? and last_seen_by >= ? and gone_by is null", repository_columns(engine))))
        .bind(connection.to_string())
        .bind(discovery)
        .bind(discovery)
        .fetch_all(pool)
        .await?
    });
    rows.into_iter()
        .map(ForgeRepositoryView::try_from)
        .collect()
}

/// The snapshot's rows for these forge ids — the page's comparison.
async fn known_in(
    tx: &mut InTransaction<'_, '_>,
    connection: Uuid,
    forge_ids: &[&str],
) -> Result<HashMap<String, ForgeRepositoryView>> {
    if forge_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<RepositoryRow> = within!(tx, |conn, engine| {
        let text = text!(
            "{} where connection_id = ? and forge_id in ({})",
            repository_columns(engine),
            crate::marks(forge_ids.len())
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql).bind(connection.to_string());
        for id in forge_ids {
            query = query.bind(*id);
        }
        query.fetch_all(&mut *conn).await?
    });
    rows.into_iter()
        .map(|row| ForgeRepositoryView::try_from(row).map(|r| (r.forge_id.clone(), r)))
        .collect()
}

/// What one page did to the snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageWritten {
    /// The forge ids whose language is worth one more request: new ones, and those active since it was read.
    pub languages_wanted: Vec<String>,
    /// The repositories whose tracked branches are worth asking about ([`branches::stale`]): new ones, those
    /// active or given another default branch since their branches were read, those never read under the names
    /// tracked now.
    pub branches_wanted: Vec<BranchQuestion>,
}

/// Writes a page into the snapshot, each repository compared with what it knew — in a transaction that
/// renews the lease first and writes nothing when the run is no longer `owner`'s. `None`: the lease is lost.
#[allow(clippy::too_many_arguments)]
pub async fn write_page(
    db: &Database,
    connection: Uuid,
    discovery: i64,
    owner: &str,
    until: Instant,
    progress: Progress,
    page: &[DiscoveredRepository],
    tracked_asked: &str,
    now: Instant,
) -> Result<Option<PageWritten>> {
    on!(db, |pool, _engine| {
        let mut tx = pool.begin().await?;
        let written = write_page_in(
            &mut (&mut tx).into(),
            connection,
            discovery,
            owner,
            until,
            progress,
            (page, tracked_asked),
            now,
        )
        .await?;
        if written.is_some() {
            tx.commit().await?;
        }
        Ok(written)
    })
}

#[allow(clippy::too_many_arguments)]
async fn write_page_in(
    tx: &mut InTransaction<'_, '_>,
    connection: Uuid,
    discovery: i64,
    owner: &str,
    until: Instant,
    progress: Progress,
    (page, tracked_asked): (&[DiscoveredRepository], &str),
    now: Instant,
) -> Result<Option<PageWritten>> {
    if !renew_in(tx, discovery, owner, until, progress).await? {
        return Ok(None);
    }
    let ids: Vec<&str> = page.iter().map(|r| r.forge_id.as_str()).collect();
    let known = known_in(tx, connection, &ids).await?;
    let mut written = PageWritten::default();
    for repository in page {
        match known.get(&repository.forge_id) {
            None => {
                written.languages_wanted.push(repository.forge_id.clone());
                written.branches_wanted.push(question(repository));
                insert_repository_in(tx, connection, discovery, repository, now).await?;
            }
            Some(row) => {
                // Compared with the previous run's reading — not with this run's own, which a resumed attempt
                // already wrote: its changes were counted then.
                let earlier = row.last_seen_by != discovery && row.first_seen_by != discovery;
                let changes = if earlier {
                    repository.changes_since(
                        Some(&row.full_path),
                        row.default_branch.as_deref(),
                        row.archived,
                        row.gone_by.is_some(),
                    )
                } else {
                    Vec::new()
                };
                if row.last_activity_at != repository.last_activity_at
                    || (row.last_seen_by == discovery && row.language.is_none())
                {
                    written.languages_wanted.push(repository.forge_id.clone());
                }
                let last = LastReading {
                    asked: row.branches_asked.as_deref(),
                    activity: row.branches_read_activity_at,
                    default_branch: row.default_branch.as_deref(),
                };
                if branches::stale(
                    &last,
                    tracked_asked,
                    repository.last_activity_at,
                    repository.default_branch.as_deref(),
                ) {
                    written.branches_wanted.push(question(repository));
                }
                update_repository_in(tx, row.id, discovery, repository, &changes, now).await?;
            }
        }
    }
    Ok(Some(written))
}

fn question(repository: &DiscoveredRepository) -> BranchQuestion {
    BranchQuestion {
        forge_id: repository.forge_id.clone(),
        full_path: repository.full_path.clone(),
        default_branch: repository.default_branch.clone(),
        activity: repository.last_activity_at,
    }
}

async fn insert_repository_in(
    tx: &mut InTransaction<'_, '_>,
    connection: Uuid,
    discovery: i64,
    r: &DiscoveredRepository,
    now: Instant,
) -> Result<()> {
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "insert into t_forge_repository (connection_id, forge_id, full_path, namespace_path, personal, name,
                    default_branch, archived, fork, visibility, last_activity_at, language, size_bytes, http_url, ssh_url,
                    web_url, first_seen_by, first_seen_at, last_seen_by, last_seen_at)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(connection.to_string())
        .bind(&r.forge_id)
        .bind(&r.full_path)
        .bind(&r.namespace_path)
        .bind(r.personal)
        .bind(&r.name)
        .bind(&r.default_branch)
        .bind(r.archived)
        .bind(r.fork)
        .bind(&r.visibility)
        .bind(r.last_activity_at.map(Instant::offset_date_time))
        .bind(&r.language)
        .bind(r.size_bytes)
        .bind(&r.http_url)
        .bind(&r.ssh_url)
        .bind(&r.web_url)
        .bind(discovery)
        .bind(now.offset_date_time())
        .bind(discovery)
        .bind(now.offset_date_time())
        .execute(&mut *conn)
        .await?;
    });
    Ok(())
}

async fn update_repository_in(
    tx: &mut InTransaction<'_, '_>,
    id: i64,
    discovery: i64,
    r: &DiscoveredRepository,
    changes: &[String],
    now: Instant,
) -> Result<()> {
    let summary = (!changes.is_empty())
        .then(|| vectispire_domain::forges::discovery::change_summary(changes));
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_repository set language = coalesce(?, language), full_path = ?, namespace_path = ?,
                    personal = ?, name = ?, default_branch = ?, archived = ?, fork = ?, visibility = ?,
                    last_activity_at = ?, size_bytes = ?, http_url = ?, ssh_url = ?, web_url = ?, last_seen_by = ?,
                    last_seen_at = ?, gone_by = null, gone_at = null,
                    changed_by = case when ? then ? else changed_by end,
                    change_summary = case when ? then ? else change_summary end
              where id = ?",
        ))
        .bind(&r.language)
        .bind(&r.full_path)
        .bind(&r.namespace_path)
        .bind(r.personal)
        .bind(&r.name)
        .bind(&r.default_branch)
        .bind(r.archived)
        .bind(r.fork)
        .bind(&r.visibility)
        .bind(r.last_activity_at.map(Instant::offset_date_time))
        .bind(r.size_bytes)
        .bind(&r.http_url)
        .bind(&r.ssh_url)
        .bind(&r.web_url)
        .bind(discovery)
        .bind(now.offset_date_time())
        .bind(summary.is_some())
        .bind(discovery)
        .bind(summary.is_some())
        .bind(&summary)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    });
    Ok(())
}

/// A repository's main language, or unknown.
pub async fn set_language(
    db: &Database,
    connection: Uuid,
    forge_id: &str,
    language: Option<&str>,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_repository set language = ? where connection_id = ? and forge_id = ?",
        ))
        .bind(language)
        .bind(connection.to_string())
        .bind(forge_id)
        .execute(pool)
        .await?;
    });
    Ok(())
}

/// The tracked branches a run read after listing — `present` `None` when the forge did not answer for every
/// name — with what the reading asked and the activity it was read at.
pub async fn set_tracked_branches(
    db: &Database,
    connection: Uuid,
    forge_id: &str,
    present: Option<&str>,
    asked: &str,
    activity: Option<Instant>,
) -> Result<()> {
    on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_repository set tracked_branches = ?, branches_asked = ?, branches_read_activity_at = ?
              where connection_id = ? and forge_id = ?",
        ))
        .bind(present)
        .bind(asked)
        .bind(activity.map(Instant::offset_date_time))
        .bind(connection.to_string())
        .bind(forge_id)
        .execute(pool)
        .await?;
    });
    Ok(())
}

/// How a run ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ending {
    pub state: DiscoveryState,
    pub reason: Option<DiscoveryReason>,
    pub detail: Option<String>,
    pub rate_limit_reset_at: Option<Instant>,
    /// Lower-cased namespaces the run read — gone is marked within them only — when the forge withheld some
    /// unnamed; `None` otherwise.
    pub gone_within: Option<Vec<String>>,
    /// Lower-cased namespaces the token could not read: nothing in them is marked gone.
    pub unreadable: Vec<String>,
    pub unreadable_column: Option<String>,
}

/// Ends the run with its comparison — gone marked when, and only when, it completed; new and changed counted
/// whatever the end — rolled back whole when the run is no longer `owner`'s. Whether it ended.
pub async fn finish(
    db: &Database,
    connection: Uuid,
    discovery: i64,
    owner: &str,
    ending: &Ending,
    progress: Progress,
    now: Instant,
) -> Result<bool> {
    on!(db, |pool, _engine| {
        let mut tx = pool.begin().await?;
        let ended = finish_in(
            &mut (&mut tx).into(),
            connection,
            discovery,
            owner,
            ending,
            progress,
            now,
        )
        .await?;
        if ended {
            tx.commit().await?;
        }
        Ok(ended)
    })
}

#[allow(clippy::too_many_arguments)]
async fn finish_in(
    tx: &mut InTransaction<'_, '_>,
    connection: Uuid,
    discovery: i64,
    owner: &str,
    ending: &Ending,
    progress: Progress,
    now: Instant,
) -> Result<bool> {
    let key = connection.to_string();
    let at = now.offset_date_time();
    let gone: Option<i64> = if ending.state == DiscoveryState::Completed {
        Some(mark_gone_in(tx, &key, discovery, at, ending).await?)
    } else {
        None
    };
    let (new_count, changed_count): (i64, i64) = within!(tx, |conn, engine| {
        let count = |column: &'static str| {
            engine
                .sql(&text!(
                    "select {} from t_forge_repository where connection_id = ? and {column} = ?",
                    engine.as_bigint("count(*)"),
                    column
                ))
                .into_owned()
        };
        let new: i64 = sqlx::query_scalar(&count("first_seen_by"))
            .bind(&key)
            .bind(discovery)
            .fetch_one(&mut *conn)
            .await?;
        let changed: i64 = sqlx::query_scalar(&count("changed_by"))
            .bind(&key)
            .bind(discovery)
            .fetch_one(&mut *conn)
            .await?;
        (new, changed)
    });
    let finished = within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_discovery set state = ?, reason = ?, detail = ?, finished_at = ?, active_key = null,
                    claimed_by = null, lease_expires_at = null, namespaces_seen = ?, repositories_seen = ?,
                    repositories_skipped = ?, requests_made = ?, rate_limit_wait_seconds = ?, rate_limit_reset_at = ?,
                    new_count = ?, changed_count = ?, gone_count = ?, unreadable_namespaces = ?
              where id = ? and state = 'running' and claimed_by = ?",
        ))
        .bind(ending.state.wire_name())
        .bind(ending.reason.map(DiscoveryReason::wire_name))
        .bind(&ending.detail)
        .bind(at)
        .bind(progress.namespaces)
        .bind(progress.repositories)
        .bind(progress.skipped)
        .bind(progress.requests)
        .bind(progress.waited_seconds)
        .bind(ending.rate_limit_reset_at.map(Instant::offset_date_time))
        .bind(i32::try_from(new_count).unwrap_or(i32::MAX))
        .bind(i32::try_from(changed_count).unwrap_or(i32::MAX))
        .bind(gone.map(|g| i32::try_from(g).unwrap_or(i32::MAX)))
        .bind(&ending.unreadable_column)
        .bind(discovery)
        .bind(owner)
        .execute(&mut *conn)
        .await?
        .rows_affected()
    });
    Ok(finished == 1)
}

/// Marks gone what the completed run did not list — but nothing in a namespace it could not read, and only
/// within the namespaces it read when the forge withheld some unnamed. How many.
async fn mark_gone_in(
    tx: &mut InTransaction<'_, '_>,
    key: &str,
    discovery: i64,
    at: time::OffsetDateTime,
    ending: &Ending,
) -> Result<i64> {
    const BATCH: usize = 1_000;
    if let Some(read) = &ending.gone_within {
        let mut gone = 0_u64;
        for batch in read.chunks(BATCH) {
            gone += within!(tx, |conn, engine| {
                let text = text!(
                    "update t_forge_repository set gone_by = ?, gone_at = ?
                      where connection_id = ? and last_seen_by <> ? and gone_by is null and lower(namespace_path) in ({})", crate::marks(batch.len()));
                let sql = engine.sql(&text);
                let mut query = sqlx::query(&sql)
                    .bind(discovery)
                    .bind(at)
                    .bind(key)
                    .bind(discovery);
                for namespace in batch {
                    query = query.bind(namespace);
                }
                query.execute(&mut *conn).await?.rows_affected()
            });
        }
        return Ok(i64::try_from(gone).unwrap_or(i64::MAX));
    }
    let marked = within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "update t_forge_repository set gone_by = ?, gone_at = ?
              where connection_id = ? and last_seen_by <> ? and gone_by is null",
        ))
        .bind(discovery)
        .bind(at)
        .bind(key)
        .bind(discovery)
        .execute(&mut *conn)
        .await?
        .rows_affected()
    });
    let mut taken_back = 0_u64;
    for batch in ending.unreadable.chunks(BATCH) {
        taken_back += within!(tx, |conn, engine| {
            let text = text!(
                "update t_forge_repository set gone_by = null, gone_at = null
                  where connection_id = ? and gone_by = ? and lower(namespace_path) in ({})",
                crate::marks(batch.len())
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql).bind(key).bind(discovery);
            for namespace in batch {
                query = query.bind(namespace);
            }
            query.execute(&mut *conn).await?.rows_affected()
        });
    }
    Ok(i64::try_from(marked.saturating_sub(taken_back)).unwrap_or(i64::MAX))
}
