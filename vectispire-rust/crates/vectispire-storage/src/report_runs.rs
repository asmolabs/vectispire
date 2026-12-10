//! Report runs — Java's `ReportRunRepository`, `ReportExportRepository`, `ReportDocumentRepository` and
//! `ReportWithdrawals`: a request queued, the queue's claim and its two sweeps, a run's end with its export
//! and its package, and the evidence window's purge.
//!
//! **The scan queue's pattern** (decision 0035 §2): the waiting runs read oldest first, each taken by a
//! conditional update naming the state it expects — of two executors racing on one run exactly one takes it,
//! and no row lock is held. **Every write after the take names its owner**, the run's state and the executor
//! that took it, so an executor whose lease lapsed — its run failed as lost meanwhile — writes nothing.

use crate::{Database, Engine, Result, StorageError, on};
use std::collections::BTreeMap;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::report_runs::{LISTED, PRODUCTIONS, RunRow, Withdrawal};
use vectispire_domain::report_runs::{RunReason, RunState, active_key};
use vectispire_kernel::instant::Instant;

const COLUMNS: &str = "id, project_id, project_name, plugin_id, state, reason, detail, requested_at, requested_by,
    started_at, exported_at, finished_at, manifest_digest, image_digest, signer_identity, signer_issuer,
    signer_key_sha256, export_schema_version, export_sha256, export_size, exit_code, output_size, output_sha256,
    product_version, output_media_type, signing_key_id, package_sha256, export_targets";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    project_id: i64,
    project_name: Option<String>,
    plugin_id: String,
    state: String,
    reason: Option<String>,
    detail: Option<String>,
    requested_at: time::OffsetDateTime,
    requested_by: String,
    started_at: Option<time::OffsetDateTime>,
    exported_at: Option<time::OffsetDateTime>,
    finished_at: Option<time::OffsetDateTime>,
    manifest_digest: Option<String>,
    image_digest: Option<String>,
    signer_identity: Option<String>,
    signer_issuer: Option<String>,
    signer_key_sha256: Option<String>,
    export_schema_version: Option<String>,
    export_sha256: Option<String>,
    export_size: Option<i64>,
    exit_code: Option<i32>,
    output_size: Option<i64>,
    output_sha256: Option<String>,
    product_version: Option<String>,
    output_media_type: Option<String>,
    signing_key_id: Option<String>,
    package_sha256: Option<String>,
    export_targets: Option<String>,
}

impl From<Row> for RunRow {
    fn from(r: Row) -> Self {
        let at = |t: Option<time::OffsetDateTime>| t.map(Instant::from);
        Self {
            id: r.id,
            project_id: r.project_id,
            project_name: r.project_name,
            plugin_id: r.plugin_id,
            state: r.state,
            reason: r.reason,
            detail: r.detail,
            requested_at: r.requested_at.into(),
            requested_by: r.requested_by,
            started_at: at(r.started_at),
            exported_at: at(r.exported_at),
            finished_at: at(r.finished_at),
            manifest_digest: r.manifest_digest,
            image_digest: r.image_digest,
            signer_identity: r.signer_identity,
            signer_issuer: r.signer_issuer,
            signer_key_sha256: r.signer_key_sha256,
            export_schema_version: r.export_schema_version,
            export_sha256: r.export_sha256,
            export_size: r.export_size,
            exit_code: r.exit_code,
            output_size: r.output_size,
            output_sha256: r.output_sha256,
            product_version: r.product_version,
            output_media_type: r.output_media_type,
            signing_key_id: r.signing_key_id,
            package_sha256: r.package_sha256,
            export_targets: r.export_targets,
        }
    }
}

/// A project's runs, newest first (requested, then id): one window, or the latest [`LISTED`].
pub async fn runs(
    db: &Database,
    project_id: i64,
    window: Option<ListWindow>,
) -> Result<Vec<RunRow>> {
    let (limit, offset) = window.map_or((LISTED, 0), |w| {
        (i64::from(w.limit()), i64::from(w.offset()))
    });
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select {COLUMNS} from t_report_run where project_id = ?
              order by requested_at desc, id desc limit ? offset ?"
        )))
        .bind(project_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// One run of the project; `None` for a run that is another project's.
pub async fn run(db: &Database, project_id: i64, run_id: i64) -> Result<Option<RunRow>> {
    let row: Option<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select {COLUMNS} from t_report_run where id = ? and project_id = ?"
        )))
        .bind(run_id)
        .bind(project_id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

/// The produced runs whose output or package is `digest`, newest first, at most [`PRODUCTIONS`].
pub async fn produced_with_digest(db: &Database, digest: &str) -> Result<Vec<RunRow>> {
    let rows: Vec<Row> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select {COLUMNS} from t_report_run where state = 'produced' and (output_sha256 = ? or package_sha256 = ?)
              order by finished_at desc, id desc limit ?"
        )))
        .bind(digest)
        .bind(digest)
        .bind(PRODUCTIONS)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// A run's package and its SHA-256, while it is kept.
pub async fn document(db: &Database, run_id: i64) -> Result<Option<(Vec<u8>, String)>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(
            &engine.sql("select content, sha256 from t_report_document where run_id = ?"),
        )
        .bind(run_id)
        .fetch_optional(pool)
        .await?)
    })
}

/// Whether a run's package is still kept.
pub async fn document_kept(db: &Database, run_id: i64) -> Result<bool> {
    let found: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select run_id from t_report_document where run_id = ?"))
            .bind(run_id)
            .fetch_optional(pool)
            .await?
    });
    Ok(found.is_some())
}

/// The withdrawals among these manifest digests, by digest. Bound, a parameter each.
pub async fn withdrawals(
    db: &Database,
    digests: &[String],
) -> Result<BTreeMap<String, Withdrawal>> {
    let mut distinct: Vec<&String> = digests.iter().collect();
    distinct.sort();
    distinct.dedup();
    if distinct.is_empty() {
        return Ok(BTreeMap::new());
    }
    let marks = vec!["?"; distinct.len()].join(", ");
    type Found = (
        String,
        Option<time::OffsetDateTime>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Found> = on!(db, |pool, engine| {
        let text = format!(
            "select digest, withdrawn_at, withdrawn_by, withdrawal_justification from t_report_plugin_manifest
              where status = 'withdrawn' and digest in ({marks})"
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for digest in &distinct {
            query = query.bind(*digest);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|(digest, at, by, justification)| {
            (
                digest,
                Withdrawal {
                    withdrawn_at: at.map(Instant::from),
                    withdrawn_by: by,
                    justification,
                },
            )
        })
        .collect())
}

/// A run as the executor reads it at the claim: the row, and who asked, from where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub run: RunRow,
    pub requested_by_id: i64,
    pub requester_locale: Option<String>,
}

/// One run by id, whatever its project.
pub async fn claimed(db: &Database, run_id: i64) -> Result<Option<Claimed>> {
    #[derive(sqlx::FromRow)]
    struct Found {
        #[sqlx(flatten)]
        row: Row,
        requested_by_id: i64,
        requester_locale: Option<String>,
    }
    let found: Option<Found> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select {COLUMNS}, requested_by_id, requester_locale from t_report_run where id = ?"
        )))
        .bind(run_id)
        .fetch_optional(pool)
        .await?
    });
    Ok(found.map(|f| Claimed {
        run: f.row.into(),
        requested_by_id: f.requested_by_id,
        requester_locale: f.requester_locale,
    }))
}

/// A report asked for.
#[derive(Debug, Clone, Copy)]
pub struct NewRun<'a> {
    pub project_id: i64,
    pub project_name: &'a str,
    pub plugin_id: &'a str,
    /// At the column's precision: the 202 states it, and the provenance reads it back from the row.
    pub requested_at: Instant,
    pub requested_by: &'a str,
    pub requested_by_id: i64,
    pub requester_locale: Option<&'a str>,
}

/// What became of a request — queued, or the refusal Java answers before anything is queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requested {
    Queued(Box<RunRow>),
    /// Not registered, or not switched on for the project — the same words for both.
    NotSwitchedOn,
    Disabled,
    NotApproved,
    /// A run of this plugin for this project is pending or running.
    InProgress,
}

/// Queues a report — `ReportRunService.request`'s transaction. **The unique active key arbitrates** two
/// racing requests; and a failed insert is not proof of a lost race — a lock timeout fails one too — so the
/// committed row is asked before the request is told to wait.
pub async fn request(db: &Database, run: &NewRun<'_>) -> Result<Requested> {
    match request_once(db, run).await {
        Err(StorageError::Database(failure)) => {
            if active(db, run.plugin_id, run.project_id).await? {
                Ok(Requested::InProgress)
            } else {
                Err(StorageError::Database(failure))
            }
        }
        answered => answered,
    }
}

async fn active(db: &Database, plugin: &str, project: i64) -> Result<bool> {
    let found: Option<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select id from t_report_run where active_key = ?"))
            .bind(active_key(plugin, project))
            .fetch_optional(pool)
            .await?
    });
    Ok(found.is_some())
}

async fn request_once(db: &Database, run: &NewRun<'_>) -> Result<Requested> {
    const INSERT: &str = "insert into t_report_run (project_id, project_name, plugin_id, state, active_key, requested_at,
        requested_by, requested_by_id, requester_locale) values (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    let key = active_key(run.plugin_id, run.project_id);
    let id: Option<i64> = on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let plugin: Option<(i64, Option<String>)> = sqlx::query_as(&engine.sql(&format!(
            "select {}, approved_digest from t_report_plugin p where p.id = ?
                and exists (select 1 from t_report_plugin_activation a where a.plugin_id = p.id and a.project_id = ?)",
            engine.flag("p.enabled")
        )))
        .bind(run.plugin_id)
        .bind(run.project_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((enabled, approved)) = plugin else {
            return Ok(Requested::NotSwitchedOn);
        };
        if enabled == 0 {
            return Ok(Requested::Disabled);
        }
        if approved.is_none() {
            return Ok(Requested::NotApproved);
        }
        let waiting: Option<i64> =
            sqlx::query_scalar(&engine.sql("select id from t_report_run where active_key = ?"))
                .bind(&key)
                .fetch_optional(&mut *tx)
                .await?;
        if waiting.is_some() {
            return Ok(Requested::InProgress);
        }
        macro_rules! bound {
            ($query:expr) => {
                $query
                    .bind(run.project_id)
                    .bind(run.project_name)
                    .bind(run.plugin_id)
                    .bind(RunState::Pending.wire_name())
                    .bind(&key)
                    .bind(run.requested_at.offset_date_time())
                    .bind(run.requested_by)
                    .bind(run.requested_by_id)
                    .bind(run.requester_locale)
            };
        }
        let id: i64 = match engine {
            Engine::MySql => {
                bound!(sqlx::query(INSERT)).execute(&mut *tx).await?;
                sqlx::query_scalar("select cast(last_insert_id() as signed)")
                    .fetch_one(&mut *tx)
                    .await?
            }
            Engine::Postgres => {
                let text = format!("{} returning id", engine.sql(INSERT));
                bound!(sqlx::query_scalar(sqlx::AssertSqlSafe(text)))
                    .fetch_one(&mut *tx)
                    .await?
            }
        };
        tx.commit().await?;
        Some(id)
    });
    let Some(id) = id else {
        return Ok(Requested::InProgress);
    };
    run_by_id(db, id)
        .await?
        .map(|run| Requested::Queued(Box::new(run)))
        .ok_or_else(|| StorageError::Corrupt(format!("Report run {id} vanished once queued.")))
}

async fn run_by_id(db: &Database, id: i64) -> Result<Option<RunRow>> {
    Ok(claimed(db, id).await?.map(|c| c.run))
}

/// How many waiting runs a claim reads before it gives up for this turn: a few lost races, no more.
pub const CANDIDATES: i64 = 8;

/// The waiting runs, oldest first — a claim's candidates.
pub async fn waiting(db: &Database) -> Result<Vec<i64>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(
            "select id from t_report_run where state = ? order by requested_at asc, id asc limit ?",
        ))
        .bind(RunState::Pending.wire_name())
        .bind(CANDIDATES)
        .fetch_all(pool)
        .await?)
    })
}

/// Takes one waiting run for `owner`: true for the executor whose update matched, false for any other.
pub async fn take(
    db: &Database,
    run_id: i64,
    owner: &str,
    started_at: Instant,
    lease_expires_at: Instant,
) -> Result<bool> {
    let taken = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_report_run set state = ?, claimed_by = ?, started_at = ?, lease_expires_at = ?
              where id = ? and state = ?",
        ))
        .bind(RunState::Running.wire_name())
        .bind(owner)
        .bind(started_at.offset_date_time())
        .bind(lease_expires_at.offset_date_time())
        .bind(run_id)
        .bind(RunState::Pending.wire_name())
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(taken == 1)
}

/// Extends `owner`'s lease: false once the run ended, was failed as lost, or is another executor's.
pub async fn renew(
    db: &Database,
    run_id: i64,
    owner: &str,
    lease_expires_at: Instant,
) -> Result<bool> {
    let renewed = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_report_run set lease_expires_at = ? where id = ? and state = ? and claimed_by = ?",
        ))
        .bind(lease_expires_at.offset_date_time())
        .bind(run_id)
        .bind(RunState::Running.wire_name())
        .bind(owner)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(renewed == 1)
}

/// The runs whose executor stopped answering: running, their lease lapsed.
pub async fn lapsed(db: &Database, as_of: Instant) -> Result<Vec<i64>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(
            "select id from t_report_run where state = ? and lease_expires_at < ? order by id",
        ))
        .bind(RunState::Running.wire_name())
        .bind(as_of.offset_date_time())
        .fetch_all(pool)
        .await?)
    })
}

/// Fails a run whose lease lapsed — only while it still has: an executor that came back and finished it in
/// between keeps what it wrote.
pub async fn fail_lapsed(db: &Database, run_id: i64, detail: &str, as_of: Instant) -> Result<bool> {
    let ended = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_report_run set state = ?, reason = ?, detail = ?, finished_at = ?, active_key = null,
                    claimed_by = null, lease_expires_at = null
              where id = ? and state = ? and lease_expires_at < ?",
        ))
        .bind(RunState::Failed.wire_name())
        .bind(RunReason::ExecutorLost.wire_name())
        .bind(detail)
        .bind(as_of.offset_date_time())
        .bind(run_id)
        .bind(RunState::Running.wire_name())
        .bind(as_of.offset_date_time())
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(ended == 1)
}

/// Whether any executor is at work, or was lately: runs running, or started after `since`.
pub async fn executors_seen_since(db: &Database, since: Instant) -> Result<i64> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_report_run where state = ? or started_at > ?",
            engine.as_bigint("count(*)")
        )))
        .bind(RunState::Running.wire_name())
        .bind(since.offset_date_time())
        .fetch_one(pool)
        .await?)
    })
}

/// The runs still waiting that were asked before `before`.
pub async fn unclaimed(db: &Database, before: Instant) -> Result<Vec<i64>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_scalar(
            &engine.sql(
                "select id from t_report_run where state = ? and requested_at < ? order by id",
            ),
        )
        .bind(RunState::Pending.wire_name())
        .bind(before.offset_date_time())
        .fetch_all(pool)
        .await?)
    })
}

/// Fails a run nobody claimed — only while nobody has: a take that won the race keeps the run.
pub async fn fail_unclaimed(
    db: &Database,
    run_id: i64,
    detail: &str,
    as_of: Instant,
) -> Result<bool> {
    let ended = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_report_run set state = ?, reason = ?, detail = ?, finished_at = ?, active_key = null
              where id = ? and state = ?",
        ))
        .bind(RunState::Failed.wire_name())
        .bind(RunReason::ExecutorUnavailable.wire_name())
        .bind(detail)
        .bind(as_of.offset_date_time())
        .bind(run_id)
        .bind(RunState::Pending.wire_name())
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(ended == 1)
}

/// The plugin's approved manifest — its digest and stored JSON — while the plugin is enabled, switched on
/// for the project, and its approved digest still `approved`; `None` otherwise.
pub async fn approved_manifest(
    db: &Database,
    plugin: &str,
    project: i64,
) -> Result<Option<(String, String)>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as(&engine.sql(&format!(
            "select m.digest, m.manifest from t_report_plugin p
               join t_report_plugin_manifest m on m.digest = p.approved_digest and m.plugin_id = p.id
              where p.id = ? and {} = 1 and m.status = 'approved'
                and exists (select 1 from t_report_plugin_activation a where a.plugin_id = p.id and a.project_id = ?)",
            engine.flag("p.enabled")
        )))
        .bind(plugin)
        .bind(project)
        .fetch_optional(pool)
        .await?)
    })
}

/// Whether the manifest a run was claimed with has been withdrawn since.
pub async fn manifest_withdrawn(db: &Database, digest: &str) -> Result<bool> {
    let found: Option<String> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(
            "select digest from t_report_plugin_manifest where digest = ? and status = 'withdrawn'",
        ))
        .bind(digest)
        .fetch_optional(pool)
        .await?
    });
    Ok(found.is_some())
}

/// Everything a run learnt, written at its end.
#[derive(Debug, Clone, Default)]
pub struct Ending<'a> {
    pub state: Option<RunState>,
    pub reason: Option<RunReason>,
    pub detail: Option<&'a str>,
    pub finished_at: Option<Instant>,
    pub project_name: Option<&'a str>,
    pub exported_at: Option<Instant>,
    pub manifest_digest: Option<&'a str>,
    pub image_digest: Option<&'a str>,
    pub signer_identity: Option<&'a str>,
    pub signer_issuer: Option<&'a str>,
    pub signer_key_sha256: Option<&'a str>,
    pub export_schema_version: Option<&'a str>,
    pub export_sha256: Option<&'a str>,
    pub export_size: Option<i64>,
    pub export_targets: Option<&'a str>,
    pub exit_code: Option<i32>,
    pub output_size: Option<i64>,
    pub output_sha256: Option<&'a str>,
    pub product_version: Option<&'a str>,
    pub output_media_type: Option<&'a str>,
    pub signing_key_id: Option<&'a str>,
    pub package_sha256: Option<&'a str>,
}

/// What a produced run keeps: the export it was handed and its signed package.
#[derive(Debug, Clone, Copy)]
pub struct Kept<'a> {
    pub export: &'a [u8],
    pub export_sha256: &'a str,
    pub package: &'a [u8],
    pub package_sha256: &'a str,
}

/// Ends a run `owner` still holds, with everything it learnt, and for a produced run its export and its
/// package **in the same transaction** — a run recorded produced always has its document, and a run that is no
/// longer this executor's stores neither. False, nothing written, when the run is no longer `owner`'s.
pub async fn finish(
    db: &Database,
    run_id: i64,
    owner: &str,
    ending: &Ending<'_>,
    kept: Option<Kept<'_>>,
) -> Result<bool> {
    let state = ending
        .state
        .ok_or_else(|| StorageError::Corrupt("A run ends in a state.".to_owned()))?;
    let at = |instant: Option<Instant>| instant.map(Instant::offset_date_time);
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let ended = sqlx::query(&engine.sql(
            "update t_report_run
                set state = ?, reason = ?, detail = ?, finished_at = ?, active_key = null, claimed_by = null,
                    lease_expires_at = null, project_name = ?, exported_at = ?, manifest_digest = ?,
                    image_digest = ?, signer_identity = ?, signer_issuer = ?, signer_key_sha256 = ?,
                    export_schema_version = ?, export_sha256 = ?, export_size = ?, export_targets = ?,
                    exit_code = ?, output_size = ?, output_sha256 = ?, product_version = ?,
                    output_media_type = ?, signing_key_id = ?, package_sha256 = ?
              where id = ? and state = ? and claimed_by = ?",
        ))
        .bind(state.wire_name())
        .bind(ending.reason.map(RunReason::wire_name))
        .bind(ending.detail)
        .bind(at(ending.finished_at))
        .bind(ending.project_name)
        .bind(at(ending.exported_at))
        .bind(ending.manifest_digest)
        .bind(ending.image_digest)
        .bind(ending.signer_identity)
        .bind(ending.signer_issuer)
        .bind(ending.signer_key_sha256)
        .bind(ending.export_schema_version)
        .bind(ending.export_sha256)
        .bind(ending.export_size)
        .bind(ending.export_targets)
        .bind(ending.exit_code)
        .bind(ending.output_size)
        .bind(ending.output_sha256)
        .bind(ending.product_version)
        .bind(ending.output_media_type)
        .bind(ending.signing_key_id)
        .bind(ending.package_sha256)
        .bind(run_id)
        .bind(RunState::Running.wire_name())
        .bind(owner)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if ended != 1 {
            return Ok(false);
        }
        if let Some(kept) = kept {
            for (table, content, sha256) in [
                ("t_report_export", kept.export, kept.export_sha256),
                ("t_report_document", kept.package, kept.package_sha256),
            ] {
                sqlx::query(&engine.sql(&format!(
                    "insert into {table} (run_id, content, sha256, size_bytes, created_at) values (?, ?, ?, ?, ?)"
                )))
                .bind(run_id)
                .bind(content)
                .bind(sha256)
                .bind(i64::try_from(content.len()).unwrap_or(i64::MAX))
                .bind(at(ending.finished_at))
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(true)
    })
}

/// The export a produced run was given, while it is kept.
pub async fn export(db: &Database, run_id: i64) -> Result<Option<Vec<u8>>> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query_scalar(&engine.sql("select content from t_report_export where run_id = ?"))
                .bind(run_id)
                .fetch_optional(pool)
                .await?,
        )
    })
}

/// The largest statement the server accepts — MySQL's `max_allowed_packet`, asked at each run, on the
/// server whose value the driver obeys; `None` on PostgreSQL, whose `bytea` has no such ceiling below a
/// gigabyte.
pub async fn largest_statement_bytes(db: &Database) -> Result<Option<i64>> {
    on!(db, |pool, engine| match engine {
        Engine::MySql => Ok(Some(
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "select {}",
                engine.as_bigint("@@max_allowed_packet")
            )))
            .fetch_one(pool)
            .await?,
        )),
        Engine::Postgres => Ok(None),
    })
}

/// What a produced run keeps past its end, each purged on its own: a failure of one does not keep the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// The exports runs were given (`t_report_export`).
    Exports,
    /// The packages they produced (`t_report_document`).
    Documents,
}

/// `which` kept past `cutoff`, deleted — the bytes go, the run and its digests stay: how many.
pub async fn purge_before(db: &Database, which: Evidence, cutoff: Instant) -> Result<u64> {
    let table = match which {
        Evidence::Exports => "t_report_export",
        Evidence::Documents => "t_report_document",
    };
    Ok(on!(db, |pool, engine| {
        sqlx::query(&engine.sql(&format!("delete from {table} where created_at < ?")))
            .bind(cutoff.offset_date_time())
            .execute(pool)
            .await?
            .rows_affected()
    }))
}
