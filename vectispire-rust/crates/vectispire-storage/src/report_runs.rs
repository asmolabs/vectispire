//! Report runs read back — Java's `ReportRunRepository` (the reading side), `ReportDocumentRepository` and
//! `ReportWithdrawals`. Nothing here writes a run: the Rust control plane has no executor to hand one to.

use crate::{Database, Result, on};
use std::collections::BTreeMap;
use vectispire_domain::instant::Instant;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::report_runs::{LISTED, PRODUCTIONS, RunRow, Withdrawal};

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
