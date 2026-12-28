//! Each scan's scanner runs, as their executor recorded them — Java's `ScanEvidenceStore` and
//! `ScanEvidenceRepository` (decision 0049): `t_scan_evidence`, one row per run, and on `t_scan` what the scan
//! examined (`scanned_commit`, `scanned_image_digest`) and whether its executor reported anything at all
//! (`evidence_reported`).
//!
//! **Beside the scan rather than in it**, so that every query loading a scan stays as heavy as it was, and
//! the retention purge empties one column of one table. **Written in the transaction that writes the scan's
//! results** ([`record_in`]): a result whose findings committed without its evidence would be one an auditor
//! cannot trace.

use crate::text;
use crate::{Database, InTransaction, Result, flag, on, within};
use vectispire_domain::scan_evidence::{Admission, EvidenceTool, ScanEvidence, admit};
use vectispire_domain::scan_evidence_bundle::StoredRecord;
use vectispire_kernel::instant::Instant;

/// What `t_scan` says of a scan's evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Examined {
    pub scanned_commit: Option<String>,
    pub scanned_image_digest: Option<String>,
    pub evidence_reported: bool,
}

/// Writes what the scan keeps of `reported` beside it, and marks the scan as carrying evidence — or, when
/// the executor reported none, as not: an agent older than the record omits it (decision 0043 §2). A result
/// written again replaces the first report rather than doubling every record. Answers what was admitted,
/// for the log.
///
/// `cap` is this control plane's `VECTISPIRE_EVIDENCE_RAW_MAX_BYTES`.
pub async fn record_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    scan_id: i64,
    reported: Option<&ScanEvidence>,
    cap: u64,
) -> Result<Option<Admission>> {
    let mut tx = transaction.into();
    let admitted = reported.map(|evidence| admit(evidence, cap));
    within!(&mut tx, |conn, engine| {
        sqlx::query(&engine.sql("delete from t_scan_evidence where scan_id = ?"))
            .bind(scan_id)
            .execute(&mut *conn)
            .await?;
        sqlx::query(&engine.sql(
            "update t_scan set evidence_reported = ?, scanned_commit = ?, scanned_image_digest = ? where id = ?",
        ))
        .bind(admitted.is_some())
        .bind(admitted.as_ref().and_then(|a| a.scanned_commit.clone()))
        .bind(admitted.as_ref().and_then(|a| a.image_digest.clone()))
        .bind(scan_id)
        .execute(&mut *conn)
        .await?;
        let insert = engine.sql(
            "insert into t_scan_evidence (scan_id, tool, image_ref, image_digest, tool_version, started_at, ended_at,
                                          exit_code, details, raw, raw_sha256, raw_bytes, raw_absent_reason)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        for record in admitted.iter().flat_map(|a| &a.records) {
            sqlx::query(&insert)
                .bind(scan_id)
                .bind(record.tool.wire_name())
                .bind(&record.image_ref)
                .bind(&record.image_digest)
                .bind(&record.tool_version)
                .bind(record.started_at.offset_date_time())
                .bind(record.ended_at.offset_date_time())
                .bind(record.exit_code)
                .bind(&record.details)
                .bind(&record.raw)
                .bind(&record.raw_sha256)
                .bind(record.raw_bytes)
                .bind(&record.raw_absent_reason)
                .execute(&mut *conn)
                .await?;
        }
    });
    Ok(admitted)
}

#[derive(sqlx::FromRow)]
struct ExaminedRow {
    scanned_commit: Option<String>,
    scanned_image_digest: Option<String>,
    evidence_reported: i64,
    sbom: Option<String>,
}

/// What a scan's evidence is read as: `t_scan`'s side, the scan's SBOM when the outputs were asked for, and
/// its records — **one reading**, so that the bundle's manifest and its files describe the same rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub examined: Examined,
    /// The SBOM as stored — read only with the outputs: the provenance never carries it.
    pub sbom: Option<String>,
    /// In the order they were recorded; `raw` set only with the outputs.
    pub records: Vec<StoredRecord>,
}

/// The scan's evidence, without the outputs (the provenance) or with them and its SBOM (the bundle); `None`
/// when there is no such scan. A few records per scan, each output bounded by the cap when stored.
pub async fn read(db: &Database, scan_id: i64, with_outputs: bool) -> Result<Option<Read>> {
    on!(db, |pool, engine| {
        // One transaction: a result written between two statements would otherwise give a manifest whose
        // records are not the files beside it.
        let mut transaction = pool.begin().await?;
        let sbom = if with_outputs { "sbom" } else { "null" };
        let examined: Option<ExaminedRow> =
            sqlx::query_as(&engine.sql(&text!(
            "select scanned_commit, scanned_image_digest, {} as evidence_reported, {sbom} as sbom
               from t_scan where id = ?", engine.flag("evidence_reported"), sbom)))
            .bind(scan_id)
            .fetch_optional(&mut *transaction)
            .await?;
        let Some(examined) = examined else {
            return Ok(None);
        };
        // `null` has no type of its own on PostgreSQL: cast, so that the row decodes as bytes either way.
        let raw = match (with_outputs, engine) {
            (true, _) => "raw",
            (false, crate::Engine::Postgres) => "cast(null as bytea)",
            (false, crate::Engine::MySql) => "null",
        };
        let rows: Vec<RecordRow> = sqlx::query_as(&engine.sql(&text!(
            "select id, tool, image_ref, image_digest, tool_version, started_at, ended_at, exit_code, details,
                    {raw} as raw, raw_sha256, raw_bytes, raw_absent_reason
               from t_scan_evidence where scan_id = ? order by id"
        , raw)))
        .bind(scan_id)
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(Read {
            examined: Examined {
                scanned_commit: examined.scanned_commit,
                scanned_image_digest: examined.scanned_image_digest,
                evidence_reported: flag(examined.evidence_reported),
            },
            sbom: examined.sbom,
            records: rows.into_iter().map(StoredRecord::from).collect(),
        }))
    })
}

/// The matcher's newest successful run on any scan: its version, when it ended, and its details — which hold the
/// database it read as the matcher described it ([`vectispire_domain::scan_evidence::database_built`]). No target is
/// named, so it is the installation's, not a scan's. `None` before the first scan that reported evidence.
pub async fn newest_matcher_run(db: &Database) -> Result<Option<MatcherRun>> {
    on!(db, |pool, engine| {
        let row: Option<(Option<String>, time::OffsetDateTime, Option<String>)> =
            sqlx::query_as(&engine.sql(
                "select tool_version, ended_at, details from t_scan_evidence
                  where tool = ? and exit_code = 0 order by id desc limit 1",
            ))
            .bind(EvidenceTool::Grype.wire_name())
            .fetch_optional(pool)
            .await?;
        Ok(row.map(|(tool_version, ended_at, details)| MatcherRun {
            tool_version,
            ended_at: Instant::from(ended_at),
            details: details.unwrap_or_default(),
        }))
    })
}

/// See [`newest_matcher_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatcherRun {
    pub tool_version: Option<String>,
    pub ended_at: Instant,
    pub details: String,
}

/// One scanner's stored evidence for a scan: Syft's SBOM, or another scanner's newest record beside whether
/// the executor reported any evidence at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolRead {
    Sbom(Option<String>),
    Tool {
        reported: bool,
        record: Option<Box<StoredRecord>>,
    },
}

/// Reads only the requested scanner's record (or the scan's SBOM for Syft) without loading other scanners'
/// compressed outputs. Returns `None` when no such scan exists.
pub async fn read_tool(
    db: &Database,
    scan_id: i64,
    tool: EvidenceTool,
) -> Result<Option<ToolRead>> {
    on!(db, |pool, engine| {
        let mut transaction = pool.begin().await?;
        let sbom = if tool == EvidenceTool::Syft {
            "sbom"
        } else {
            "null"
        };
        let examined: Option<ExaminedRow> =
            sqlx::query_as(&engine.sql(&text!(
            "select scanned_commit, scanned_image_digest, {} as evidence_reported, {sbom} as sbom
               from t_scan where id = ?", engine.flag("evidence_reported"), sbom)))
            .bind(scan_id)
            .fetch_optional(&mut *transaction)
            .await?;
        let Some(examined) = examined else {
            return Ok(None);
        };
        if tool == EvidenceTool::Syft {
            transaction.commit().await?;
            return Ok(Some(ToolRead::Sbom(examined.sbom)));
        }
        let row: Option<RecordRow> = sqlx::query_as(&engine.sql(
            "select id, tool, image_ref, image_digest, tool_version, started_at, ended_at, exit_code, details,
                    raw, raw_sha256, raw_bytes, raw_absent_reason
               from t_scan_evidence where scan_id = ? and tool = ? order by id desc limit 1",
        ))
        .bind(scan_id)
        .bind(tool.wire_name())
        .fetch_optional(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(ToolRead::Tool {
            reported: flag(examined.evidence_reported),
            record: row.map(StoredRecord::from).map(Box::new),
        }))
    })
}

#[derive(sqlx::FromRow)]
struct RecordRow {
    id: i64,
    tool: String,
    image_ref: String,
    image_digest: Option<String>,
    tool_version: Option<String>,
    started_at: time::OffsetDateTime,
    ended_at: time::OffsetDateTime,
    exit_code: Option<i32>,
    details: Option<String>,
    raw: Option<Vec<u8>>,
    raw_sha256: Option<String>,
    raw_bytes: Option<i64>,
    raw_absent_reason: Option<String>,
}

impl From<RecordRow> for StoredRecord {
    fn from(row: RecordRow) -> Self {
        Self {
            id: row.id,
            tool: row.tool,
            image_ref: row.image_ref,
            image_digest: row.image_digest,
            tool_version: row.tool_version,
            started_at: Instant::from(row.started_at),
            ended_at: Instant::from(row.ended_at),
            exit_code: row.exit_code,
            details: row.details,
            raw: row.raw,
            raw_sha256: row.raw_sha256,
            raw_bytes: row.raw_bytes,
            raw_absent_reason: row.raw_absent_reason,
        }
    }
}
