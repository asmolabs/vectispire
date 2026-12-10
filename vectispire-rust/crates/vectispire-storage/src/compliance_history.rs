//! The monthly compliance captures — Java's `ComplianceSnapshotRepository` over `t_compliance_snapshot`:
//! every capture oldest first, this month's row written or rewritten (unique on period and framework),
//! an unmeasured framework's row of the month dropped, and the purge past the evidence window.
//!
//! **What is written is data**: Java's control plane reads the same rows, and the migration carries them.
//! The period, the framework's and the status's names are Java's spellings.

use crate::{Database, Result, StorageError, flag, on};
use std::collections::BTreeSet;
use vectispire_domain::compliance::Framework;
use vectispire_domain::compliance::engine::Status;
use vectispire_domain::compliance::history::{Capture, ComplianceSnapshot, RepositoryEvidence};
use vectispire_domain::gate::Observation;
use vectispire_domain::issue::FindingType;
use vectispire_domain::rules::Language;
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::scan_view::examined_types;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;

#[derive(sqlx::FromRow)]
struct SnapshotRow {
    period: String,
    framework: String,
    score: i32,
    status: String,
    targets: i32,
    observed_targets: i32,
    fresh_targets: i32,
    freshness_days: i32,
    eol: i64,
    reaches: i64,
    controls_total: i32,
    controls_declared: i32,
    soa_findings: i32,
    captured_at: time::OffsetDateTime,
}

/// Every capture, oldest first (`order by period, framework`). A row whose framework this build no longer
/// carries is left out, as Java leaves it; a status no constant names is a corrupt row, reported — Java's
/// `valueOf` throws on it.
pub async fn snapshots(db: &Database) -> Result<Vec<ComplianceSnapshot>> {
    let rows: Vec<SnapshotRow> = on!(db, |pool, engine| {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "select period, framework, score, status, targets, observed_targets, fresh_targets, freshness_days,
                    {} as eol, {} as reaches, controls_total, controls_declared, soa_findings, captured_at
               from t_compliance_snapshot order by period asc, framework asc",
            engine.flag("eol_enabled"),
            engine.flag("code_analysis_reaches"),
        )))
        .fetch_all(pool)
        .await?
    });
    let mut snapshots = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(framework) = Framework::from_wire(&row.framework) else {
            continue;
        };
        let status = Status::from_wire(&row.status).ok_or_else(|| {
            StorageError::Corrupt(format!(
                "t_compliance_snapshot {}/{}: status {:?}",
                row.period, row.framework, row.status
            ))
        })?;
        snapshots.push(ComplianceSnapshot {
            period: row.period,
            framework,
            score: row.score,
            status,
            targets: row.targets,
            observed: row.observed_targets,
            fresh: row.fresh_targets,
            freshness_days: row.freshness_days,
            end_of_life_enabled: flag(row.eol),
            code_analysis_reaches: flag(row.reaches),
            controls_total: row.controls_total,
            controls_declared: row.controls_declared,
            soa_findings: row.soa_findings,
            captured_at: Instant::from(row.captured_at),
        });
    }
    Ok(snapshots)
}

/// Applies one pass's decisions: each measured framework's row of the month written over the last pass's,
/// or inserted; each unmeasured one's dropped. Two instances capturing at once both land on the unique
/// key: the one that loses its insert writes over the other's row, as a later pass would.
pub async fn apply(db: &Database, captures: &[Capture]) -> Result<usize> {
    let mut written = 0;
    for capture in captures {
        match capture {
            Capture::Write(snapshot) => {
                for _ in 0..2 {
                    if write_once(db, snapshot).await? {
                        written += 1;
                        break;
                    }
                }
            }
            Capture::Forget { period, framework } => {
                on!(db, |pool, engine| {
                    sqlx::query(&engine.sql(
                        "delete from t_compliance_snapshot where period = ? and framework = ?",
                    ))
                    .bind(period.as_str())
                    .bind(framework.wire_name())
                    .execute(pool)
                    .await?;
                });
            }
        }
    }
    Ok(written)
}

/// One attempt: `false` when the insert lost the race to another instance and the update should be tried
/// again.
async fn write_once(db: &Database, s: &ComplianceSnapshot) -> Result<bool> {
    let at = s.captured_at.offset_date_time();
    on!(db, |pool, engine| {
        let updated = sqlx::query(&engine.sql(
            "update t_compliance_snapshot
                set score = ?, status = ?, targets = ?, observed_targets = ?, fresh_targets = ?, freshness_days = ?,
                    eol_enabled = ?, code_analysis_reaches = ?, controls_total = ?, controls_declared = ?,
                    soa_findings = ?, captured_at = ?
              where period = ? and framework = ?",
        ))
        .bind(s.score)
        .bind(s.status.wire_name())
        .bind(s.targets)
        .bind(s.observed)
        .bind(s.fresh)
        .bind(s.freshness_days)
        .bind(s.end_of_life_enabled)
        .bind(s.code_analysis_reaches)
        .bind(s.controls_total)
        .bind(s.controls_declared)
        .bind(s.soa_findings)
        .bind(at)
        .bind(s.period.as_str())
        .bind(s.framework.wire_name())
        .execute(pool)
        .await?;
        if updated.rows_affected() > 0 {
            return Ok(true);
        }
        let inserted = sqlx::query(&engine.sql(
            "insert into t_compliance_snapshot (id, period, framework, score, status, targets, observed_targets,
                                                fresh_targets, freshness_days, eol_enabled, code_analysis_reaches,
                                                controls_total, controls_declared, soa_findings, captured_at)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(s.period.as_str())
        .bind(s.framework.wire_name())
        .bind(s.score)
        .bind(s.status.wire_name())
        .bind(s.targets)
        .bind(s.observed)
        .bind(s.fresh)
        .bind(s.freshness_days)
        .bind(s.end_of_life_enabled)
        .bind(s.code_analysis_reaches)
        .bind(s.controls_total)
        .bind(s.controls_declared)
        .bind(s.soa_findings)
        .bind(at)
        .execute(pool)
        .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => Ok(false),
            Err(error) => Err(error.into()),
        }
    })
}

/// The captures taken before `cutoff`, dropped — `SnapshotRetentionTask`. How many went.
pub async fn purge_before(db: &Database, cutoff: Instant) -> Result<u64> {
    on!(db, |pool, engine| {
        Ok(
            sqlx::query(&engine.sql("delete from t_compliance_snapshot where captured_at < ?"))
                .bind(cutoff.offset_date_time())
                .execute(pool)
                .await?
                .rows_affected(),
        )
    })
}

#[derive(sqlx::FromRow)]
struct EvidenceRow {
    status: String,
    examined_types: Option<String>,
    detected_languages: Option<String>,
    sast_languages: Option<String>,
}

/// `DetectedLanguages.read`: `None` for no column; each name trimmed, unknown ones dropped.
fn languages(column: Option<&str>) -> Option<BTreeSet<Language>> {
    column.map(|column| {
        column
            .split(',')
            .filter_map(|name| Language::from_wire(&java_trim(name).to_lowercase()))
            .collect()
    })
}

/// Every repository's newest **finished** scan, as the monthly record reads its code analysis — the
/// newest that is no longer in flight, as the gate reads it: a scheduled re-scan running must not turn the
/// month into "not measured".
pub async fn repository_evidence(db: &Database) -> Result<Vec<RepositoryEvidence>> {
    let finished: Vec<&'static str> = ScanStatus::ALL
        .iter()
        .filter(|s| !s.is_in_flight())
        .map(|s| s.wire_name())
        .collect();
    let rows: Vec<EvidenceRow> = on!(db, |pool, engine| {
        let text = format!(
            "select s.status, s.examined_types, s.detected_languages, s.sast_languages from t_scan s
              where s.repo_id is not null
                and s.id = (select max(l.id) from t_scan l where l.repo_id = s.repo_id and l.status in ({}))",
            vec!["?"; finished.len()].join(", ")
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, EvidenceRow>(&sql);
        for status in &finished {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|row| {
            let examined = Observation::of(ScanStatus::from_wire(&row.status)).examined();
            RepositoryEvidence {
                examined,
                examined_code: examined
                    && examined_types(row.examined_types.as_deref()).is_some_and(|types| {
                        types.iter().any(|t| t == FindingType::Sast.wire_name())
                    }),
                detected: languages(row.detected_languages.as_deref()),
                analysed_by_rules: languages(row.sast_languages.as_deref()),
            }
        })
        .collect())
}
