//! What the in-toto statement of a scan reads beside the scan itself — Java's `ScanCatalog.countFindings…`,
//! `nextWithStatusAfter` and `GateRegisterService.lastForRepository/lastForContainer`.

use crate::SqlText;
use crate::text;
use crate::{Database, Result, flag, on};
use vectispire_domain::in_toto::{FindingsSummary, RecordedVerdict};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::Instant;

/// The scan's findings counted per severity, actively exploited, of type secret, and all — one statement.
pub async fn finding_counts(db: &Database, scan_id: i64) -> Result<FindingsSummary> {
    #[derive(sqlx::FromRow)]
    struct Row {
        critical: i64,
        high: i64,
        medium: i64,
        low: i64,
        kev: i64,
        secrets: i64,
        total: i64,
    }
    let row: Row = on!(db, |pool, engine| {
        let count = |condition: SqlText| {
            engine.as_bigint(text!(
                "coalesce(sum(case when {condition} then 1 else 0 end), 0)",
                condition
            ))
        };
        let sql = text!(
            "select {} as critical, {} as high, {} as medium, {} as low, {} as kev, {} as secrets, {} as total
               from t_finding where scan_id = ?", count("severity = 'critical'".into()), count("severity = 'high'".into()), count("severity = 'medium'".into()), count("severity = 'low'".into()), count(text!("{} = 1", engine.flag("is_kev"))), count("type = 'secret'".into()), engine.as_bigint("count(*)"));
        sqlx::query_as(&engine.sql(&sql))
            .bind(scan_id)
            .fetch_one(pool)
            .await?
    });
    Ok(FindingsSummary {
        critical: row.critical,
        high: row.high,
        medium: row.medium,
        low: row.low,
        kev: row.kev,
        secrets: row.secrets,
        total: row.total,
    })
}

fn target_column(target: ScanTarget) -> (&'static str, i64) {
    match target {
        ScanTarget::Repository(id) => ("repo_id", id.0),
        ScanTarget::Container(id) => ("container_id", id.0),
    }
}

/// When the target's next completed scan after `after` was created; `None` when there is none.
pub async fn next_completed_after(
    db: &Database,
    target: ScanTarget,
    after: Instant,
) -> Result<Option<Instant>> {
    let (column, id) = target_column(target);
    let next: Option<time::OffsetDateTime> = on!(db, |pool, engine| {
        let sql = text!(
            "select created_at from t_scan where {column} = ? and status = 'completed' and created_at > ?
              order by created_at asc, id asc limit 1"
        , column);
        sqlx::query_scalar(&engine.sql(&sql))
            .bind(id)
            .bind(after.offset_date_time())
            .fetch_optional(pool)
            .await?
    });
    Ok(next.map(Instant::from))
}

/// The newest verdict recorded for the target from `from` (inclusive) and before `until` (exclusive), when
/// one is given.
pub async fn last_verdict(
    db: &Database,
    target: ScanTarget,
    from: Instant,
    until: Option<Instant>,
) -> Result<Option<RecordedVerdict>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        passed: i64,
        evaluated: i32,
        violations: i32,
        policy_source: String,
        policy_version: Option<i64>,
        decided_at: time::OffsetDateTime,
    }
    let (column, id) = target_column(target);
    let row: Option<Row> = on!(db, |pool, engine| {
        // Two statement shapes rather than `(? is null or …)`: PostgreSQL cannot type an untyped null.
        let bound = if until.is_some() {
            " and decided_at < ?"
        } else {
            ""
        };
        let sql =
            text!(
            "select {} as passed, evaluated, violations, policy_source, policy_version, decided_at
               from t_gate_verdict where {column} = ? and decided_at >= ?{bound}
              order by decided_at desc, id desc limit 1", engine.flag("passed"), column, bound);
        let sql = engine.sql(&sql);
        let mut query = sqlx::query_as(&sql).bind(id).bind(from.offset_date_time());
        if let Some(until) = until {
            query = query.bind(until.offset_date_time());
        }
        query.fetch_optional(pool).await?
    });
    Ok(row.map(|r| RecordedVerdict {
        passed: flag(r.passed),
        evaluated: r.evaluated,
        violations: r.violations,
        policy_source: r.policy_source,
        policy_version: r.policy_version,
        decided_at: r.decided_at.into(),
    }))
}

/// A target's name as the statement names it: a repository's name, a container's `image:tag`; `None` for a
/// target gone.
pub async fn target_name(db: &Database, target: ScanTarget) -> Result<Option<String>> {
    Ok(match target {
        ScanTarget::Repository(id) => on!(db, |pool, engine| {
            sqlx::query_scalar::<_, String>(
                &engine.sql("select name from t_repository where id = ?"),
            )
            .bind(id.0)
            .fetch_optional(pool)
            .await?
        }),
        ScanTarget::Container(id) => {
            let row: Option<(String, Option<String>)> = on!(db, |pool, engine| {
                sqlx::query_as(&engine.sql("select image_name, tag from t_container where id = ?"))
                    .bind(id.0)
                    .fetch_optional(pool)
                    .await?
            });
            row.map(|(image, tag)| vectispire_domain::in_toto::image_name(&image, tag.as_deref()))
        }
    })
}
