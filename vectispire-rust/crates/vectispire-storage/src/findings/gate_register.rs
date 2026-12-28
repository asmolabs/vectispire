//! The gate's register read back, newest first — Java's `GateVerdictRepository.firstPage…/pageAfter…`.
//!
//! **Ordered by instant and id**: a pipeline writes several verdicts in one millisecond, and an order on
//! the instant alone leaves ties to the engine — rows on a page boundary land on either side and some
//! are never returned. **A restricted reader's rows are read through its visibility**, the target being
//! the row's repository when it names one and its image otherwise: every row read is one the reader may
//! see, and so is the row the next cursor names.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Result, flag, on};
use vectispire_domain::gate_register::{RegisterCursor, VerdictRow};
use vectispire_domain::visibility::Visibility;

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    passed: i64,
    evaluated: i32,
    violations: i32,
    critical_count: i64,
    high_count: i64,
    medium_count: i64,
    low_count: i64,
    fail_on_severity: Option<String>,
    policy_source: String,
    policy_version: Option<i64>,
    relaxations_ignored: i64,
    decided_at: time::OffsetDateTime,
    decided_by: Option<String>,
}

/// At most `limit` verdicts `visible` permits, newest first, after `cursor` when one is given.
pub async fn verdicts(
    db: &Database,
    visible: &Visibility,
    cursor: Option<&RegisterCursor>,
    limit: i64,
) -> Result<Vec<VerdictRow>> {
    let mut conditions = Vec::with_capacity(2);
    if let Some(targets) = visible.as_filter() {
        conditions.push(targets_in("v.repo_id", "v.container_id", targets));
    }
    // A second statement shape rather than `(? is null or …)`: PostgreSQL cannot type an untyped null.
    if cursor.is_some() {
        conditions.push(SqlText::from(
            "(v.decided_at < ? or (v.decided_at = ? and v.id < ?))",
        ));
    }
    let clause = if conditions.is_empty() {
        SqlText::new()
    } else {
        text!("where {}", SqlText::joined(&conditions, " and "))
    };
    let rows: Vec<Row> = on!(db, |pool, engine| {
        let sql = text!(
            "select v.id, v.repo_id, v.container_id, {} as passed, v.evaluated, v.violations, v.critical_count,
                    v.high_count, v.medium_count, v.low_count, v.fail_on_severity, v.policy_source, v.policy_version,
                    {} as relaxations_ignored, v.decided_at, v.decided_by
               from t_gate_verdict v {clause}
              order by v.decided_at desc, v.id desc
              limit ?", engine.flag("v.passed"), engine.flag("v.relaxations_ignored"), clause);
        let sql = engine.sql(&sql);
        let mut query = sqlx::query_as::<_, Row>(&sql);
        if let Some(cursor) = cursor {
            query = query
                .bind(cursor.at.offset_date_time())
                .bind(cursor.at.offset_date_time())
                .bind(cursor.id.to_string());
        }
        query.bind(limit).fetch_all(pool).await?
    });
    Ok(rows
        .into_iter()
        .map(|r| VerdictRow {
            // `char(36)`: blank-padded on PostgreSQL for anything shorter.
            id: r.id.trim_end().to_owned(),
            repo_id: r.repo_id,
            container_id: r.container_id,
            passed: flag(r.passed),
            evaluated: r.evaluated,
            violations: r.violations,
            counts: [r.critical_count, r.high_count, r.medium_count, r.low_count],
            fail_on_severity: r.fail_on_severity,
            policy_source: r.policy_source,
            policy_version: r.policy_version,
            relaxations_ignored: flag(r.relaxations_ignored),
            decided_at: r.decided_at.into(),
            decided_by: r.decided_by,
        })
        .collect())
}
