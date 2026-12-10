//! The rows a deleted target left behind, swept — Java's `TargetDeletionService.purgeOrphanedTargetData`
//! and the `OrphanedTargetRows` listeners (`IssuePurge`, `ScanPurge`, `TicketLinkPurge`, `ComponentPurge`,
//! `AiReviewPurge`, `OwaspCoveragePurge.sweep`).
//!
//! **Children before parents, in one transaction** — the order of [`crate::target_admin::delete`]'s
//! purge (Java's `TargetPurge.Phase`): the weekly OWASP record naming a target by kind and id, the tickets
//! and triage history of the issues, the findings by scan and by issue, the issues, the scans' components
//! and model reviews, the scans. A row of a target that still exists is never selected: an issue or a scan
//! is an orphan only when the repository or image it names is gone.
//!
//! **Sent as text, a thousand identifiers to a statement**, as the target's own purge is and for its reason
//! (MySQL's error 1615 on a prepared `delete from t_scan` under a full table-definition cache): nothing is
//! written in but `i64` identifiers this transaction read and compile-time table names. The orphans of
//! every deleted target come at once, so the lists are batched — far under every engine's limits.

use crate::target_admin::needs_preparing_again;
use crate::{Database, Result, on};

/// Identifiers to one statement — Java's `PurgedScans.PURGE_BATCH` and `PurgedIssues.PURGE_BATCH`.
const PURGE_BATCH: usize = 1_000;

/// What one sweep removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    pub issues: usize,
    pub scans: usize,
    /// Weekly OWASP rows naming a repository or an image that is gone.
    pub owasp_weeks: u64,
}

const ORPHANED_ISSUES: &str = "select id from t_issue
  where (container_id is not null and container_id not in (select c.id from t_container c))
     or (repo_id is not null and repo_id not in (select r.id from t_repository r))";

const ORPHANED_SCANS: &str = "select id from t_scan
  where (container_id is not null and container_id not in (select c.id from t_container c))
     or (repo_id is not null and repo_id not in (select r.id from t_repository r))";

/// The weekly record names its target by kind and id, with no foreign key: a capture that read the estate
/// before a deletion writes after the deletion's purge. A kind this build does not write is left alone.
const ORPHANED_WEEKS: [&str; 2] = [
    "delete from t_owasp_weekly_coverage
      where target_kind = 'repository' and target_id not in (select r.id from t_repository r)",
    "delete from t_owasp_weekly_coverage
      where target_kind = 'container' and target_id not in (select c.id from t_container c)",
];

/// What hangs off the issues, then the issues: `(table, column)`.
const BY_ISSUE: [(&str, &str); 4] = [
    ("t_issue_ticket", "issue_id"),
    ("t_issue_triage_event", "issue_id"),
    ("t_finding", "issue_id"),
    ("t_issue", "id"),
];

/// What hangs off the scans, then the scans. The findings by scan go before the issues (with the findings
/// by issue): a finding hangs off both.
const BY_SCAN_BEFORE_ISSUES: (&str, &str) = ("t_finding", "scan_id");
const BY_SCAN: [(&str, &str); 3] = [
    ("t_component", "scan_id"),
    ("t_ai_review_result", "scan_id"),
    ("t_scan", "id"),
];

/// Sweeps every row whose target is gone; what went. A transaction refused for a statement to prepare
/// again (MySQL 1615) is rolled back whole and run again — one attempt per call, since a `?` inside `on!`
/// leaves the function, not a loop around it.
pub async fn sweep(db: &Database) -> Result<Swept> {
    let mut attempt = 1;
    loop {
        match sweep_once(db).await {
            Err(error) if attempt < 3 && needs_preparing_again(&error) => attempt += 1,
            outcome => return outcome,
        }
    }
}

/// `delete from {table} where {column} in (…)`, the identifiers written in.
fn statements(table: &str, column: &str, ids: &[i64]) -> Vec<String> {
    ids.chunks(PURGE_BATCH)
        .map(|batch| {
            let list = batch
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("delete from {table} where {column} in ({list})")
        })
        .collect()
}

async fn sweep_once(db: &Database) -> Result<Swept> {
    on!(db, |pool, _engine| {
        let mut tx = pool.begin().await?;
        let issues: Vec<i64> = sqlx::query_scalar(ORPHANED_ISSUES)
            .fetch_all(&mut *tx)
            .await?;
        let scans: Vec<i64> = sqlx::query_scalar(ORPHANED_SCANS)
            .fetch_all(&mut *tx)
            .await?;
        let mut owasp_weeks = 0;
        for sql in ORPHANED_WEEKS {
            owasp_weeks += sqlx::Executor::execute(&mut *tx, sqlx::raw_sql(sql))
                .await?
                .rows_affected();
        }
        // The phases: issue children, findings (by scan, then by issue), issues, scan children, scans.
        let [ticket, triage, finding_by_issue, issue] = BY_ISSUE;
        let steps = [
            (ticket, &issues),
            (triage, &issues),
            (BY_SCAN_BEFORE_ISSUES, &scans),
            (finding_by_issue, &issues),
            (issue, &issues),
        ]
        .into_iter()
        .chain(BY_SCAN.iter().map(|step| (*step, &scans)));
        for ((table, column), ids) in steps {
            for sql in statements(table, column, ids) {
                sqlx::Executor::execute(&mut *tx, sqlx::raw_sql(sqlx::AssertSqlSafe(sql))).await?;
            }
        }
        tx.commit().await?;
        Ok(Swept {
            issues: issues.len(),
            scans: scans.len(),
            owasp_weeks,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_list_goes_a_thousand_identifiers_a_statement() {
        let ids: Vec<i64> = (1..=2_001).collect();
        let sql = statements("t_scan", "id", &ids);
        assert_eq!(sql.len(), 3);
        assert!(sql[0].starts_with("delete from t_scan where id in (1, 2, "));
        assert!(sql[0].ends_with(", 1000)"));
        assert_eq!(sql[2], "delete from t_scan where id in (2001)");
        assert!(statements("t_scan", "id", &[]).is_empty());
    }
}
