//! The reads a detection-and-triage trail is joined from — Java's `HistoryQueryService` over `TargetCatalog`,
//! `ScanCatalog.history` and `findingsOfScans`, `IssueRepository` and `TriageEventRepository`.
//!
//! **Everything a page needs in a few statements, not a few per scan**: the issues and their decisions are
//! read once for the whole page, a thousand ids per statement (the PostgreSQL driver refuses a statement past
//! 65,535 bound parameters; the ids are bound here, a thousand at a time).

use crate::{Database, Result, on};
use vectispire_domain::instant::Instant;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::triage::TriageOrigin;
use vectispire_domain::triage_history::{
    EventFacts, IssueFacts, MAX_SCANS, RepositoryFacts, ScanFacts,
};
use vectispire_domain::visibility::Visibility;

const BATCH: usize = 1_000;

#[derive(sqlx::FromRow)]
struct RepositoryRow {
    id: i64,
    name: Option<String>,
    url: String,
    branch: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ScanRow {
    id: i64,
    status: String,
    branch: Option<String>,
    version: Option<String>,
    project_type: Option<String>,
    created_at: time::OffsetDateTime,
    duration_ms: Option<i64>,
    findings_count: Option<i32>,
    new_issues_count: Option<i32>,
    resolved_issues_count: Option<i32>,
    error: Option<String>,
}

impl From<ScanRow> for ScanFacts {
    fn from(row: ScanRow) -> Self {
        Self {
            id: row.id,
            status: row.status,
            branch: row.branch,
            version: row.version,
            project_type: row.project_type,
            created_at: Instant::from(row.created_at),
            duration_ms: row.duration_ms,
            findings_count: row.findings_count.unwrap_or(0),
            new_issues_count: row.new_issues_count.unwrap_or(0),
            resolved_issues_count: row.resolved_issues_count.unwrap_or(0),
            error: row.error,
        }
    }
}

/// The repositories the caller may see with their newest scan's instant, in no particular order: the
/// caller orders them (`triage_history::order`) before building any row.
pub async fn visible_repositories(
    db: &Database,
    visible: &Visibility,
) -> Result<Vec<(i64, Option<Instant>)>> {
    let rows: Vec<(i64, Option<time::OffsetDateTime>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select r.id, (select max(s.created_at) from t_scan s where s.repo_id = r.id) from t_repository r",
        ))
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .filter(|(id, _)| {
            visible.permits(ScanTarget::Repository(
                vectispire_domain::target::RepositoryId(*id),
            ))
        })
        .map(|(id, at)| (id, at.map(Instant::from)))
        .collect())
}

/// One repository's row of the trail, or `None` when it is not filed: its last [`MAX_SCANS`] scans, its
/// open issues and the decisions recorded on them.
pub async fn repository(db: &Database, id: i64) -> Result<Option<RepositoryFacts>> {
    let found: Option<RepositoryRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select id, name, url, branch from t_repository where id = ?"))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    let Some(row) = found else { return Ok(None) };
    let scans = scans(db, id, MAX_SCANS).await?;
    let (open, decisions): (i64, i64) = on!(db, |pool, engine| {
        let open: i64 = sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_issue where repo_id = ? and state = 'open'",
            engine.as_bigint("count(id)")
        )))
        .bind(id)
        .fetch_one(pool)
        .await?;
        let decisions: i64 = sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_issue_triage_event e join t_issue i on i.id = e.issue_id
              where i.repo_id = ? and e.origin <> ?",
            engine.as_bigint("count(e.id)")
        )))
        .bind(id)
        .bind(TriageOrigin::Reopening.wire_name())
        .fetch_one(pool)
        .await?;
        (open, decisions)
    });
    Ok(Some(RepositoryFacts {
        id: row.id,
        name: row.name,
        url: row.url,
        branch: row.branch,
        scans,
        open_issues: open,
        decisions,
    }))
}

/// The repository's scans, newest first, at most `limit`.
pub async fn scans(db: &Database, repository: i64, limit: u32) -> Result<Vec<ScanFacts>> {
    let rows: Vec<ScanRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, status, branch, version, project_type, created_at, duration_ms, findings_count,
                    new_issues_count, resolved_issues_count, error
               from t_scan where repo_id = ? order by created_at desc, id desc limit ?",
        ))
        .bind(repository)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(ScanFacts::from).collect())
}

fn placeholders(count: usize) -> String {
    vec!["?"; count].join(", ")
}

#[derive(sqlx::FromRow)]
struct IssueRow {
    id: i64,
    kind: String,
    identifier: Option<String>,
    severity: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    file_path: Option<String>,
    state: String,
    triage_status: Option<String>,
    first_seen_at: Option<time::OffsetDateTime>,
    resolved_at: Option<time::OffsetDateTime>,
}

#[derive(sqlx::FromRow)]
struct EventRow {
    issue_id: i64,
    from_status: Option<String>,
    to_status: String,
    justification: Option<String>,
    comment: Option<String>,
    actor: Option<String>,
    origin: Option<String>,
    occurred_at: time::OffsetDateTime,
    expires_at: Option<time::OffsetDateTime>,
    scan_id: Option<i64>,
    previous_resolved_at: Option<time::OffsetDateTime>,
    requested_status: Option<String>,
}

/// What the scans observed: `(scan, issue)` in each scan's finding order, the issues, and every decision
/// recorded on them oldest first.
pub async fn observations(
    db: &Database,
    scan_ids: &[i64],
) -> Result<(Vec<(i64, i64)>, Vec<IssueFacts>, Vec<EventFacts>)> {
    let mut observed = Vec::new();
    for batch in scan_ids.chunks(BATCH) {
        let text = format!(
            "select scan_id, issue_id from t_finding where scan_id in ({}) and issue_id is not null order by scan_id, id",
            placeholders(batch.len())
        );
        let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        observed.extend(rows);
    }
    let mut issue_ids: Vec<i64> = observed.iter().map(|(_, issue)| *issue).collect();
    issue_ids.sort_unstable();
    issue_ids.dedup();
    let mut issues = Vec::new();
    let mut events = Vec::new();
    for batch in issue_ids.chunks(BATCH) {
        let list = placeholders(batch.len());
        let issue_text = format!(
            "select id, type as kind, identifier, severity, package_name, package_version, file_path, state,
                    triage_status, first_seen_at, resolved_at
               from t_issue where id in ({list})"
        );
        let event_text = format!(
            "select issue_id, from_status, to_status, justification, comment, actor, origin, occurred_at, expires_at,
                    scan_id, previous_resolved_at, requested_status
               from t_issue_triage_event where issue_id in ({list}) order by occurred_at asc, id asc"
        );
        let (rows, decided): (Vec<IssueRow>, Vec<EventRow>) = on!(db, |pool, engine| {
            let sql = engine.sql(&issue_text);
            let mut query = sqlx::query_as::<_, IssueRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            let rows = query.fetch_all(pool).await?;
            let sql = engine.sql(&event_text);
            let mut query = sqlx::query_as::<_, EventRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            (rows, query.fetch_all(pool).await?)
        });
        issues.extend(rows.into_iter().map(|row| IssueFacts {
            id: row.id,
            kind: row.kind,
            identifier: row.identifier,
            severity: row.severity,
            package_name: row.package_name,
            package_version: row.package_version,
            file_path: row.file_path,
            state: row.state,
            triage_status: row.triage_status,
            first_seen_at: row.first_seen_at.map(Instant::from),
            resolved_at: row.resolved_at.map(Instant::from),
        }));
        events.extend(decided.into_iter().map(|row| EventFacts {
            issue_id: row.issue_id,
            from_status: row.from_status,
            to_status: row.to_status,
            justification: row.justification,
            comment: row.comment,
            actor: row.actor,
            origin: row.origin,
            occurred_at: Instant::from(row.occurred_at),
            expires_at: row.expires_at.map(Instant::from),
            scan_id: row.scan_id,
            previous_resolved_at: row.previous_resolved_at.map(Instant::from),
            requested_status: row.requested_status,
        }));
    }
    Ok((observed, issues, events))
}
