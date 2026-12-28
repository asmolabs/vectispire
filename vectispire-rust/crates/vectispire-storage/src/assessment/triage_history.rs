//! The reads a detection-and-triage trail is joined from — Java's `HistoryQueryService` over `TargetCatalog`,
//! `ScanCatalog.history` and `findingsOfScans`, `IssueRepository` and `TriageEventRepository`.
//!
//! **Everything a page needs in a few statements, not a few per scan**: the issues and their decisions are
//! read once for the whole page, a thousand ids per statement (the PostgreSQL driver refuses a statement past
//! 65,535 bound parameters; the ids are bound here, a thousand at a time).

use crate::SqlText;
use crate::narrowing::repositories_in;
use crate::text;
use crate::{Database, Result, on};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::triage::TriageOrigin;
use vectispire_domain::triage_history::{
    EventFacts, IssueFacts, MAX_SCANS, RepositoryFacts, ScanFacts,
};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;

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

/// A page of the repositories the caller may see, by id, in the list's order — most recently scanned first,
/// never-scanned last, ties by id (`triage_history::order`'s). **The visibility is in the statement, before
/// the page is cut**: a restricted reader's page is a page of what it sees, never what is left of a page of
/// the estate. Without a window, every visible repository.
pub async fn visible_page(
    db: &Database,
    visible: &Visibility,
    window: Option<ListWindow>,
) -> Result<Vec<i64>> {
    let filter = visible.as_filter().map_or_else(
        || SqlText::from("1 = 1"),
        |targets| repositories_in("r.id", targets),
    );
    let paging = if window.is_some() {
        " limit ? offset ?"
    } else {
        ""
    };
    Ok(on!(db, |pool, engine| {
        let text = text!(
            "select id from (select r.id, (select max(s.created_at) from t_scan s where s.repo_id = r.id) as last_at
                               from t_repository r where {filter}) visible
              order by case when last_at is null then 1 else 0 end, last_at desc, id{paging}"
        , filter, paging);
        let sql = engine.sql(&text);
        let mut query = sqlx::query_scalar::<_, i64>(&sql);
        if let Some(window) = window {
            query = query
                .bind(i64::from(window.limit()))
                .bind(i64::from(window.offset()));
        }
        query.fetch_all(pool).await?
    }))
}

/// What a batch of the history's rows is read as: the repositories, their newest scans, and per repository
/// its open issues and its decisions.
type PageRows = (
    Vec<RepositoryRow>,
    Vec<RepositoryScanRow>,
    Vec<(i64, i64)>,
    Vec<(i64, i64)>,
);

#[derive(sqlx::FromRow)]
struct RepositoryScanRow {
    repo_id: i64,
    #[sqlx(flatten)]
    scan: ScanRow,
}

/// The rows of these repositories, in the order given — those that are filed: each with its last
/// [`MAX_SCANS`] scans, its open issues and its decisions, as [`repository`] reads one, in a few statements per
/// thousand repositories rather than four per repository.
pub async fn repositories(db: &Database, ids: &[i64]) -> Result<Vec<RepositoryFacts>> {
    let mut found: std::collections::HashMap<i64, RepositoryFacts> =
        std::collections::HashMap::with_capacity(ids.len());
    for batch in ids.chunks(BATCH) {
        let list = placeholders(batch.len());
        let repository_text = text!(
            "select id, name, url, branch from t_repository where id in ({list})",
            list
        );
        let scan_text = text!(
            "select repo_id, id, status, branch, version, project_type, created_at, duration_ms, findings_count,
                    new_issues_count, resolved_issues_count, error
               from (select s.repo_id, s.id, s.status, s.branch, s.version, s.project_type, s.created_at, s.duration_ms,
                            s.findings_count, s.new_issues_count, s.resolved_issues_count, s.error,
                            row_number() over (partition by s.repo_id order by s.created_at desc, s.id desc) as newest
                       from t_scan s where s.repo_id in ({list})) ranked
              where newest <= ?
              order by repo_id, created_at desc, id desc"
        , list);
        let (rows, scans, open, decisions): PageRows = on!(db, |pool, engine| {
            let sql = engine.sql(&repository_text);
            let mut query = sqlx::query_as::<_, RepositoryRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            let rows = query.fetch_all(pool).await?;
            let sql = engine.sql(&scan_text);
            let mut query = sqlx::query_as::<_, RepositoryScanRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            let scans = query.bind(i64::from(MAX_SCANS)).fetch_all(pool).await?;
            let open_text = text!(
                "select repo_id, {} from t_issue where state = 'open' and repo_id in ({list}) group by repo_id",
                engine.as_bigint("count(id)"),
                list
            );
            let sql = engine.sql(&open_text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            let open = query.fetch_all(pool).await?;
            let decisions_text = text!(
                "select i.repo_id, {} from t_issue_triage_event e join t_issue i on i.id = e.issue_id
                  where i.repo_id in ({list}) and e.origin <> ? group by i.repo_id", engine.as_bigint("count(e.id)"), list);
            let sql = engine.sql(&decisions_text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            let decisions = query
                .bind(TriageOrigin::Reopening.wire_name())
                .fetch_all(pool)
                .await?;
            (rows, scans, open, decisions)
        });
        let open: std::collections::HashMap<i64, i64> = open.into_iter().collect();
        let decisions: std::collections::HashMap<i64, i64> = decisions.into_iter().collect();
        let mut scans_of: std::collections::HashMap<i64, Vec<ScanFacts>> =
            std::collections::HashMap::new();
        for row in scans {
            scans_of
                .entry(row.repo_id)
                .or_default()
                .push(ScanFacts::from(row.scan));
        }
        for row in rows {
            found.insert(
                row.id,
                RepositoryFacts {
                    id: row.id,
                    name: row.name,
                    url: row.url,
                    branch: row.branch,
                    scans: scans_of.remove(&row.id).unwrap_or_default(),
                    open_issues: open.get(&row.id).copied().unwrap_or(0),
                    decisions: decisions.get(&row.id).copied().unwrap_or(0),
                },
            );
        }
    }
    Ok(ids.iter().filter_map(|id| found.remove(id)).collect())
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
        let open: i64 = sqlx::query_scalar(&engine.sql(&text!(
            "select {} from t_issue where repo_id = ? and state = 'open'",
            engine.as_bigint("count(id)")
        )))
        .bind(id)
        .fetch_one(pool)
        .await?;
        let decisions: i64 = sqlx::query_scalar(&engine.sql(&text!(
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

use crate::marks as placeholders;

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
    rule_id: Option<i64>,
}

/// What the scans observed: `(scan, issue)` in each scan's finding order, the issues, and every decision
/// recorded on them oldest first.
pub async fn observations(
    db: &Database,
    scan_ids: &[i64],
) -> Result<(Vec<(i64, i64)>, Vec<IssueFacts>, Vec<EventFacts>)> {
    let mut observed = Vec::new();
    for batch in scan_ids.chunks(BATCH) {
        let text = text!(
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
        let issue_text = text!(
            "select id, type as kind, identifier, severity, package_name, package_version, file_path, state,
                    triage_status, first_seen_at, resolved_at
               from t_issue where id in ({list})"
        , list);
        let event_text = text!(
            "select issue_id, from_status, to_status, justification, comment, actor, origin, occurred_at, expires_at,
                    scan_id, previous_resolved_at, requested_status, rule_id
               from t_issue_triage_event where issue_id in ({list}) order by occurred_at asc, id asc"
        , list);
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
            rule_id: row.rule_id,
        }));
    }
    Ok((observed, issues, events))
}
