//! Repositories and images as the target lists read them.

use crate::{Database, Result, flag, on};
use sqlx::QueryBuilder;
use std::collections::HashMap;
use vectispire_domain::instant::Instant;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::target::{RepositoryId, ScanTarget};
use vectispire_domain::visibility::Visibility;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct LatestScan {
    pub id: i64,
    pub status: String,
    #[sqlx(try_from = "time::OffsetDateTime")]
    pub created_at: Instant,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedRepository {
    pub id: i64,
    pub name: Option<String>,
    pub url: String,
    pub branch: String,
    pub sub_path: Option<String>,
    pub tier: String,
    pub project_id: Option<i64>,
    pub project_name: Option<String>,
    pub scan_interval_minutes: Option<i32>,
    pub scan_cron: Option<String>,
    pub scan_manual_only: bool,
    pub required_agent_label: Option<String>,
    pub ssh_key_id: Option<String>,
    pub https_token_id: Option<String>,
    pub last_scheduled_scan_at: Option<Instant>,
    pub open_issues: i64,
    pub last_scan: Option<LatestScan>,
}

#[derive(sqlx::FromRow)]
struct RepositoryRow {
    id: i64,
    name: Option<String>,
    url: String,
    branch: String,
    sub_path: Option<String>,
    tier: String,
    project_id: Option<i64>,
    scan_interval_minutes: Option<i32>,
    scan_cron: Option<String>,
    scan_manual_only: i64,
    required_agent_label: Option<String>,
    ssh_key_id: Option<String>,
    https_token_id: Option<String>,
    last_scheduled_scan_at: Option<time::OffsetDateTime>,
}

/// The repositories the visibility permits, by id; cut by the window **after** the visibility,
/// so a restricted reader's page is full and its total counts only what it sees.
pub async fn list_repositories(
    db: &Database,
    visible: &Visibility,
    window: Option<ListWindow>,
) -> Result<Vec<ListedRepository>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<RepositoryRow> = on!(db, |pool, engine| {
        let sql = format!(
            "select id, name, url, branch, sub_path, tier, project_id, scan_interval_minutes, scan_cron,
                    {} as scan_manual_only, required_agent_label, ssh_key_id, https_token_id, last_scheduled_scan_at
               from t_repository order by id",
            engine.flag("scan_manual_only")
        );
        sqlx::query_as::<_, RepositoryRow>(&sql)
            .fetch_all(pool)
            .await?
    });
    let permitted: Vec<ListedRepository> = rows
        .into_iter()
        .filter(|r| visible.permits(ScanTarget::Repository(RepositoryId(r.id))))
        .map(|r| ListedRepository {
            id: r.id,
            name: r.name,
            url: r.url,
            branch: r.branch,
            sub_path: r.sub_path,
            tier: r.tier,
            project_id: r.project_id,
            project_name: None,
            scan_interval_minutes: r.scan_interval_minutes,
            scan_cron: r.scan_cron,
            scan_manual_only: flag(r.scan_manual_only),
            required_agent_label: r.required_agent_label,
            ssh_key_id: r.ssh_key_id,
            https_token_id: r.https_token_id,
            last_scheduled_scan_at: r.last_scheduled_scan_at.map(Instant::from),
            open_issues: 0,
            last_scan: None,
        })
        .collect();
    let mut page = match window {
        Some(window) => window.cut(&permitted),
        None => permitted,
    };
    if page.is_empty() {
        return Ok(page);
    }

    let open = open_per_repository(db).await?;
    let latest = latest_scan_per_repository(db).await?;
    // Named for the page's rows only: a project's name is shown beside a repository the reader
    // already sees, so the list reveals no project the tree would not.
    let projects: Vec<i64> = page.iter().filter_map(|r| r.project_id).collect();
    let names = project_names(db, &projects).await?;
    for repository in &mut page {
        repository.open_issues = open.get(&repository.id).copied().unwrap_or(0);
        repository.last_scan = latest.get(&repository.id).cloned();
        repository.project_name = repository.project_id.and_then(|p| names.get(&p).cloned());
    }
    Ok(page)
}

async fn open_per_repository(db: &Database) -> Result<HashMap<i64, i64>> {
    let rows: Vec<(i64, i64)> = on!(db, |pool, _engine| {
        sqlx::query_as("select repo_id, count(id) from t_issue where state = 'open' and repo_id is not null group by repo_id")
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().collect())
}

#[derive(sqlx::FromRow)]
struct LatestScanRow {
    repo_id: i64,
    #[sqlx(flatten)]
    scan: LatestScan,
}

/// The highest id, not the latest instant: two scans created at one instant would otherwise list
/// the target twice.
async fn latest_scan_per_repository(db: &Database) -> Result<HashMap<i64, LatestScan>> {
    let rows: Vec<LatestScanRow> = on!(db, |pool, _engine| {
        sqlx::query_as::<_, LatestScanRow>(
            "select s.repo_id, s.id, s.status, s.created_at, s.error from t_scan s
              where s.repo_id is not null and s.id = (select max(l.id) from t_scan l where l.repo_id = s.repo_id)",
        )
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| (row.repo_id, row.scan))
        .collect())
}

async fn project_names(db: &Database, ids: &[i64]) -> Result<HashMap<i64, String>> {
    let mut names = HashMap::new();
    // `chunks` yields no empty batch: no `in ()`.
    for batch in ids.chunks(1_000) {
        let rows: Vec<(i64, String)> = on!(db, |pool, _engine| {
            let mut query = QueryBuilder::new("select id, name from t_project where id in (");
            let mut list = query.separated(", ");
            for id in batch {
                list.push_bind(*id);
            }
            query.push(")");
            query.build_query_as().fetch_all(pool).await?
        });
        names.extend(rows);
    }
    Ok(names)
}
