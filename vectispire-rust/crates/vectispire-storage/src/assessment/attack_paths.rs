//! What an attack path graph is drawn from, for many repositories in a few statements — the repositories,
//! their endpoints and contracts, their open and unsettled issues (Java's `AttackPathService` reads through
//! `TargetCatalog`, `ApiInventoryService.endpointViewsByRepository` and `IssueCatalog.unsettledOfRepositories`).
//!
//! The ids are written as integer literals, a thousand per statement, as `narrowing` writes a visibility:
//! nothing but an `i64` is written that way.

use crate::{Database, Result, on};
use std::collections::HashMap;
use std::fmt::Write as _;
use vectispire_domain::api_inventory::{ContractView, StoredEndpoint};
use vectispire_domain::attack_paths::OpenIssue;
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

const BATCH: usize = 1_000;

/// A repository the overview draws: its id, its chosen name and its URL.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Repository {
    pub id: i64,
    pub name: Option<String>,
    pub url: String,
}

fn literal_list(ids: &[i64]) -> String {
    let mut out = String::new();
    for (index, id) in ids.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{id}");
    }
    out
}

/// The repositories the caller may see, by id — all of them.
pub async fn repositories(db: &Database, visible: &Visibility) -> Result<Vec<Repository>> {
    repositories_page(db, visible, None).await
}

/// A page of the repositories the caller may see, by id. **The visibility is in the statement, before the page
/// is cut**: a restricted reader's page is a page of what it sees. Without a window, all of them.
pub async fn repositories_page(
    db: &Database,
    visible: &Visibility,
    window: Option<ListWindow>,
) -> Result<Vec<Repository>> {
    let filter = match visible.as_filter() {
        None => "1 = 1".to_owned(),
        Some(targets) => {
            let ids: Vec<i64> = targets
                .iter()
                .filter_map(|t| match t {
                    vectispire_domain::target::ScanTarget::Repository(id) => Some(id.0),
                    vectispire_domain::target::ScanTarget::Container(_) => None,
                })
                .collect();
            if ids.is_empty() {
                return Ok(Vec::new());
            }
            format!("id in ({})", literal_list(&ids))
        }
    };
    let paging = if window.is_some() {
        " limit ? offset ?"
    } else {
        ""
    };
    on!(db, |pool, engine| {
        let text =
            format!("select id, name, url from t_repository where {filter} order by id{paging}");
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as::<_, Repository>(&sql);
        if let Some(window) = window {
            query = query
                .bind(i64::from(window.limit()))
                .bind(i64::from(window.offset()));
        }
        Ok(query.fetch_all(pool).await?)
    })
}

/// One repository by id, or `None`.
pub async fn repository(db: &Database, id: i64) -> Result<Option<Repository>> {
    on!(db, |pool, engine| {
        Ok(sqlx::query_as::<_, Repository>(
            &engine.sql("select id, name, url from t_repository where id = ?"),
        )
        .bind(id)
        .fetch_optional(pool)
        .await?)
    })
}

#[derive(sqlx::FromRow)]
struct EndpointRow {
    id: i64,
    scan_id: i64,
    repository_id: Option<i64>,
    http_method: String,
    path: String,
    auth_required: i64,
    auth_type: Option<String>,
    visibility: String,
    file_path: Option<String>,
    line_number: Option<i32>,
    framework: Option<String>,
    operation_id: Option<String>,
    summary: Option<String>,
    tags: Option<String>,
    created_at: time::OffsetDateTime,
}

/// Each repository's endpoints in the order the repository's own read gives them (path, id), and each one's
/// contracts, newest first.
pub async fn inventories(
    db: &Database,
    ids: &[i64],
) -> Result<(
    HashMap<i64, Vec<StoredEndpoint>>,
    HashMap<i64, Vec<ContractView>>,
)> {
    let mut endpoints: HashMap<i64, Vec<StoredEndpoint>> = HashMap::new();
    let mut contracts: HashMap<i64, Vec<ContractView>> = HashMap::new();
    for batch in ids.chunks(BATCH) {
        let list = literal_list(batch);
        let rows: Vec<EndpointRow> = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(&format!(
                "select id, scan_id, repository_id, http_method, path, {} as auth_required, auth_type, visibility,
                        file_path, line_number, framework, operation_id, summary, tags, created_at
                   from t_api_endpoint where repository_id in ({list}) order by repository_id, path, id",
                engine.flag("auth_required")
            )))
            .fetch_all(pool)
            .await?
        });
        for row in rows {
            let Some(repository) = row.repository_id else {
                continue;
            };
            endpoints
                .entry(repository)
                .or_default()
                .push(StoredEndpoint {
                    id: row.id,
                    scan_id: row.scan_id,
                    repository_id: row.repository_id,
                    http_method: row.http_method,
                    path: row.path,
                    auth_required: crate::flag(row.auth_required),
                    auth_type: row.auth_type,
                    visibility: Lenient::read(row.visibility),
                    file_path: row.file_path,
                    line_number: row.line_number,
                    framework: row.framework,
                    operation_id: row.operation_id,
                    summary: row.summary,
                    tags: row.tags,
                    created_at: Instant::from(row.created_at),
                });
        }
        let found: Vec<ContractRow> = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(&format!(
                "select id, repository_id, scan_id, contract_path, format, title, version, endpoints_count, created_at
                   from t_api_contract where repository_id in ({list}) order by created_at desc, id desc"
            )))
            .fetch_all(pool)
            .await?
        });
        for row in found {
            contracts
                .entry(row.repository_id)
                .or_default()
                .push(ContractView {
                    id: row.id,
                    repository_id: row.repository_id,
                    scan_id: row.scan_id,
                    contract_path: row.contract_path,
                    format: row.format,
                    title: row.title,
                    version: row.version,
                    endpoints_count: row.endpoints_count,
                    created_at: Instant::from(row.created_at),
                });
        }
    }
    Ok((endpoints, contracts))
}

#[derive(sqlx::FromRow)]
struct ContractRow {
    id: i64,
    repository_id: i64,
    scan_id: Option<i64>,
    contract_path: String,
    format: Option<String>,
    title: Option<String>,
    version: Option<String>,
    endpoints_count: i32,
    created_at: time::OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct IssueRow {
    id: i64,
    repo_id: Option<i64>,
    kind: String,
    severity: Option<String>,
    identifier: Option<String>,
    description: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    file_path: Option<String>,
    cvss_score: Option<f64>,
    epss_score: Option<f64>,
    kev: Option<i64>,
}

/// The repositories' open issues no settled triage dismissed — untriaged ones included.
pub async fn open_issues(db: &Database, ids: &[i64]) -> Result<HashMap<i64, Vec<OpenIssue>>> {
    let settled: Vec<String> = TriageStatus::ALL
        .iter()
        .filter(|s| s.is_settled())
        .map(|s| format!("'{}'", s.wire_name()))
        .collect();
    let mut issues: HashMap<i64, Vec<OpenIssue>> = HashMap::new();
    for batch in ids.chunks(BATCH) {
        let list = literal_list(batch);
        let rows: Vec<IssueRow> = on!(db, |pool, engine| {
            sqlx::query_as(&engine.sql(&format!(
                "select id, repo_id, type as kind, severity, identifier, description, package_name, package_version,
                        file_path, cvss_score, epss_score, {} as kev
                   from t_issue
                  where repo_id in ({list}) and state = 'open'
                    and (triage_status is null or triage_status not in ({}))
                  order by id",
                engine.flag("is_kev"),
                settled.join(", ")
            )))
            .fetch_all(pool)
            .await?
        });
        for row in rows {
            let Some(repository) = row.repo_id else {
                continue;
            };
            issues.entry(repository).or_default().push(OpenIssue {
                id: row.id,
                kind: row.kind.into(),
                severity: row.severity.map(Into::into),
                identifier: row.identifier,
                description: row.description,
                package_name: row.package_name,
                package_version: row.package_version,
                file_path: row.file_path,
                cvss: row.cvss_score,
                epss: row.epss_score,
                kev: row.kev.is_some_and(crate::flag),
            });
        }
    }
    Ok(issues)
}

/// Every endpoint and contract of the platform deleted — the security lead's global purge.
pub async fn clear_all(db: &Database) -> Result<()> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        for table in ["t_api_endpoint", "t_api_contract"] {
            sqlx::query(&engine.sql(&format!("delete from {table}")))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    });
    Ok(())
}
