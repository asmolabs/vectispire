//! Persistence for dedicated OWASP ASVS 5.0 project assessments (`t_project_asvs_config`,
//! `t_project_asvs_entry`) and deterministic project fact loading across both MySQL and PostgreSQL.

use crate::eviction::rerun_on_eviction;
use crate::{Database, Engine, Result, flag, marks, on};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use time::OffsetDateTime;
use vectispire_domain::asvs::{
    AsvsDecisionStatus, AsvsLevel, EndpointFact, IssueFact, ProjectFacts, RepositoryFacts,
    StoredDecision, TestSuiteFact, ValidatedEntry,
};
use vectispire_domain::issue::{FindingType, IssueState, Severity, TriageStatus};
use vectispire_domain::rules::Language;
use vectispire_domain::target::repository_display_name;
use vectispire_kernel::ids::ProjectId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

const BATCH: usize = 1_000;
const COMPLETED: &str = "completed";

/// One project row with its solution name, repository IDs, and configured ASVS target level.
#[derive(Debug, Clone)]
pub struct ProjectRecord {
    pub id: i64,
    pub name: String,
    pub solution_name: Option<String>,
    pub repositories: Vec<i64>,
    pub target_level: AsvsLevel,
}

#[derive(sqlx::FromRow)]
struct ProjectRow {
    id: i64,
    name: String,
    solution_name: Option<String>,
    target_level: Option<i32>,
}

/// Every project in display order, with its repositories and configured ASVS target level (default L1).
pub async fn list_projects(db: &Database) -> Result<Vec<ProjectRecord>> {
    let rows: Vec<ProjectRow> = on!(db, |pool, _engine| {
        sqlx::query_as(
            "select p.id, p.name, s.name as solution_name, c.target_level
               from t_project p
          left join t_solution s on s.id = p.solution_id
          left join t_project_asvs_config c on c.project_id = p.id
              order by s.name, p.name, p.id",
        )
        .fetch_all(pool)
        .await?
    });
    let repo_links: Vec<(i64, i64)> = on!(db, |pool, _engine| {
        sqlx::query_as(
            "select project_id, id from t_repository where project_id is not null order by id",
        )
        .fetch_all(pool)
        .await?
    });
    let mut by_project: HashMap<i64, Vec<i64>> = HashMap::new();
    for (project_id, repo_id) in repo_links {
        by_project.entry(project_id).or_default().push(repo_id);
    }

    Ok(rows
        .into_iter()
        .map(|row| ProjectRecord {
            id: row.id,
            name: row.name,
            solution_name: row.solution_name,
            repositories: by_project.remove(&row.id).unwrap_or_default(),
            target_level: row
                .target_level
                .and_then(AsvsLevel::from_number)
                .unwrap_or(AsvsLevel::L1),
        })
        .collect())
}

/// Loads one project record (if it exists).
pub async fn project(db: &Database, project_id: ProjectId) -> Result<Option<ProjectRecord>> {
    let row: Option<ProjectRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select p.id, p.name, s.name as solution_name, c.target_level
               from t_project p
          left join t_solution s on s.id = p.solution_id
          left join t_project_asvs_config c on c.project_id = p.id
              where p.id = ?",
        ))
        .bind(project_id.0)
        .fetch_optional(pool)
        .await?
    });
    let Some(row) = row else {
        return Ok(None);
    };
    let repositories: Vec<i64> = on!(db, |pool, engine| {
        sqlx::query_scalar(
            &engine.sql("select id from t_repository where project_id = ? order by id"),
        )
        .bind(project_id.0)
        .fetch_all(pool)
        .await?
    });
    Ok(Some(ProjectRecord {
        id: row.id,
        name: row.name,
        solution_name: row.solution_name,
        repositories,
        target_level: row
            .target_level
            .and_then(AsvsLevel::from_number)
            .unwrap_or(AsvsLevel::L1),
    }))
}

/// Persists a project's target ASVS level (`1`, `2`, or `3`).
pub async fn set_project_level(
    db: &Database,
    project_id: ProjectId,
    level: AsvsLevel,
    actor: &str,
    now: Instant,
) -> Result<()> {
    rerun_on_eviction(|| set_project_level_once(db, project_id, level, actor, now)).await
}

async fn set_project_level_once(
    db: &Database,
    project_id: ProjectId,
    level: AsvsLevel,
    actor: &str,
    now: Instant,
) -> Result<()> {
    let at = now.offset_date_time();
    on!(db, |pool, engine| {
        let sql = match engine {
            Engine::MySql => {
                "insert into t_project_asvs_config (project_id, target_level, updated_by, updated_at)
                 values (?, ?, ?, ?)
                 on duplicate key update
                   target_level = values(target_level),
                   updated_by = values(updated_by),
                   updated_at = values(updated_at)"
            }
            Engine::Postgres => {
                "insert into t_project_asvs_config (project_id, target_level, updated_by, updated_at)
                 values ($1, $2, $3, $4)
                 on conflict (project_id) do update set
                   target_level = excluded.target_level,
                   updated_by = excluded.updated_by,
                   updated_at = excluded.updated_at"
            }
        };
        sqlx::query(sql)
            .bind(project_id.0)
            .bind(level.number())
            .bind(actor)
            .bind(at)
            .execute(pool)
            .await?;
    });
    Ok(())
}

/// Saves or clears a human decision on one ASVS requirement of a project.
pub async fn save_entry(
    db: &Database,
    project_id: ProjectId,
    entry: &ValidatedEntry,
    actor: &str,
    now: Instant,
) -> Result<()> {
    rerun_on_eviction(|| save_entry_once(db, project_id, entry, actor, now)).await
}

async fn save_entry_once(
    db: &Database,
    project_id: ProjectId,
    entry: &ValidatedEntry,
    actor: &str,
    now: Instant,
) -> Result<()> {
    if entry.status == AsvsDecisionStatus::NotAssessed {
        on!(db, |pool, engine| {
            sqlx::query(
                &engine.sql("delete from t_project_asvs_entry where project_id = ? and req_id = ?"),
            )
            .bind(project_id.0)
            .bind(&entry.req_id)
            .execute(pool)
            .await?;
        });
        return Ok(());
    }

    let at = now.offset_date_time();
    on!(db, |pool, engine| {
        let sql = match engine {
            Engine::MySql => {
                "insert into t_project_asvs_entry
                   (project_id, req_id, status, comment, evidence_url, decided_by, decided_at)
                 values (?, ?, ?, ?, ?, ?, ?)
                 on duplicate key update
                   status = values(status),
                   comment = values(comment),
                   evidence_url = values(evidence_url),
                   decided_by = values(decided_by),
                   decided_at = values(decided_at)"
            }
            Engine::Postgres => {
                "insert into t_project_asvs_entry
                   (project_id, req_id, status, comment, evidence_url, decided_by, decided_at)
                 values ($1, $2, $3, $4, $5, $6, $7)
                 on conflict (project_id, req_id) do update set
                   status = excluded.status,
                   comment = excluded.comment,
                   evidence_url = excluded.evidence_url,
                   decided_by = excluded.decided_by,
                   decided_at = excluded.decided_at"
            }
        };
        sqlx::query(sql)
            .bind(project_id.0)
            .bind(&entry.req_id)
            .bind(entry.status.wire_name())
            .bind(&entry.comment)
            .bind(&entry.evidence_url)
            .bind(actor)
            .bind(at)
            .execute(pool)
            .await?;
    });
    Ok(())
}

#[derive(sqlx::FromRow)]
struct RepoInfoRow {
    id: i64,
    name: Option<String>,
    url: String,
}

#[derive(sqlx::FromRow)]
struct LatestScanRow {
    repo_id: i64,
    id: i64,
    has_sbom: i64,
    detected_languages: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ComponentPurlRow {
    scan_id: i64,
    purl: Option<String>,
}

#[derive(sqlx::FromRow)]
struct OpenIssueRow {
    id: i64,
    repo_id: i64,
    #[sqlx(rename = "type")]
    kind: String,
    severity: Option<String>,
    is_kev: i64,
    identifier: Option<String>,
    file_path: Option<String>,
    line: Option<i32>,
    source: Option<String>,
    tool_name: Option<String>,
    cwes: Option<String>,
    asvs_refs: Option<String>,
    state: String,
    triage_status: String,
}

#[derive(sqlx::FromRow)]
struct SuiteRow {
    repo_id: i64,
    name: String,
    tests_count: i32,
    failures_count: i32,
    errors_count: i32,
    skipped_count: i32,
}

#[derive(sqlx::FromRow)]
struct UnauthEndpointRow {
    repository_id: i64,
    http_method: String,
    path: String,
    file_path: Option<String>,
    line_number: Option<i32>,
}

#[derive(sqlx::FromRow)]
struct DecisionRow {
    req_id: String,
    status: String,
    comment: Option<String>,
    evidence_url: Option<String>,
    decided_by: String,
    decided_at: OffsetDateTime,
}

/// Loads every deterministic signal and stored human decision for `record` (except sealed excerpts,
/// which the server opens with its keyring and attaches per repository).
pub async fn load_project_facts(db: &Database, record: &ProjectRecord) -> Result<ProjectFacts> {
    let mut repo_map: BTreeMap<i64, RepositoryFacts> = BTreeMap::new();

    // 1. Repository display names.
    for batch in record.repositories.chunks(BATCH) {
        let rows: Vec<RepoInfoRow> = on!(db, |pool, engine| {
            let sql = format!(
                "select id, name, url from t_repository where id in ({}) order by id",
                marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for row in rows {
            repo_map.insert(
                row.id,
                RepositoryFacts {
                    id: row.id,
                    name: repository_display_name(row.name.as_deref(), &row.url),
                    ..RepositoryFacts::default()
                },
            );
        }
    }

    // 2. Newest completed scan per repository (SBOM flag + detected languages) and its SBOM PURLs.
    let mut scan_to_repo: HashMap<i64, i64> = HashMap::new();
    for batch in record.repositories.chunks(BATCH) {
        let scans: Vec<LatestScanRow> = on!(db, |pool, engine| {
            let sql = format!(
                "select s.repo_id, s.id, {sbom} as has_sbom, s.detected_languages
                   from t_scan s
                  where s.repo_id in ({m})
                    and s.id = (select max(l.id) from t_scan l where l.repo_id = s.repo_id and l.status = ?)",
                sbom = engine.flag("s.has_sbom"),
                m = marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.bind(COMPLETED).fetch_all(pool).await?
        });
        for scan in scans {
            scan_to_repo.insert(scan.id, scan.repo_id);
            if let Some(repo) = repo_map.get_mut(&scan.repo_id) {
                repo.has_sbom = flag(scan.has_sbom);
                if let Some(langs) = scan.detected_languages.as_deref() {
                    repo.languages = langs
                        .split(',')
                        .map(|part| vectispire_kernel::text::java_trim(part).to_lowercase())
                        .filter_map(|name| Language::from_wire(&name))
                        .collect::<BTreeSet<_>>();
                }
            }
        }
    }

    let scan_ids: Vec<i64> = scan_to_repo.keys().copied().collect();
    for batch in scan_ids.chunks(BATCH) {
        let rows: Vec<ComponentPurlRow> = on!(db, |pool, engine| {
            let sql = format!(
                "select scan_id, purl from t_component where scan_id in ({}) and purl is not null",
                marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for row in rows {
            if let (Some(&repo_id), Some(purl)) = (scan_to_repo.get(&row.scan_id), row.purl)
                && let Some(repo) = repo_map.get_mut(&repo_id)
            {
                repo.purls.insert(purl);
            }
        }
    }

    // 3. Open, unsettled issues across the project's repositories.
    let mut open_issues = Vec::new();
    for batch in record.repositories.chunks(BATCH) {
        let rows: Vec<OpenIssueRow> = on!(db, |pool, engine| {
            let sql = format!(
                "select id, repo_id, type, severity, {kev} as is_kev, identifier, file_path, line,
                        source, tool_name, cwes, asvs_refs, state, triage_status
                   from t_issue
                  where repo_id in ({m}) and state = 'open'
                  order by id",
                kev = engine.flag("is_kev"),
                m = marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for row in rows {
            // Re-check state and settled triage in Rust (MySQL collation safety).
            if IssueState::from_wire(&row.state) != Some(IssueState::Open) {
                continue;
            }
            if matches!(
                TriageStatus::from_wire(&row.triage_status),
                Some(TriageStatus::NotAffected | TriageStatus::WillNotFix | TriageStatus::Fixed)
            ) {
                continue;
            }
            let Some(kind) = FindingType::from_wire(&row.kind) else {
                continue;
            };
            let tool = row
                .tool_name
                .or(row.source)
                .unwrap_or_else(|| kind.wire_name().to_owned());
            open_issues.push(IssueFact {
                issue_id: row.id,
                repository_id: row.repo_id,
                kind,
                severity: Severity::lenient(row.severity.as_deref()),
                kev: flag(row.is_kev),
                identifier: row.identifier,
                file_path: row.file_path,
                line: row.line,
                tool,
                cwes: row.cwes,
                asvs_refs: row.asvs_refs,
            });
        }
    }

    // 4. Suites from each repository's newest JUnit test report import.
    let mut test_suites = Vec::new();
    for batch in record.repositories.chunks(BATCH) {
        let rows: Vec<SuiteRow> = on!(db, |pool, engine| {
            let sql = format!(
                "select i.repo_id, s.name, s.tests_count, s.failures_count, s.errors_count, s.skipped_count
                   from t_test_suite_result s
                   join t_test_report_import i on i.id = s.import_id
                  where i.repo_id in ({m})
                    and i.id = (select max(l.id) from t_test_report_import l where l.repo_id = i.repo_id)
                  order by s.id",
                m = marks(batch.len())
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for row in rows {
            test_suites.push(TestSuiteFact {
                repository_id: row.repo_id,
                suite_name: row.name,
                tests: row.tests_count,
                failures: row.failures_count,
                errors: row.errors_count,
                skipped: row.skipped_count,
            });
        }
    }

    // 5. Unauthenticated endpoints discovered by static API discovery.
    for batch in record.repositories.chunks(BATCH) {
        let rows: Vec<UnauthEndpointRow> = on!(db, |pool, engine| {
            let sql = format!(
                "select repository_id, http_method, path, file_path, line_number
                   from t_api_endpoint
                  where repository_id in ({m}) and {auth} = 0
                  order by path, id",
                m = marks(batch.len()),
                auth = engine.flag("auth_required")
            );
            let text = engine.sql(&sql);
            let mut query = sqlx::query_as(&text);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for row in rows {
            if let Some(repo) = repo_map.get_mut(&row.repository_id) {
                repo.unauthenticated_endpoints.push(EndpointFact {
                    method: row.http_method,
                    path: row.path,
                    file_path: row.file_path,
                    line: row.line_number,
                });
            }
        }
    }

    // 6. Stored human decisions for this project.
    let decision_rows: Vec<DecisionRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select req_id, status, comment, evidence_url, decided_by, decided_at
               from t_project_asvs_entry
              where project_id = ?
              order by req_id",
        ))
        .bind(record.id)
        .fetch_all(pool)
        .await?
    });
    let decisions = decision_rows
        .into_iter()
        .map(|row| StoredDecision {
            req_id: row.req_id,
            status: Lenient::read(row.status),
            comment: row.comment,
            evidence_url: row.evidence_url,
            decided_by: row.decided_by,
            decided_at: Instant::from(row.decided_at),
        })
        .collect();

    Ok(ProjectFacts {
        project_id: record.id,
        project_name: record.name.clone(),
        solution_name: record.solution_name.clone(),
        repositories: repo_map.into_values().collect(),
        open_issues,
        test_suites,
        decisions,
    })
}
