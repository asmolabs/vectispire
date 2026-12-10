//! Repositories and images as the target lists read them — Java's `RepositoryAdministrationService.list`
//! and `ContainerAdministrationService.list` — and the names every other list gives them
//! (`TargetNaming`).
//!
//! **Ordered by id, the visibility applied before the window**: an offset counting the estate's rows
//! would start a restricted reader's second page among targets they may not see. What a row carries
//! beyond its own columns — its project's name, its languages — is read for the page's rows only.

use crate::{Database, Result, flag, on, settings};
use sqlx::QueryBuilder;
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::api::{LastScan, RepositorySummary};
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::rules::Language;
use vectispire_domain::schedule::{self, DEFAULT_INTERVAL_SETTING, Schedulable};
use vectispire_domain::target::{
    ContainerId, RepositoryId, ScanTarget, image_display_name, redact_url, repository_display_name,
};
use vectispire_domain::target_names::TargetNames;
use vectispire_domain::target_view::{ContainerSummary, image_reference};
use vectispire_domain::text::java_trim;
use vectispire_domain::visibility::Visibility;

/// Identifiers per statement: far under every engine's bind-parameter ceiling.
const BATCH: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct LatestScanRow {
    target_id: i64,
    id: i64,
    status: String,
    created_at: time::OffsetDateTime,
    error: Option<String>,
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

#[derive(sqlx::FromRow)]
struct ContainerRow {
    id: i64,
    registry: Option<String>,
    image_name: String,
    tag: String,
    tier: String,
    project_id: Option<i64>,
    scan_interval_minutes: Option<i32>,
    scan_cron: Option<String>,
    scan_manual_only: i64,
    required_agent_label: Option<String>,
    last_scheduled_scan_at: Option<time::OffsetDateTime>,
}

/// The repositories `visible` permits, by id, all of them or one window.
pub async fn list_repositories(
    db: &Database,
    visible: &Visibility,
    window: Option<ListWindow>,
) -> Result<Vec<RepositorySummary>> {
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
        sqlx::query_as::<_, RepositoryRow>(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?
    });
    let permitted: Vec<RepositoryRow> = rows
        .into_iter()
        .filter(|r| visible.permits(ScanTarget::Repository(RepositoryId(r.id))))
        .collect();
    let page = cut(permitted, window);
    if page.is_empty() {
        return Ok(Vec::new());
    }

    let open = open_per_target(db, "repo_id").await?;
    let latest = latest_scan_per_target(db, "repo_id").await?;
    let projects = project_names(db, page.iter().filter_map(|r| r.project_id)).await?;
    // Asked for the page's rows only: which languages a hidden repository is written in is as much
    // its own as its findings.
    let languages = detected_languages(db, &page.iter().map(|r| r.id).collect::<Vec<_>>()).await?;
    let default_interval = default_interval(db).await?;
    Ok(page
        .into_iter()
        .map(|r| {
            let schedule = Schedulable {
                manual_only: flag(r.scan_manual_only),
                cron: r.scan_cron.as_deref(),
                interval_minutes: r.scan_interval_minutes,
            }
            .in_force(default_interval);
            RepositorySummary {
                id: r.id,
                url: redact_url(&r.url).into_owned(),
                display_name: repository_display_name(r.name.as_deref(), &r.url),
                branch: r.branch,
                name: r.name,
                sub_path: r.sub_path,
                scan_interval_minutes: r.scan_interval_minutes,
                scan_manual_only: flag(r.scan_manual_only),
                schedule: schedule.into(),
                scan_cron: r.scan_cron,
                required_agent_label: r.required_agent_label,
                // `char(36)`: blank-padded on PostgreSQL.
                ssh_key_id: r.ssh_key_id.map(|id| id.trim().to_owned()),
                https_token_id: r.https_token_id.map(|id| id.trim().to_owned()),
                last_scheduled_scan_at: r.last_scheduled_scan_at.map(Instant::from),
                last_scan: latest.get(&r.id).cloned(),
                open_issues: open.get(&r.id).copied().unwrap_or(0),
                tier: r.tier,
                project_name: r.project_id.and_then(|p| projects.get(&p).cloned()),
                project_id: r.project_id,
                detected_languages: languages.get(&r.id).cloned(),
            }
        })
        .collect())
}

/// The images `visible` permits, by id, all of them or one window.
pub async fn list_containers(
    db: &Database,
    visible: &Visibility,
    window: Option<ListWindow>,
) -> Result<Vec<ContainerSummary>> {
    if visible.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<ContainerRow> = on!(db, |pool, engine| {
        let sql = format!(
            "select id, registry, image_name, tag, tier, project_id, scan_interval_minutes, scan_cron,
                    {} as scan_manual_only, required_agent_label, last_scheduled_scan_at
               from t_container order by id",
            engine.flag("scan_manual_only")
        );
        sqlx::query_as::<_, ContainerRow>(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?
    });
    let permitted: Vec<ContainerRow> = rows
        .into_iter()
        .filter(|c| visible.permits(ScanTarget::Container(ContainerId(c.id))))
        .collect();
    let page = cut(permitted, window);
    if page.is_empty() {
        return Ok(Vec::new());
    }

    let open = open_per_target(db, "container_id").await?;
    let latest = latest_scan_per_target(db, "container_id").await?;
    let projects = project_names(db, page.iter().filter_map(|c| c.project_id)).await?;
    let default_interval = default_interval(db).await?;
    Ok(page
        .into_iter()
        .map(|c| {
            let schedule = Schedulable {
                manual_only: flag(c.scan_manual_only),
                cron: c.scan_cron.as_deref(),
                interval_minutes: c.scan_interval_minutes,
            }
            .in_force(default_interval);
            ContainerSummary {
                id: c.id,
                reference: image_reference(c.registry.as_deref(), &c.image_name, &c.tag),
                display_name: image_display_name(&c.image_name, &c.tag),
                registry: c.registry,
                image_name: c.image_name,
                tag: c.tag,
                scan_interval_minutes: c.scan_interval_minutes,
                scan_manual_only: flag(c.scan_manual_only),
                schedule: schedule.into(),
                scan_cron: c.scan_cron,
                required_agent_label: c.required_agent_label,
                last_scheduled_scan_at: c.last_scheduled_scan_at.map(Instant::from),
                last_scan: latest.get(&c.id).cloned(),
                open_issues: open.get(&c.id).copied().unwrap_or(0),
                tier: c.tier,
                project_name: c.project_id.and_then(|p| projects.get(&p).cloned()),
                project_id: c.project_id,
            }
        })
        .collect())
}

/// One repository as the list shows it — read through the list, so what a filing or a change answers is
/// exactly the row the inventory will show, and the visibility decides it the same way.
pub async fn repository_summary(
    db: &Database,
    visible: &Visibility,
    id: RepositoryId,
) -> Result<Option<RepositorySummary>> {
    let only = visible
        .clone()
        .and(Visibility::only([ScanTarget::Repository(id)]));
    Ok(list_repositories(db, &only, None).await?.into_iter().next())
}

/// One image as the list shows it.
pub async fn container_summary(
    db: &Database,
    visible: &Visibility,
    id: ContainerId,
) -> Result<Option<ContainerSummary>> {
    let only = visible
        .clone()
        .and(Visibility::only([ScanTarget::Container(id)]));
    Ok(list_containers(db, &only, None).await?.into_iter().next())
}

fn cut<T>(rows: Vec<T>, window: Option<ListWindow>) -> Vec<T> {
    match window {
        Some(window) => rows
            .into_iter()
            .skip(window.offset() as usize)
            .take(window.limit() as usize)
            .collect(),
        None => rows,
    }
}

/// The installation's default rescan interval (`scan_default_interval_days`): no row is the catalogue's
/// week, `0` is none.
pub async fn default_interval(db: &Database) -> Result<Duration> {
    Ok(schedule::default_interval(
        settings::get(db, DEFAULT_INTERVAL_SETTING)
            .await?
            .as_deref(),
    ))
}

/// Open issues per target, counted for the estate in one grouped query.
async fn open_per_target(db: &Database, column: &'static str) -> Result<HashMap<i64, i64>> {
    let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
        let sql = format!(
            "select {column}, {} from t_issue where state = 'open' and {column} is not null group by {column}",
            engine.as_bigint("count(id)")
        );
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().collect())
}

/// Each target's latest scan — the highest id, not the latest instant: two scans created at one
/// instant would otherwise list the target twice.
async fn latest_scan_per_target(
    db: &Database,
    column: &'static str,
) -> Result<HashMap<i64, LastScan>> {
    let rows: Vec<LatestScanRow> = on!(db, |pool, _engine| {
        let sql = format!(
            "select s.{column} as target_id, s.id, s.status, s.created_at, s.error from t_scan s
              where s.{column} is not null and s.id = (select max(l.id) from t_scan l where l.{column} = s.{column})"
        );
        sqlx::query_as::<_, LatestScanRow>(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.target_id,
                LastScan {
                    id: row.id,
                    status: row.status,
                    created_at: row.created_at.into(),
                    error: row.error,
                },
            )
        })
        .collect())
}

/// `Solution / Project` for each project id that exists — `TargetNaming.projectNames`.
async fn project_names(
    db: &Database,
    ids: impl Iterator<Item = i64>,
) -> Result<HashMap<i64, String>> {
    let ids: Vec<i64> = ids.collect::<BTreeSet<_>>().into_iter().collect();
    let mut names = HashMap::new();
    // `chunks` yields no empty batch: no `in ()`.
    for batch in ids.chunks(BATCH) {
        let rows: Vec<(i64, String, Option<String>)> = on!(db, |pool, _engine| {
            let mut query = QueryBuilder::new(
                "select p.id, p.name, s.name from t_project p left join t_solution s on s.id = p.solution_id where p.id in (",
            );
            let mut list = query.separated(", ");
            for id in batch {
                list.push_bind(*id);
            }
            query.push(")");
            query.build_query_as().fetch_all(pool).await?
        });
        names.extend(rows.into_iter().map(|(id, project, solution)| {
            let name = match solution {
                Some(solution) => format!("{solution} / {project}"),
                None => project,
            };
            (id, name)
        }));
    }
    Ok(names)
}

/// The languages each repository's newest **completed** scan found, sorted, as wire names. A repository
/// missing from the answer is *unknown* — no completed scan, or one that recorded no census.
async fn detected_languages(
    db: &Database,
    repositories: &[i64],
) -> Result<HashMap<i64, Vec<String>>> {
    Ok(newest_languages(db, repositories)
        .await?
        .into_iter()
        .map(|(repository, languages)| {
            (
                repository,
                languages
                    .into_iter()
                    .map(|language| language.wire_name().to_owned())
                    .collect(),
            )
        })
        .collect())
}

/// [`detected_languages`], as the enumeration — the solutions tree's union is taken over them.
pub(crate) async fn newest_languages(
    db: &Database,
    repositories: &[i64],
) -> Result<HashMap<i64, BTreeSet<Language>>> {
    let mut detected = HashMap::new();
    for batch in repositories.chunks(BATCH) {
        let rows: Vec<(i64, Option<String>)> = on!(db, |pool, _engine| {
            let mut query = QueryBuilder::new(
                "select s.repo_id, s.detected_languages from t_scan s
                  where s.id = (select max(l.id) from t_scan l where l.repo_id = s.repo_id and l.status = 'completed')
                    and s.repo_id in (",
            );
            let mut list = query.separated(", ");
            for id in batch {
                list.push_bind(*id);
            }
            query.push(")");
            query.build_query_as().fetch_all(pool).await?
        });
        for (repository, column) in rows {
            if let Some(column) = column {
                detected.insert(repository, languages(&column));
            }
        }
    }
    Ok(detected)
}

/// `DetectedLanguages.read`: each name trimmed and case-folded, unknown ones dropped, in the
/// enumeration's order — which is the alphabetical order of the wire names.
fn languages(column: &str) -> BTreeSet<Language> {
    column
        .split(',')
        .filter_map(|name| Language::from_wire(&java_trim(name).to_lowercase()))
        .collect()
}

/// Every target's name, for a list whose rows name targets by id (`TargetNaming.all`).
pub async fn names(db: &Database) -> Result<TargetNames> {
    let repositories: Vec<(i64, Option<String>, String)> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, name, url from t_repository")
            .fetch_all(pool)
            .await?
    });
    let containers: Vec<(i64, String, String)> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, image_name, tag from t_container")
            .fetch_all(pool)
            .await?
    });
    Ok(TargetNames {
        repositories: repositories
            .into_iter()
            .map(|(id, name, url)| (id, repository_display_name(name.as_deref(), &url)))
            .collect(),
        containers: containers
            .into_iter()
            .map(|(id, image, tag)| (id, image_display_name(&image, &tag)))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_are_read_leniently_and_sorted() {
        assert_eq!(
            languages(" Rust ,java,cobol,,java"),
            BTreeSet::from([Language::Java, Language::Rust])
        );
        assert!(languages("").is_empty());
    }
}
