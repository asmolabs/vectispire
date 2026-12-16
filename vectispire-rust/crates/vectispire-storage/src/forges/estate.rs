//! Forge imports into the estate: provenance links, branch reads, estate lookup, and transactional creation.

use crate::{Database, InTransaction, Result, StorageError, on, within};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;
use vectispire_domain::visibility::VisibilityMode;
use vectispire_kernel::instant::Instant;

/// The targets this connection imported, by forge id, sorted — several for a repository imported one target
/// per branch.
pub async fn import_links(db: &Database, connection: Uuid) -> Result<HashMap<String, Vec<i64>>> {
    let rows: Vec<(String, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select forge_id, repository_id from t_forge_import_link where connection_id = ? order by repository_id",
        ))
        .bind(connection.to_string())
        .fetch_all(pool)
        .await?
    });
    let mut links: HashMap<String, Vec<i64>> = HashMap::new();
    for (forge_id, repository) in rows {
        links.entry(forge_id).or_default().push(repository);
    }
    Ok(links)
}

/// The branch each of these targets scans — `None` for one that names none and clones the remote's default —
/// so that an import naming branches skips only the branches a target already scans, and a change review
/// naming no branch reads the one its target scans. A target missing from the answer no longer exists.
pub async fn target_branches(db: &Database, ids: &[i64]) -> Result<HashMap<i64, Option<String>>> {
    let ids: Vec<i64> = ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut branches = HashMap::new();
    for batch in ids.chunks(500) {
        let text = format!(
            "select id, branch from t_repository where id in ({})",
            crate::marks(batch.len())
        );
        let rows: Vec<(i64, Option<String>)> = on!(db, |pool, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        branches.extend(
            rows.into_iter()
                .map(|(id, branch)| (id, branch.filter(|b| !b.trim().is_empty()))),
        );
    }
    Ok(branches)
}

/// The targets filing each identity, whatever their branch and sub-path — read from the stored
/// `url_identity`, and for the rows the keying has not reached from their URL.
pub async fn present_by_identity(db: &Database) -> Result<HashMap<String, Vec<i64>>> {
    let rows: Vec<(i64, String, Option<String>)> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, url, url_identity from t_repository order by id")
            .fetch_all(pool)
            .await?
    });
    let mut present: HashMap<String, Vec<i64>> = HashMap::new();
    for (id, url, identity) in rows {
        if let Some(identity) =
            identity.or_else(|| vectispire_domain::repository_url::identity(&url))
        {
            present.entry(identity).or_default().push(id);
        }
    }
    Ok(present)
}

/// One target an import writes.
#[derive(Debug, Clone)]
pub struct ImportTarget<'a> {
    pub forge_id: &'a str,
    pub settings: &'a vectispire_domain::target_admin::RepositorySettings,
    /// `(solution, project)` names, the project to file it into; `None` for no project.
    pub placement: Option<(&'a str, &'a str)>,
    pub first_scan_not_before: Option<Instant>,
    /// Stamped as its last scheduled round, which its schedule counts from: the import's instant under
    /// the default, its first scan or its slot over the interval under one of its own.
    pub scheduled_from: Instant,
}

/// What an import created, in the plan's order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    /// `(repository id, first scan id)` per target.
    pub targets: Vec<(i64, Option<i64>)>,
    /// The solutions created, with their ids.
    pub solutions_created: Vec<(i64, String)>,
    /// The projects created, with their ids, named `Solution / Project`.
    pub projects_created: Vec<(i64, String)>,
}

/// The import could not be written as planned: a target took the repository's place meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raced;

/// Writes an import **in one transaction** — everything or nothing: the solutions and projects reused by name
/// (case aside) or created, each target filed with its identity, its project and the round its schedule counts
/// from (`scheduled_from`), its provenance link beside it, and its first scan when asked. A target whose
/// identity another filed meanwhile rolls everything back: the caller plans again from what is committed.
pub async fn import(
    db: &Database,
    connection: Uuid,
    discovery: i64,
    by: &str,
    targets: &[ImportTarget<'_>],
    at: Instant,
) -> Result<std::result::Result<Imported, Raced>> {
    crate::eviction::rerun_on_eviction(|| import_once(db, connection, discovery, by, targets, at))
        .await
}

async fn import_once(
    db: &Database,
    connection: Uuid,
    discovery: i64,
    by: &str,
    targets: &[ImportTarget<'_>],
    at: Instant,
) -> Result<std::result::Result<Imported, Raced>> {
    on!(db, |pool, _engine| {
        let mut tx = pool.begin().await?;
        let written = import_in(
            &mut (&mut tx).into(),
            connection,
            discovery,
            by,
            targets,
            at,
        )
        .await;
        match written {
            Ok(Ok(imported)) => {
                tx.commit().await?;
                Ok(Ok(imported))
            }
            Ok(Err(raced)) => Ok(Err(raced)),
            Err(failure) => Err(failure),
        }
    })
}

async fn named_in(
    tx: &mut InTransaction<'_, '_>,
    sql: &str,
    binds: (&str, Option<i64>),
) -> Result<Option<(i64, String)>> {
    let row: Option<(i64, String)> = within!(tx, |conn, engine| {
        let sql = engine.sql(sql);
        let mut query = sqlx::query_as(&sql).bind(binds.0);
        if let Some(solution) = binds.1 {
            query = query.bind(solution);
        }
        query.fetch_optional(&mut *conn).await?
    });
    Ok(row)
}

#[allow(clippy::too_many_lines)]
async fn import_in(
    tx: &mut InTransaction<'_, '_>,
    connection: Uuid,
    discovery: i64,
    by: &str,
    targets: &[ImportTarget<'_>],
    at: Instant,
) -> Result<std::result::Result<Imported, Raced>> {
    let now = at.offset_date_time();
    let mut imported = Imported::default();
    let mut solutions: HashMap<String, i64> = HashMap::new();
    let mut projects: HashMap<(String, String), i64> = HashMap::new();
    for (solution, project) in targets.iter().filter_map(|t| t.placement) {
        let solution_key = solution.to_lowercase();
        let solution_id = match solutions.get(&solution_key) {
            Some(id) => *id,
            None => {
                let id = match named_in(
                    tx,
                    "select id, name from t_solution where upper(name) = upper(?)",
                    (solution, None),
                )
                .await?
                {
                    Some((id, _)) => id,
                    None => {
                        let id = crate::insert_returning_id!(
                            in tx,
                            "insert into t_solution (name, description, created_at) values (?, ?, ?)",
                            |q| q.bind(solution).bind(None::<&str>).bind(now)
                        )?;
                        imported.solutions_created.push((id, solution.to_owned()));
                        id
                    }
                };
                solutions.insert(solution_key.clone(), id);
                id
            }
        };
        let project_key = (solution_key, project.to_lowercase());
        if projects.contains_key(&project_key) {
            continue;
        }
        let id = match named_in(
            tx,
            "select id, name from t_project where upper(name) = upper(?) and solution_id = ?",
            (project, Some(solution_id)),
        )
        .await?
        {
            Some((id, _)) => id,
            None => {
                let id = crate::insert_returning_id!(
                    in tx,
                    "insert into t_project (solution_id, name, description, created_at) values (?, ?, ?, ?)",
                    |q| q
                        .bind(solution_id)
                        .bind(project)
                        .bind(None::<&str>)
                        .bind(now)
                )?;
                imported
                    .projects_created
                    .push((id, format!("{solution} / {project}")));
                id
            }
        };
        projects.insert(project_key, id);
    }

    for target in targets {
        let settings = target.settings;
        let identity = settings.identity();
        if let Some(identity) = &identity {
            let held: Option<i64> = within!(tx, |conn, engine| {
                sqlx::query_scalar(
                    &engine.sql("select id from t_repository where identity_guard = ?"),
                )
                .bind(identity.guard())
                .fetch_optional(&mut *conn)
                .await?
            });
            if held.is_some() {
                return Ok(Err(Raced));
            }
        }
        let project = target
            .placement
            .and_then(|(s, p)| projects.get(&(s.to_lowercase(), p.to_lowercase())).copied());
        let ssh = settings.ssh_key_id.map(|id| id.to_string());
        let https = settings.https_token_id.map(|id| id.to_string());
        let url_identity = identity.as_ref().map(|i| i.repository.clone());
        let guard = identity
            .as_ref()
            .map(vectispire_domain::target_admin::RepositoryIdentity::guard);
        let repository = crate::insert_returning_id!(
            in tx,
            "insert into t_repository (url, branch, name, sub_path, scan_manual_only, scan_interval_minutes, scan_cron,
                    required_agent_label, ssh_key_id, https_token_id, tier, url_identity, identity_guard, project_id,
                    last_scheduled_scan_at)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            |q| q
                .bind(&settings.url)
                .bind(&settings.branch)
                .bind(settings.name.as_deref())
                .bind(settings.sub_path.as_deref())
                .bind(settings.schedule.manual_only)
                .bind(settings.schedule.interval_minutes)
                .bind(settings.schedule.cron.as_deref())
                .bind(settings.required_agent_label.as_deref())
                .bind(ssh.as_deref())
                .bind(https.as_deref())
                .bind(&settings.tier)
                .bind(url_identity.as_deref())
                .bind(guard.as_deref())
                .bind(project)
                .bind(target.scheduled_from.offset_date_time())
        )?;
        within!(tx, |conn, engine| {
            sqlx::query(&engine.sql(
                "insert into t_forge_import_link (repository_id, connection_id, forge_id, discovery_id, imported_at, imported_by)
                 values (?, ?, ?, ?, ?, ?)",
            ))
            .bind(repository)
            .bind(connection.to_string())
            .bind(target.forge_id)
            .bind(discovery)
            .bind(now)
            .bind(by)
            .execute(&mut *conn)
            .await?;
        });
        let scan = match target.first_scan_not_before {
            Some(not_before) => Some(crate::insert_returning_id!(
                in tx,
                "insert into t_scan (repo_id, branch, sub_path, required_agent_label, status, created_at, not_before,
                        findings_count, new_issues_count, resolved_issues_count, attempts)
                 values (?, ?, ?, ?, 'pending', ?, ?, 0, 0, 0, 0)",
                |q| q
                    .bind(repository)
                    .bind(&settings.branch)
                    .bind(settings.sub_path.as_deref())
                    .bind(settings.required_agent_label.as_deref())
                    .bind(now)
                    .bind(not_before.offset_date_time())
            )?),
            None => None,
        };
        imported.targets.push((repository, scan));
    }
    Ok(Ok(imported))
}

/// The estate an import files into: the solutions and projects by name, how far each project's grants reach,
/// whether every account sees every target, and the default schedule's days.
pub async fn plan_estate(
    db: &Database,
) -> Result<vectispire_domain::forges::selection::PlanEstate> {
    let solutions: Vec<(i64, String)> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, name from t_solution order by id")
            .fetch_all(pool)
            .await?
    });
    let projects: Vec<(i64, i64, String)> = on!(db, |pool, _engine| {
        sqlx::query_as("select id, solution_id, name from t_project order by id")
            .fetch_all(pool)
            .await?
    });
    let grants = |table: &'static str| async move {
        let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "select target_id, {} from {table} where target_kind = 'project' group by target_id",
                engine.as_bigint("count(*)")
            )))
            .fetch_all(pool)
            .await?
        });
        Ok::<_, StorageError>(rows)
    };
    let mut reach: HashMap<i64, (i64, i64)> = HashMap::new();
    for (project, accounts) in grants("t_user_target").await? {
        reach.entry(project).or_default().0 = accounts;
    }
    for (project, teams) in grants("t_team_target").await? {
        reach.entry(project).or_default().1 = teams;
    }
    let mode = crate::settings::get(db, "target_visibility")
        .await?
        .unwrap_or_else(|| "everyone".to_owned());
    let interval = crate::targets::default_interval(db).await?;
    Ok(vectispire_domain::forges::selection::PlanEstate {
        solutions,
        projects,
        reach,
        everyone_sees_everything: VisibilityMode::of(&mode) == VisibilityMode::Everyone,
        default_interval_days: interval.whole_days(),
    })
}
