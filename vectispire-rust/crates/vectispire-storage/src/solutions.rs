//! Solutions and their projects (`t_solution`, `t_project`) — what Java's `SolutionQueryService` reads and
//! `SolutionAdministrationService` writes, each write in one transaction.
//!
//! **A name is unique case aside**, checked here rather than left to the keys: MySQL's collation folds
//! case in a unique key and PostgreSQL's does not, and a rule that depends on the engine is not a rule.
//! The keys catch the race the check cannot, answered as the check answers. The row a write changes is
//! locked first, so two changes of one project cannot audit a name or a solution it no longer has.
//!
//! **A project's rows go explicitly when it is deleted**: its targets return to no project, its grants
//! are revoked — a grant names its target as `(kind, id)`, which no key follows — and the rows of the
//! modules that name it (plugin activations, SARIF sources, checklists, report plugins: Java's
//! `ProjectDeleted` listeners) are deleted in the same transaction, as Java's listeners join its.

use crate::eviction::rerun_on_eviction;
use crate::narrowing::targets_in;
use crate::{Database, Engine, Result, on, targets};
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::issue::Severity;
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::rules::Language;
use vectispire_domain::solution_tree::{Estate, FiledTarget, OpenIssues, ProjectRow, SolutionRow};
use vectispire_domain::solutions::{
    DELETED, DescriptionChange, NewNode, NodeChange, ProjectChange, ProjectDeletion, ProjectUpdate,
    ProjectView, SolutionUpdate, SolutionView, TreeRefusal,
};
use vectispire_domain::target::{ScanTarget, image_display_name, repository_display_name};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;

/// `t_user_target.target_kind` / `t_team_target.target_kind` of a project grant.
const KIND_PROJECT: &str = "project";

#[derive(sqlx::FromRow)]
struct SolutionColumns {
    id: i64,
    name: String,
    description: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
}

impl From<SolutionColumns> for SolutionRow {
    fn from(row: SolutionColumns) -> Self {
        Self {
            id: row.id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
        }
    }
}

impl From<SolutionColumns> for SolutionView {
    fn from(row: SolutionColumns) -> Self {
        Self {
            id: row.id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct ProjectColumns {
    id: i64,
    solution_id: i64,
    name: String,
    description: Option<String>,
    #[sqlx(try_from = "time::OffsetDateTime")]
    created_at: Instant,
}

impl From<ProjectColumns> for ProjectRow {
    fn from(row: ProjectColumns) -> Self {
        Self {
            id: row.id,
            solution_id: row.solution_id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
        }
    }
}

impl From<ProjectColumns> for ProjectView {
    fn from(row: ProjectColumns) -> Self {
        Self {
            id: row.id,
            solution_id: row.solution_id,
            name: row.name,
            description: row.description,
            created_at: row.created_at,
        }
    }
}

const SOLUTION_COLUMNS: &str = "select id, name, description, created_at from t_solution";
const PROJECT_COLUMNS: &str =
    "select id, solution_id, name, description, created_at from t_project";

/// A repository row as `TargetNaming.of` names it.
type RepositoryColumns = (i64, Option<String>, String, Option<i64>);
/// An image row.
type ContainerColumns = (i64, String, String, Option<i64>);

fn repository(row: RepositoryColumns) -> FiledTarget {
    let (id, name, url, project) = row;
    FiledTarget {
        target: ScanTarget::Repository(RepositoryId(id)),
        name: repository_display_name(name.as_deref(), &url),
        project,
    }
}

fn container(row: ContainerColumns) -> FiledTarget {
    let (id, image, tag, project) = row;
    FiledTarget {
        target: ScanTarget::Container(ContainerId(id)),
        name: image_display_name(&image, &tag),
        project,
    }
}

/// Every solution, project, repository and image, by id — four reads for the whole tree.
pub async fn estate(db: &Database) -> Result<Estate> {
    let (solutions, projects, repositories, containers): (
        Vec<SolutionColumns>,
        Vec<ProjectColumns>,
        Vec<RepositoryColumns>,
        Vec<ContainerColumns>,
    ) = on!(db, |pool, _engine| {
        (
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SOLUTION_COLUMNS} order by id"
            )))
            .fetch_all(pool)
            .await?,
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{PROJECT_COLUMNS} order by id"
            )))
            .fetch_all(pool)
            .await?,
            sqlx::query_as("select id, name, url, project_id from t_repository order by id")
                .fetch_all(pool)
                .await?,
            sqlx::query_as("select id, image_name, tag, project_id from t_container order by id")
                .fetch_all(pool)
                .await?,
        )
    });
    Ok(Estate {
        solutions: solutions.into_iter().map(SolutionRow::from).collect(),
        projects: projects.into_iter().map(ProjectRow::from).collect(),
        targets: repositories
            .into_iter()
            .map(repository)
            .chain(containers.into_iter().map(container))
            .collect(),
    })
}

/// A project, its solution's name, and every target filed in it now, visible or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMembers {
    pub row: ProjectRow,
    pub solution_name: Option<String>,
    pub filed: Vec<FiledTarget>,
}

impl ProjectMembers {
    /// The filed targets as a set — what the visibility guard compares.
    #[must_use]
    pub fn targets(&self) -> BTreeSet<ScanTarget> {
        self.filed.iter().map(|t| t.target).collect()
    }

    /// Each filed target's name.
    #[must_use]
    pub fn names(&self) -> HashMap<ScanTarget, String> {
        self.filed
            .iter()
            .map(|t| (t.target, t.name.clone()))
            .collect()
    }
}

/// The project and what is filed in it, or `None` when there is no such project.
pub async fn project(db: &Database, id: i64) -> Result<Option<ProjectMembers>> {
    on!(db, |pool, engine| {
        let row: Option<ProjectColumns> =
            sqlx::query_as(&engine.sql(&format!("{PROJECT_COLUMNS} where id = ?")))
                .bind(id)
                .fetch_optional(pool)
                .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let solution_name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_solution where id = ?"))
                .bind(row.solution_id)
                .fetch_optional(pool)
                .await?;
        let repositories: Vec<RepositoryColumns> = sqlx::query_as(&engine.sql(
            "select id, name, url, project_id from t_repository where project_id = ? order by id",
        ))
        .bind(id)
        .fetch_all(pool)
        .await?;
        let containers: Vec<ContainerColumns> = sqlx::query_as(&engine.sql(
            "select id, image_name, tag, project_id from t_container where project_id = ? order by id",
        ))
        .bind(id)
        .fetch_all(pool)
        .await?;
        Ok(Some(ProjectMembers {
            row: row.into(),
            solution_name,
            filed: repositories
                .into_iter()
                .map(repository)
                .chain(containers.into_iter().map(container))
                .collect(),
        }))
    })
}

/// A target's open issues of one severity: its repository column, its image column, the severity.
type SeverityCount = (Option<i64>, Option<i64>, Option<String>, i64);

/// The open backlog per target and severity, in one grouped query — Java's `openBySeverityPerTarget`.
///
/// **Open means unresolved** (`resolved_at is null`), not the `open` state: a dismissed issue is still
/// unresolved, and the scoreboard has always counted it. **A settled triage is left out** with `not
/// (triage_status in (…))`, as Java writes it — a status no version knows still counts. Narrowed in the
/// statement to `narrowed`'s targets; `Everything` is no narrowing, and an empty set reads nothing.
pub async fn open_by_target(
    db: &Database,
    narrowed: &Visibility,
) -> Result<HashMap<ScanTarget, OpenIssues>> {
    let narrowing = match narrowed.as_filter() {
        None => None,
        Some(targets) if targets.is_empty() => return Ok(HashMap::new()),
        Some(targets) => Some(targets_in("repo_id", "container_id", targets)),
    };
    let settled: Vec<&str> = TriageStatus::ALL
        .iter()
        .filter(|status| status.is_settled())
        .map(|status| status.wire_name())
        .collect();
    let rows: Vec<SeverityCount> = on!(db, |pool, engine| {
        let text = format!(
            "select repo_id, container_id, severity, {} from t_issue
              where resolved_at is null and not (triage_status in ({})){}
              group by repo_id, container_id, severity",
            engine.as_bigint("count(id)"),
            vec!["?"; settled.len()].join(", "),
            narrowing
                .as_deref()
                .map_or_else(String::new, |n| format!(" and {n}")),
        );
        let sql = engine.sql(&text);
        let mut query = sqlx::query_as(&sql);
        for status in &settled {
            query = query.bind(*status);
        }
        query.fetch_all(pool).await?
    });
    let mut open: HashMap<ScanTarget, OpenIssues> = HashMap::new();
    for (repository, image, severity, count) in rows {
        // A row filling neither column is nobody's, and is not counted.
        if let Some(target) = ScanTarget::of_columns(repository, image) {
            open.entry(target)
                .or_default()
                .add(Severity::lenient(severity.as_deref()), count);
        }
    }
    Ok(open)
}

/// The languages each repository's newest completed scan found; one missing is unknown.
pub async fn languages(
    db: &Database,
    repositories: &[i64],
) -> Result<HashMap<i64, BTreeSet<Language>>> {
    targets::newest_languages(db, repositories).await
}

// ---- writes -------------------------------------------------------------------------------------

/// Inserts and answers the new row's id — `last_insert_id` on MySQL, `returning id` on PostgreSQL.
macro_rules! inserted_id {
    ($tx:expr, $engine:expr, $sql:expr, $($bind:expr),+ $(,)?) => {
        match $engine {
            Engine::MySql => {
                sqlx::query($sql)$(.bind($bind))+.execute(&mut *$tx).await.map(|_| None::<i64>)
            }
            Engine::Postgres => {
                let text = format!("{} returning id", $engine.sql($sql));
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(text))$(.bind($bind))+.fetch_one(&mut *$tx).await.map(Some)
            }
        }
    };
}

/// A unique key violated meanwhile: the race the check could not see, answered as the check answers.
fn taken_meanwhile<T>(
    outcome: std::result::Result<T, sqlx::Error>,
    refusal: impl FnOnce() -> TreeRefusal,
) -> Result<std::result::Result<T, TreeRefusal>> {
    match outcome {
        Ok(value) => Ok(Ok(value)),
        Err(error)
            if error
                .as_database_error()
                .is_some_and(sqlx::error::DatabaseError::is_unique_violation) =>
        {
            Ok(Err(refusal()))
        }
        Err(error) => Err(error.into()),
    }
}

/// A new solution, unless another holds its name case aside.
pub async fn create_solution(
    db: &Database,
    node: &NewNode,
    now: Instant,
) -> Result<std::result::Result<SolutionView, TreeRefusal>> {
    let name = node.name.as_str();
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let held: Option<i64> = sqlx::query_scalar(
            &engine.sql("select id from t_solution where upper(name) = upper(?)"),
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        if held.is_some() {
            return Ok(Err(TreeRefusal::SolutionNameTaken(name.to_owned())));
        }
        let insert = "insert into t_solution (name, description, created_at) values (?, ?, ?)";
        let inserted = inserted_id!(
            tx,
            engine,
            insert,
            name,
            node.description.as_deref(),
            now.offset_date_time()
        );
        let id =
            match taken_meanwhile(inserted, || TreeRefusal::SolutionNameTaken(name.to_owned()))? {
                Ok(Some(id)) => id,
                Ok(None) => {
                    sqlx::query_scalar("select cast(last_insert_id() as signed)")
                        .fetch_one(&mut *tx)
                        .await?
                }
                Err(refusal) => return Ok(Err(refusal)),
            };
        let row: SolutionColumns =
            sqlx::query_as(&engine.sql(&format!("{SOLUTION_COLUMNS} where id = ?")))
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(Ok(row.into()))
    })
}

/// Renames and redescribes a solution; an absent field is left as it is.
pub async fn update_solution(
    db: &Database,
    id: i64,
    change: &NodeChange,
) -> Result<std::result::Result<SolutionUpdate, TreeRefusal>> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let held: Option<SolutionColumns> =
            sqlx::query_as(&engine.sql(&format!("{SOLUTION_COLUMNS} where id = ? for update")))
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(held) = held else {
            return Ok(Err(TreeRefusal::SolutionNotFound));
        };
        let name = change
            .name
            .as_ref()
            .map_or(held.name.as_str(), |n| n.as_str());
        if change.name.is_some() {
            let other: Option<i64> = sqlx::query_scalar(
                &engine.sql("select id from t_solution where upper(name) = upper(?) and id <> ?"),
            )
            .bind(name)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if other.is_some() {
                return Ok(Err(TreeRefusal::SolutionNameTaken(name.to_owned())));
            }
        }
        let description = match &change.description {
            DescriptionChange::Keep => held.description.as_deref(),
            DescriptionChange::Set(set) => set.as_deref(),
        };
        let updated = sqlx::query(
            &engine.sql("update t_solution set name = ?, description = ? where id = ?"),
        )
        .bind(name)
        .bind(description)
        .bind(id)
        .execute(&mut *tx)
        .await;
        if let Err(refusal) =
            taken_meanwhile(updated, || TreeRefusal::SolutionNameTaken(name.to_owned()))?
        {
            return Ok(Err(refusal));
        }
        let row: SolutionColumns =
            sqlx::query_as(&engine.sql(&format!("{SOLUTION_COLUMNS} where id = ?")))
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(Ok(SolutionUpdate {
            view: row.into(),
            previous_name: held.name,
        }))
    })
}

/// Deletes a solution that holds no project; its name. Locked first: a project created meanwhile in
/// another tab waits on the row its key names, and is then refused by the key, never orphaned.
pub async fn delete_solution(
    db: &Database,
    id: i64,
) -> Result<std::result::Result<String, TreeRefusal>> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_solution where id = ? for update"))
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(name) = name else {
            return Ok(Err(TreeRefusal::SolutionNotFound));
        };
        let count: i64 = sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_project where solution_id = ?",
            engine.as_bigint("count(*)")
        )))
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if count > 0 {
            return Ok(Err(TreeRefusal::SolutionNotEmpty { name, count }));
        }
        sqlx::query(&engine.sql("delete from t_solution where id = ?"))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Ok(name))
    })
}

/// A new project in the solution, and the solution's name for the entry.
pub async fn create_project(
    db: &Database,
    solution: i64,
    node: &NewNode,
    now: Instant,
) -> Result<std::result::Result<(ProjectView, String), TreeRefusal>> {
    let name = node.name.as_str();
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        // Locked: two creations in one solution check its names one after the other.
        let solution_name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_solution where id = ? for update"))
                .bind(solution)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(solution_name) = solution_name else {
            return Ok(Err(TreeRefusal::SolutionNotFound));
        };
        let held: Option<i64> = sqlx::query_scalar(
            &engine
                .sql("select id from t_project where solution_id = ? and upper(name) = upper(?)"),
        )
        .bind(solution)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        if held.is_some() {
            return Ok(Err(TreeRefusal::ProjectNameTaken(name.to_owned())));
        }
        let insert = "insert into t_project (solution_id, name, description, created_at) values (?, ?, ?, ?)";
        let inserted = inserted_id!(
            tx,
            engine,
            insert,
            solution,
            name,
            node.description.as_deref(),
            now.offset_date_time()
        );
        let id = match taken_meanwhile(inserted, || TreeRefusal::ProjectNameTaken(name.to_owned()))?
        {
            Ok(Some(id)) => id,
            Ok(None) => {
                sqlx::query_scalar("select cast(last_insert_id() as signed)")
                    .fetch_one(&mut *tx)
                    .await?
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        let row: ProjectColumns =
            sqlx::query_as(&engine.sql(&format!("{PROJECT_COLUMNS} where id = ?")))
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(Ok((row.into(), solution_name)))
    })
}

/// Renames, describes or moves a project — Java's order of refusals: the project, the solution it would
/// move to (asked only of a reader of the whole estate), the name in the solution it ends up in.
///
/// **A move is the one column**: every row naming a project names it by its id — its targets, grants,
/// checklists, plugin activations, SARIF sources — and nothing names a solution but this column. The
/// solution it is already in is no move.
pub async fn update_project(
    db: &Database,
    id: i64,
    change: &ProjectChange,
    visibility: &Visibility,
) -> Result<std::result::Result<ProjectUpdate, TreeRefusal>> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let held: Option<ProjectColumns> =
            sqlx::query_as(&engine.sql(&format!("{PROJECT_COLUMNS} where id = ? for update")))
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(held) = held else {
            return Ok(Err(TreeRefusal::ProjectNotFound));
        };
        let destination = match change.solution {
            Some(solution) if solution != held.solution_id => {
                if let Err(refusal) = TreeRefusal::require_whole_estate(visibility) {
                    return Ok(Err(refusal));
                }
                let name: Option<String> = sqlx::query_scalar(
                    &engine.sql("select name from t_solution where id = ? for update"),
                )
                .bind(solution)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(name) = name else {
                    return Ok(Err(TreeRefusal::SolutionNotFound));
                };
                Some((solution, name))
            }
            _ => None,
        };
        let name = change
            .node
            .name
            .as_ref()
            .map_or(held.name.as_str(), |n| n.as_str());
        let solution = destination.as_ref().map_or(held.solution_id, |(s, _)| *s);
        if destination.is_some() || change.node.name.is_some() {
            let other: Option<i64> = sqlx::query_scalar(&engine.sql(
                "select id from t_project where solution_id = ? and upper(name) = upper(?) and id <> ?",
            ))
            .bind(solution)
            .bind(name)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if other.is_some() {
                return Ok(Err(refused_name(destination.as_ref(), name)));
            }
        }
        let description = match &change.node.description {
            DescriptionChange::Keep => held.description.as_deref(),
            DescriptionChange::Set(set) => set.as_deref(),
        };
        let updated =
            sqlx::query(&engine.sql(
                "update t_project set solution_id = ?, name = ?, description = ? where id = ?",
            ))
            .bind(solution)
            .bind(name)
            .bind(description)
            .bind(id)
            .execute(&mut *tx)
            .await;
        if let Err(refusal) = taken_meanwhile(updated, || refused_name(destination.as_ref(), name))?
        {
            return Ok(Err(refusal));
        }
        let moved = match destination {
            None => None,
            Some((_, to)) => {
                let from: Option<String> =
                    sqlx::query_scalar(&engine.sql("select name from t_solution where id = ?"))
                        .bind(held.solution_id)
                        .fetch_optional(&mut *tx)
                        .await?;
                Some((from.unwrap_or_else(|| DELETED.to_owned()), to))
            }
        };
        let row: ProjectColumns =
            sqlx::query_as(&engine.sql(&format!("{PROJECT_COLUMNS} where id = ?")))
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(Ok(ProjectUpdate {
            view: row.into(),
            previous_name: held.name,
            moved,
        }))
    })
}

fn refused_name(destination: Option<&(i64, String)>, name: &str) -> TreeRefusal {
    match destination {
        Some((_, solution)) => TreeRefusal::ProjectNameTakenThere {
            solution: solution.clone(),
            name: name.to_owned(),
        },
        None => TreeRefusal::ProjectNameTaken(name.to_owned()),
    }
}

/// The rows of the modules that name a project, deleted with it in Java's listeners' order — the
/// children before the rows they hang from. Each statement binds the project's id once.
const PURGE: &[&str] = &[
    // plugins (`PluginPurge`)
    "delete from t_plugin_activation where project_id = ?",
    "delete from t_sarif_source where project_id = ?",
    // checklists (`ChecklistPurge`)
    "delete from t_checklist_answer where checklist_id in (select c.id from t_checklist c where c.project_id = ?)",
    "delete from t_checklist_evidence where checklist_id in (select c.id from t_checklist c where c.project_id = ?)",
    "delete from t_checklist_measurement where checklist_id in (select c.id from t_checklist c where c.project_id = ?)",
    // a model's suggestions and their sealed exchanges go with the project (decision 0051 §6)
    "delete from t_checklist_suggestion_exchange where request_id in (select r.id from t_checklist_suggestion_request r where r.project_id = ?)",
    "delete from t_checklist_suggestion where request_id in (select r.id from t_checklist_suggestion_request r where r.project_id = ?)",
    "delete from t_checklist_suggestion_request where project_id = ?",
    "delete from t_checklist_file where project_id = ?",
    "delete from t_checklist_document where project_id = ?",
    "delete from t_checklist_contact where project_id = ?",
    "delete from t_checklist where project_id = ?",
    // report plugins (`ReportPluginPurge`)
    "delete from t_report_export where run_id in (select r.id from t_report_run r where r.project_id = ?)",
    "delete from t_report_document where run_id in (select r.id from t_report_run r where r.project_id = ?)",
    "delete from t_report_run where project_id = ?",
    "delete from t_report_plugin_activation where project_id = ?",
];

/// Deletes a project: its repositories and images return to no project, its grants are revoked, and no
/// repository, image or finding is deleted.
pub async fn delete_project(
    db: &Database,
    id: i64,
) -> Result<std::result::Result<ProjectDeletion, TreeRefusal>> {
    rerun_on_eviction(|| delete_project_once(db, id)).await
}

async fn delete_project_once(
    db: &Database,
    id: i64,
) -> Result<std::result::Result<ProjectDeletion, TreeRefusal>> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_project where id = ? for update"))
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(name) = name else {
            return Ok(Err(TreeRefusal::ProjectNotFound));
        };
        let mut detached = [0_u64; 2];
        for (count, table) in detached.iter_mut().zip(["t_repository", "t_container"]) {
            *count = sqlx::query(&engine.sql(&format!(
                "update {table} set project_id = null where project_id = ?"
            )))
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        }
        let mut grants = 0;
        for table in ["t_user_target", "t_team_target"] {
            grants += sqlx::query(&engine.sql(&format!(
                "delete from {table} where target_kind = ? and target_id = ?"
            )))
            .bind(KIND_PROJECT)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        }
        // `TargetGrants.revokeAll`: a key restricted to the project goes with it — never left to wake
        // up reading its account's whole estate. An agent's key has no owner and is not among them.
        sqlx::query(&engine.sql(
            "delete from t_api_key where target_kind = ? and target_id = ? and owner_user_id is not null",
        ))
        .bind(KIND_PROJECT)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        for statement in PURGE {
            sqlx::query(&engine.sql(statement))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(&engine.sql("delete from t_project where id = ?"))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let [repositories, images] = detached;
        Ok(Ok(ProjectDeletion {
            name,
            repositories,
            images,
            grants,
        }))
    })
}
