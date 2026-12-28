//! Filing a repository or an image into a project, and out of it — the writes of Java's
//! `SolutionAdministrationService.fileRepository`, `removeRepository`, `fileContainer` and `removeContainer`.
//!
//! **Filing is an access change** (decision 0023): a project grant resolves at each request into what is
//! filed in the project ([`crate::visibility`]), so moving a target moves who sees it, with no grant row
//! touched. The target's row is locked for the read and the write: Java reads then writes, and two moves
//! at once could audit a move from a project the target had already left.

use crate::{Database, Result, on};
use vectispire_domain::target::{ScanTarget, image_display_name, repository_display_name};
use vectispire_domain::target_admin::ProjectChoice;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::ProjectId;

/// `TargetNaming.DELETED`: a previous project that no longer exists is named so.
const DELETED: &str = "deleted target";

/// Every project, by solution then name — what the targets screen offers to file into.
pub async fn choices(db: &Database) -> Result<Vec<ProjectChoice>> {
    let rows: Vec<(i64, String, Option<String>)> = on!(db, |pool, _engine| {
        sqlx::query_as(
            "select p.id, p.name, s.name from t_project p left join t_solution s on s.id = p.solution_id
              order by s.name, p.name, p.id",
        )
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|(id, project, solution)| ProjectChoice {
            id,
            // `TargetNaming.of(project, solution)`: the project alone should its solution be unreadable.
            name: solution.map_or_else(
                || project.clone(),
                |solution| format!("{solution} / {project}"),
            ),
        })
        .collect())
}

/// What a filing did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filing {
    NoProject,
    /// Absent, or hidden from the caller: one answer.
    NoTarget,
    /// Already there: nothing written, nothing to record.
    Unchanged,
    Filed {
        target: String,
        project: String,
        /// The project it left, named — `None` when it was in none.
        previous: Option<String>,
    },
}

/// What a removal did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfiling {
    NoProject,
    NoTarget,
    /// Not in this project: the screen believes something the server does not, and hears so.
    NotInProject,
    Removed {
        target: String,
        project: String,
    },
}

/// The target's current project and the columns that name it, its row locked.
type TargetRow = (Option<i64>, String, Option<String>);

const fn locked_target_sql(target: ScanTarget) -> &'static str {
    match target {
        ScanTarget::Repository(_) => {
            "select project_id, url, name from t_repository where id = ? for update"
        }
        ScanTarget::Container(_) => {
            "select project_id, image_name, tag from t_container where id = ? for update"
        }
    }
}

/// The target's project, and its name as `TargetNaming.of` writes it.
fn named(target: ScanTarget, (project, first, second): TargetRow) -> (Option<i64>, String) {
    let name = match target {
        ScanTarget::Repository(_) => repository_display_name(second.as_deref(), &first),
        ScanTarget::Container(_) => {
            image_display_name(&first, second.as_deref().unwrap_or_default())
        }
    };
    (project, name)
}

const fn assign_sql(target: ScanTarget) -> &'static str {
    match target {
        ScanTarget::Repository(_) => "update t_repository set project_id = ? where id = ?",
        ScanTarget::Container(_) => "update t_container set project_id = ? where id = ?",
    }
}

/// Files the target into the project, moving it out of any other — Java's order of refusals: the project,
/// then the target as the caller sees it.
pub async fn file(
    db: &Database,
    visible: &Visibility,
    project: ProjectId,
    target: ScanTarget,
) -> Result<Filing> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let project_name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_project where id = ?"))
                .bind(project.0)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(project_name) = project_name else {
            return Ok(Filing::NoProject);
        };
        if !visible.permits(target) {
            return Ok(Filing::NoTarget);
        }
        let row: Option<TargetRow> = sqlx::query_as(&engine.sql(locked_target_sql(target)))
            .bind(target.id())
            .fetch_optional(&mut *tx)
            .await?;
        let Some((current, name)) = row.map(|row| named(target, row)) else {
            return Ok(Filing::NoTarget);
        };
        if current == Some(project.0) {
            return Ok(Filing::Unchanged);
        }
        let previous = match current {
            None => None,
            Some(previous) => Some(
                sqlx::query_scalar::<_, String>(
                    &engine.sql("select name from t_project where id = ?"),
                )
                .bind(previous)
                .fetch_optional(&mut *tx)
                .await?
                .unwrap_or_else(|| DELETED.to_owned()),
            ),
        };
        sqlx::query(&engine.sql(assign_sql(target)))
            .bind(project.0)
            .bind(target.id())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Filing::Filed {
            target: name,
            project: project_name,
            previous,
        })
    })
}

/// Takes the target out of the project, back to none.
pub async fn unfile(
    db: &Database,
    visible: &Visibility,
    project: ProjectId,
    target: ScanTarget,
) -> Result<Unfiling> {
    on!(db, |pool, engine| {
        let mut tx = pool.begin().await?;
        let project_name: Option<String> =
            sqlx::query_scalar(&engine.sql("select name from t_project where id = ?"))
                .bind(project.0)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(project_name) = project_name else {
            return Ok(Unfiling::NoProject);
        };
        if !visible.permits(target) {
            return Ok(Unfiling::NoTarget);
        }
        let row: Option<TargetRow> = sqlx::query_as(&engine.sql(locked_target_sql(target)))
            .bind(target.id())
            .fetch_optional(&mut *tx)
            .await?;
        let Some((current, name)) = row.map(|row| named(target, row)) else {
            return Ok(Unfiling::NoTarget);
        };
        if current != Some(project.0) {
            return Ok(Unfiling::NotInProject);
        }
        sqlx::query(&engine.sql(assign_sql(target)))
            .bind(None::<i64>)
            .bind(target.id())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Unfiling::Removed {
            target: name,
            project: project_name,
        })
    })
}
