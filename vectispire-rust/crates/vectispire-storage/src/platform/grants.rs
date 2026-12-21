//! What a grant names — Java's `GrantableTargets` as `targets` answers it to `access`: whether a target
//! exists, and what it is called now.

use crate::text;
use crate::{Database, Result, on, targets};
use vectispire_domain::grants::{Grant, GrantKind, TargetGrant};
use vectispire_domain::target_names::DELETED;

/// Whether the repository, the image or the project exists.
pub async fn exists(db: &Database, grant: Grant) -> Result<bool> {
    let table = match grant.kind {
        GrantKind::Repository => "t_repository",
        GrantKind::Container => "t_container",
        GrantKind::Project => "t_project",
    };
    on!(db, |pool, engine| {
        let text = text!(
            "select {} from {table} where id = ?",
            engine.as_bigint("count(*)"),
            table
        );
        let count: i64 = sqlx::query_scalar(&engine.sql(&text))
            .bind(grant.id)
            .fetch_one(pool)
            .await?;
        Ok(count > 0)
    })
}

/// `Solution / Project`, or the project's name alone, for the projects that exist.
pub async fn project_name(db: &Database, id: i64) -> Result<Option<String>> {
    let row: Option<(String, Option<String>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select p.name, s.name from t_project p left join t_solution s on s.id = p.solution_id where p.id = ?",
        ))
        .bind(id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|(project, solution)| {
        solution.map_or_else(
            || project.clone(),
            |solution| format!("{solution} / {project}"),
        )
    }))
}

/// The grants, in the order given, each named — `deleted target` for one whose target is gone, worth
/// seeing rather than hiding.
pub async fn named(db: &Database, grants: &[Grant]) -> Result<Vec<TargetGrant>> {
    let names = if grants.iter().any(|g| g.kind != GrantKind::Project) {
        targets::names(db).await?
    } else {
        Default::default()
    };
    let mut named = Vec::with_capacity(grants.len());
    for grant in grants {
        let name = match grant.kind {
            GrantKind::Repository => names.repositories.get(&grant.id).cloned(),
            GrantKind::Container => names.containers.get(&grant.id).cloned(),
            GrantKind::Project => project_name(db, grant.id).await?,
        };
        named.push(TargetGrant {
            kind: grant.kind,
            id: grant.id,
            name: name.unwrap_or_else(|| DELETED.to_owned()),
        });
    }
    Ok(named)
}
