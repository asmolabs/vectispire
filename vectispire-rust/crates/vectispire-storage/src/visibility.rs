//! What an account sees — Java's `VisibilityService`.
//!
//! Global-scope roles and the `everyone` mode see everything. Otherwise the union of the targets
//! granted to the account, to its teams, and those filed in the projects granted to either.

use crate::{Database, Result, on, settings};
use sqlx::QueryBuilder;
use std::collections::BTreeSet;
use vectispire_domain::role::Role;
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget, TargetKind};
use vectispire_domain::text::java_trim;
use vectispire_domain::visibility::Visibility;

/// `t_team_target.target_kind` of a project grant.
const KIND_PROJECT: &str = "project";
const SETTING: &str = "target_visibility";
/// The catalogue's default for an absent row: an upgrade keeps showing what it showed. A new
/// installation is seeded with `assigned`.
const DEFAULT_MODE: &str = "everyone";
/// Every engine stops binding somewhere.
const BATCH: usize = 1_000;

/// The account's visibility and the projects granted to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowance {
    pub visibility: Visibility,
    pub granted_projects: BTreeSet<i64>,
}

#[derive(sqlx::FromRow)]
struct Grant {
    target_kind: String,
    target_id: i64,
}

pub async fn allowance(db: &Database, user_id: i64, role: Role) -> Result<Allowance> {
    let mode = settings::get(db, SETTING)
        .await?
        .unwrap_or_else(|| DEFAULT_MODE.to_owned());
    // `VisibilityMode.of`: anything but `everyone` — a typo, an empty value — partitions.
    let everyone = java_trim(&mode).to_lowercase() == "everyone";
    if everyone || role.has_global_security_scope() {
        return Ok(Allowance {
            visibility: Visibility::Everything,
            granted_projects: BTreeSet::new(),
        });
    }

    let grants: Vec<Grant> = on!(db, |pool, engine| {
        sqlx::query_as::<_, Grant>(&engine.sql(
            "select target_kind, target_id from t_user_target where user_id = ?
             union all
             select tt.target_kind, tt.target_id from t_team_target tt
               join t_team_member tm on tm.team_id = tt.team_id
              where tm.user_id = ?",
        ))
        .bind(user_id)
        .bind(user_id)
        .fetch_all(pool)
        .await?
    });

    let mut targets = BTreeSet::new();
    let mut projects = BTreeSet::new();
    for grant in grants {
        if grant.target_kind == KIND_PROJECT {
            projects.insert(grant.target_id);
        } else if let Some(kind) = TargetKind::from_wire(&grant.target_kind) {
            targets.insert(ScanTarget::of(kind, grant.target_id));
        }
    }

    // **The guard, not an optimisation**: `project_id in ()` is a syntax error on some engines
    // and matches every row on others — every repository handed to an account with no grant.
    if !projects.is_empty() {
        let ids: Vec<i64> = projects.iter().copied().collect();
        for batch in ids.chunks(BATCH) {
            for (table, repository) in [("t_repository", true), ("t_container", false)] {
                let found: Vec<i64> = on!(db, |pool, _engine| {
                    let mut query =
                        QueryBuilder::new(format!("select id from {table} where project_id in ("));
                    let mut list = query.separated(", ");
                    for id in batch {
                        list.push_bind(*id);
                    }
                    query.push(")");
                    query.build_query_scalar().fetch_all(pool).await?
                });
                targets.extend(found.into_iter().map(|id| {
                    if repository {
                        ScanTarget::Repository(RepositoryId(id))
                    } else {
                        ScanTarget::Container(ContainerId(id))
                    }
                }));
            }
        }
    }
    Ok(Allowance {
        visibility: Visibility::Only(targets),
        granted_projects: projects,
    })
}
