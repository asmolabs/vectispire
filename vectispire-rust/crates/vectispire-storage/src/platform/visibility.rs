//! What an account sees — Java's `VisibilityService`.
//!
//! Global-scope roles and the `everyone` mode see everything. Otherwise the union of the targets
//! granted to the account, to its teams, and those filed in the projects granted to either.

use crate::text;
use crate::{Database, Result, on, settings};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::grants::GrantKind;
use vectispire_domain::role::Role;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::{Visibility, VisibilityMode};
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::lenient::Lenient;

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
    /// As stored: a kind this version does not know grants nothing — never a target, never a project.
    #[sqlx(try_from = "String")]
    target_kind: Lenient<GrantKind>,
    target_id: i64,
}

impl Grant {
    /// The project it grants, when it is a project's grant.
    fn project(&self) -> Option<i64> {
        self.target_kind
            .is(GrantKind::Project)
            .then_some(self.target_id)
    }

    /// The target it grants itself.
    fn target(&self) -> Option<ScanTarget> {
        match self.target_kind.known()? {
            GrantKind::Repository => Some(ScanTarget::Repository(RepositoryId(self.target_id))),
            GrantKind::Container => Some(ScanTarget::Container(ContainerId(self.target_id))),
            GrantKind::Project => None,
        }
    }
}

/// Whether the installation shows every target to everyone (`target_visibility`).
async fn everyone_sees_everything(db: &Database) -> Result<bool> {
    let mode = settings::get(db, SETTING)
        .await?
        .unwrap_or_else(|| DEFAULT_MODE.to_owned());
    Ok(VisibilityMode::of(&mode) == VisibilityMode::Everyone)
}

/// The allowance of each of these accounts, in a few statements whatever their number: the mode read once,
/// every grant of every account — its own and its teams' — in one statement per thousand accounts, every
/// granted project's targets in one per thousand projects. The same answer as [`allowance`] for each, which a
/// list of accounts asked one by one paid two statements an account for.
pub async fn allowances(
    db: &Database,
    accounts: &[(i64, Role)],
) -> Result<BTreeMap<i64, Allowance>> {
    let everything = || Allowance {
        visibility: Visibility::Everything,
        granted_projects: BTreeSet::new(),
    };
    let everyone = everyone_sees_everything(db).await?;
    let (global, partitioned): (Vec<_>, Vec<_>) = accounts
        .iter()
        .partition(|(_, role)| everyone || role.has_global_security_scope());
    let mut found: BTreeMap<i64, Allowance> =
        global.iter().map(|(id, _)| (*id, everything())).collect();
    let ids: Vec<i64> = partitioned.iter().map(|(id, _)| *id).collect();
    let mut grants: BTreeMap<i64, Vec<Grant>> = BTreeMap::new();
    for batch in ids.chunks(BATCH) {
        let rows: Vec<OwnedGrant> = on!(db, |pool, engine| {
            let text = text!(
                "select user_id, target_kind, target_id from t_user_target where user_id in ({marks})
                 union all select tm.user_id, tt.target_kind, tt.target_id from t_team_target tt
                   join t_team_member tm on tm.team_id = tt.team_id where tm.user_id in ({marks})",
                marks = crate::marks(batch.len())
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, OwnedGrant>(&sql);
            // The batch twice: once for each list.
            for id in batch.iter().chain(batch) {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        for row in rows {
            grants.entry(row.user_id).or_default().push(Grant {
                target_kind: Lenient::read(row.target_kind),
                target_id: row.target_id,
            });
        }
    }
    let projects: BTreeSet<i64> = grants
        .values()
        .flatten()
        .filter_map(Grant::project)
        .collect();
    let filed = filed_in(db, &projects).await?;
    for id in ids {
        let (targets, granted) = targets_of(grants.remove(&id).unwrap_or_default(), &filed);
        found.insert(
            id,
            Allowance {
                visibility: Visibility::Only(targets),
                granted_projects: granted,
            },
        );
    }
    Ok(found)
}

#[derive(sqlx::FromRow)]
struct OwnedGrant {
    user_id: i64,
    target_kind: String,
    target_id: i64,
}

/// The targets filed in each of these projects, by project — the guard on an empty list is the caller's.
async fn filed_in(
    db: &Database,
    projects: &BTreeSet<i64>,
) -> Result<BTreeMap<i64, Vec<ScanTarget>>> {
    let mut filed: BTreeMap<i64, Vec<ScanTarget>> = BTreeMap::new();
    let ids: Vec<i64> = projects.iter().copied().collect();
    for batch in ids.chunks(BATCH) {
        for (table, repository) in [("t_repository", true), ("t_container", false)] {
            let found: Vec<(i64, i64)> = on!(db, |pool, engine| {
                let text = text!(
                    "select project_id, id from {table} where project_id in ({})",
                    crate::marks(batch.len()),
                    table
                );
                let sql = engine.sql(&text);
                let mut query = sqlx::query_as(&sql);
                for id in batch {
                    query = query.bind(*id);
                }
                query.fetch_all(pool).await?
            });
            for (project, id) in found {
                filed.entry(project).or_default().push(if repository {
                    ScanTarget::Repository(RepositoryId(id))
                } else {
                    ScanTarget::Container(ContainerId(id))
                });
            }
        }
    }
    Ok(filed)
}

/// An account's grants read as targets — the projects' through what is filed in them — and its projects.
fn targets_of(
    grants: Vec<Grant>,
    filed: &BTreeMap<i64, Vec<ScanTarget>>,
) -> (BTreeSet<ScanTarget>, BTreeSet<i64>) {
    let mut targets = BTreeSet::new();
    let mut projects = BTreeSet::new();
    for grant in grants {
        projects.extend(grant.project());
        targets.extend(grant.target());
    }
    for project in &projects {
        targets.extend(filed.get(project).into_iter().flatten().copied());
    }
    (targets, projects)
}

pub async fn allowance(db: &Database, user_id: i64, role: Role) -> Result<Allowance> {
    let everyone = everyone_sees_everything(db).await?;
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
        projects.extend(grant.project());
        targets.extend(grant.target());
    }

    // **The guard, not an optimisation**: `project_id in ()` is a syntax error on some engines
    // and matches every row on others — every repository handed to an account with no grant.
    if !projects.is_empty() {
        let ids: Vec<i64> = projects.iter().copied().collect();
        for batch in ids.chunks(BATCH) {
            for (table, repository) in [("t_repository", true), ("t_container", false)] {
                let found: Vec<i64> = on!(db, |pool, engine| {
                    let text = text!(
                        "select id from {table} where project_id in ({})",
                        crate::marks(batch.len()),
                        table
                    );
                    let sql = engine.sql(&text);
                    let mut query = sqlx::query_scalar(&sql);
                    for id in batch {
                        query = query.bind(*id);
                    }
                    query.fetch_all(pool).await?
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
