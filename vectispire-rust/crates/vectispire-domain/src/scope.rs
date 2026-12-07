//! A project or a solution **as far as the caller sees it** — Java's `VisibleScope` with its kind, and
//! `RowVisibility.requireVisibleProject` / `requireVisibleSolution` and `SolutionQueryService.visibleScopes`.
//!
//! Every aggregate over a scope — its compliance, its scorecard, the score simulation's rows — is computed
//! over [`Scope::targets`] and nothing else, and says `partial` where the caller does not see all of it
//! (decision 0023). A scope the caller sees nothing of is refused exactly as an absent one: the same
//! sentence, so a refusal confirms nothing.

use crate::compliance::ComplianceSummary;
use crate::exports::cyclonedx::VisibleScope;
use crate::scorecard::SecurityScorecard;
use crate::solution_tree::Estate;
use crate::target::ScanTarget;
use crate::visibility::Visibility;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

wire_enum! {
    /// What a scope is; its wire name is what a response carries in `kind` (and a scorecard in `targetKind`).
    pub enum ScopeKind {
        Project => "project",
        Solution => "solution",
    }
}

/// A project or a solution as far as the caller sees it. Minted only by the guards below, which refuse
/// an absent scope and a wholly hidden one in one sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub kind: ScopeKind,
    pub id: i64,
    pub name: String,
    /// The targets filed in it that the caller may see, repositories then images, each ascending.
    pub targets: BTreeSet<ScanTarget>,
    /// It holds targets the caller does not see; whatever is computed over `targets` covers only those.
    pub partial: bool,
}

impl Scope {
    /// What every read over the scope is narrowed by: its visible targets and nothing else — never
    /// "unrestricted" for an empty scope.
    #[must_use]
    pub fn visibility(&self) -> Visibility {
        Visibility::Only(self.targets.clone())
    }
}

impl From<VisibleScope> for Scope {
    fn from(project: VisibleScope) -> Self {
        Self {
            kind: ScopeKind::Project,
            id: project.id,
            name: project.name,
            targets: project.targets,
            partial: project.partial,
        }
    }
}

/// A project's or a solution's compliance and score — Java's `ScopeCompliance`, the answer of
/// `GET /api/v1/projects/{id}/compliance` and `GET /api/v1/solutions/{id}/compliance` (CI/CD contracts).
/// Both halves are computed over the scope's visible targets and nothing else.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeCompliance {
    pub kind: ScopeKind,
    pub id: i64,
    pub name: String,
    pub partial: bool,
    /// The visible targets both figures were computed over.
    pub target_count: usize,
    /// The estate summary's shape, narrowed to those targets.
    pub compliance: ComplianceSummary,
    /// Graded by the scope's weakest observed target (decision 0036).
    pub scorecard: SecurityScorecard,
}

impl ScopeCompliance {
    #[must_use]
    pub fn of(scope: &Scope, compliance: ComplianceSummary, scorecard: SecurityScorecard) -> Self {
        Self {
            kind: scope.kind,
            id: scope.id,
            name: scope.name.clone(),
            partial: scope.partial,
            target_count: scope.targets.len(),
            compliance,
            scorecard,
        }
    }
}

/// "Solution not found." — a solution that does not exist and one the caller sees nothing of, alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Solution not found.")]
pub struct SolutionNotFound;

/// Who reads: what they see, and the projects granted to them as such.
#[derive(Debug, Clone, Copy)]
pub struct Allowance<'a> {
    pub visibility: &'a Visibility,
    pub granted_projects: &'a BTreeSet<i64>,
}

/// The tree's rule, once: seen when the caller sees everything, holds one of `projects` granted as such,
/// or sees one target filed under it. `None`: refused.
fn seen(
    kind: ScopeKind,
    id: i64,
    name: &str,
    projects: &[i64],
    filed: &BTreeSet<ScanTarget>,
    allowance: Allowance<'_>,
) -> Option<Scope> {
    let visible: BTreeSet<ScanTarget> = filed
        .iter()
        .copied()
        .filter(|target| allowance.visibility.permits(*target))
        .collect();
    let granted = projects
        .iter()
        .any(|project| allowance.granted_projects.contains(project));
    let whole = matches!(allowance.visibility, Visibility::Everything);
    if !(whole || granted || !visible.is_empty()) {
        return None;
    }
    Some(Scope {
        kind,
        id,
        name: name.to_owned(),
        partial: visible.len() < filed.len(),
        targets: visible,
    })
}

/// What is filed in each project, from the tree's rows.
fn filed_by_project(estate: &Estate) -> BTreeMap<i64, BTreeSet<ScanTarget>> {
    let mut filed: BTreeMap<i64, BTreeSet<ScanTarget>> = BTreeMap::new();
    for target in &estate.targets {
        if let Some(project) = target.project {
            filed.entry(project).or_default().insert(target.target);
        }
    }
    filed
}

/// `SolutionQueryService.visibleSolution`: the solution as far as the caller sees it, over the targets
/// filed in its projects.
///
/// # Errors
/// [`SolutionNotFound`] for a solution that does not exist and one the caller sees nothing of.
pub fn solution(
    estate: &Estate,
    id: i64,
    allowance: Allowance<'_>,
) -> Result<Scope, SolutionNotFound> {
    let row = estate
        .solutions
        .iter()
        .find(|s| s.id == id)
        .ok_or(SolutionNotFound)?;
    let filed = filed_by_project(estate);
    let projects: Vec<i64> = estate
        .projects
        .iter()
        .filter(|p| p.solution_id == id)
        .map(|p| p.id)
        .collect();
    let targets: BTreeSet<ScanTarget> = projects
        .iter()
        .filter_map(|p| filed.get(p))
        .flatten()
        .copied()
        .collect();
    seen(
        ScopeKind::Solution,
        id,
        &row.name,
        &projects,
        &targets,
        allowance,
    )
    .ok_or(SolutionNotFound)
}

/// `SolutionQueryService.visibleScopes`: every project, then every solution, each by id, as far as the
/// caller sees it — the scopes the tree lists, each exactly as its own route would answer it; one the
/// guard refuses is left out.
#[must_use]
pub fn visible_scopes(estate: &Estate, allowance: Allowance<'_>) -> Vec<Scope> {
    let filed = filed_by_project(estate);
    let empty = BTreeSet::new();
    let mut projects: Vec<_> = estate.projects.iter().collect();
    projects.sort_by_key(|p| p.id);
    let mut solutions: Vec<_> = estate.solutions.iter().collect();
    solutions.sort_by_key(|s| s.id);
    let project_scopes = projects.iter().filter_map(|project| {
        seen(
            ScopeKind::Project,
            project.id,
            &project.name,
            &[project.id],
            filed.get(&project.id).unwrap_or(&empty),
            allowance,
        )
    });
    let solution_scopes = solutions.iter().filter_map(|solution| {
        let ids: Vec<i64> = projects
            .iter()
            .filter(|p| p.solution_id == solution.id)
            .map(|p| p.id)
            .collect();
        let targets: BTreeSet<ScanTarget> = ids
            .iter()
            .filter_map(|p| filed.get(p))
            .flatten()
            .copied()
            .collect();
        seen(
            ScopeKind::Solution,
            solution.id,
            &solution.name,
            &ids,
            &targets,
            allowance,
        )
    });
    project_scopes.chain(solution_scopes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instant::Instant;
    use crate::solution_tree::{FiledTarget, ProjectRow, SolutionRow};
    use crate::target::{ContainerId, RepositoryId};

    fn estate() -> Estate {
        let at = Instant::EPOCH;
        Estate {
            solutions: vec![SolutionRow {
                id: 1,
                name: "Payments".into(),
                description: None,
                created_at: at,
            }],
            projects: vec![
                ProjectRow {
                    id: 10,
                    solution_id: 1,
                    name: "API".into(),
                    description: None,
                    created_at: at,
                },
                ProjectRow {
                    id: 11,
                    solution_id: 1,
                    name: "Empty".into(),
                    description: None,
                    created_at: at,
                },
            ],
            targets: vec![
                FiledTarget {
                    target: ScanTarget::Repository(RepositoryId(1)),
                    name: "a".into(),
                    project: Some(10),
                },
                FiledTarget {
                    target: ScanTarget::Container(ContainerId(1)),
                    name: "img:1".into(),
                    project: Some(10),
                },
                FiledTarget {
                    target: ScanTarget::Repository(RepositoryId(2)),
                    name: "b".into(),
                    project: None,
                },
            ],
        }
    }

    #[test]
    fn a_partial_reader_sees_the_part_and_is_told_so() {
        let estate = estate();
        let visibility = Visibility::only([ScanTarget::Repository(RepositoryId(1))]);
        let granted = BTreeSet::new();
        let allowance = Allowance {
            visibility: &visibility,
            granted_projects: &granted,
        };
        let scope = solution(&estate, 1, allowance).expect("seen through one target");
        assert!(scope.partial);
        assert_eq!(scope.targets.len(), 1);
        let scopes = visible_scopes(&estate, allowance);
        assert_eq!(
            scopes.iter().map(|s| (s.kind, s.id)).collect::<Vec<_>>(),
            vec![(ScopeKind::Project, 10), (ScopeKind::Solution, 1)],
            "the empty project is not seen through a target"
        );
    }

    #[test]
    fn absent_and_hidden_are_one_refusal_and_a_grant_opens_an_empty_project() {
        let estate = estate();
        let nothing = Visibility::nothing();
        let none = BTreeSet::new();
        let refused = Allowance {
            visibility: &nothing,
            granted_projects: &none,
        };
        assert_eq!(solution(&estate, 1, refused), Err(SolutionNotFound));
        assert_eq!(solution(&estate, 99, refused), Err(SolutionNotFound));
        let granted = BTreeSet::from([11]);
        let through_grant = Allowance {
            visibility: &nothing,
            granted_projects: &granted,
        };
        let scope = solution(&estate, 1, through_grant).expect("one project granted");
        assert!(scope.targets.is_empty());
        assert!(scope.partial);
        assert_eq!(
            visible_scopes(&estate, through_grant)
                .iter()
                .map(|s| (s.kind, s.id))
                .collect::<Vec<_>>(),
            vec![(ScopeKind::Project, 11), (ScopeKind::Solution, 1)]
        );
    }
}
