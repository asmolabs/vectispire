//! The solutions tree as one reader may see it, a project on its own, and a project's components —
//! Java's `SolutionQueryService.tree`, `.project` and `ConsolidatedInventoryService`'s answer. **External
//! contracts** (`GET /api/v1/solutions`, `GET /api/v1/projects/{id}`, `…/components`: a read key's): the
//! field names, their order, the `null`s and the orderings are Java's.
//!
//! What a reader is shown (decision 0023):
//!
//! - **a project** when it holds a grant on it, or sees one of its repositories or images — with only those,
//!   and `partial` when the project holds others: a figure silently covering half a project reads as all
//!   of it;
//! - **a solution** when one of its projects is shown, `partial` when any target filed under it is hidden;
//! - **"no project"** always, as a group of its own: filing is visibly unfinished rather than invisibly so;
//! - **everything**, empty solutions and projects included, to a reader whose visibility is everything.
//!
//! The figures leave settled triage out, like every figure of risk, and are counted over the visible
//! targets only — an image's findings are its project's backlog too (the amendment of 2026-09-30).

use crate::exports::cyclonedx::{ConsolidatedInventory, InventoryState, VisibleScope};
use crate::exports::java::compare_case_insensitive;
use crate::issue::Severity;
use crate::rules::Language;
use crate::target::{ScanTarget, TargetKind};
use crate::visibility::Visibility;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// Unresolved issues by severity, settled triage left out; `total` the sum of the six, so a screen does
/// not add them itself and disagree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OpenIssues {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub negligible: i64,
    pub unknown: i64,
    pub total: i64,
}

impl OpenIssues {
    /// `count` more issues of this severity.
    pub fn add(&mut self, severity: Severity, count: i64) {
        let slot = match severity {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Negligible => &mut self.negligible,
            Severity::Unknown => &mut self.unknown,
        };
        *slot += count;
        self.total += count;
    }

    #[must_use]
    pub const fn plus(self, other: Self) -> Self {
        Self {
            critical: self.critical + other.critical,
            high: self.high + other.high,
            medium: self.medium + other.medium,
            low: self.low + other.low,
            negligible: self.negligible + other.negligible,
            unknown: self.unknown + other.unknown,
            total: self.total + other.total,
        }
    }
}

/// A repository or an image as the tree lists it: `RepositoryRef` and `ContainerRef`, one shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TargetRef {
    pub id: i64,
    pub name: String,
}

/// A project as the tree shows it to one reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectNode {
    pub id: i64,
    pub solution_id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
    /// It holds targets this reader does not see; its figures and lists cover the visible ones.
    pub partial: bool,
    /// Its checklists are open to this reader — exactly their whole-project guard's verdict.
    pub checklists_visible: bool,
    pub repository_count: usize,
    /// Over the listed repositories **and** images.
    pub open_issues: OpenIssues,
    pub repositories: Vec<TargetRef>,
    /// The union of the listed repositories' languages, in the enumeration's order.
    pub detected_languages: Vec<Language>,
    /// The listed repositories whose languages are unknown, by id: the union says nothing of them.
    pub languages_unknown_for: Vec<i64>,
    pub container_count: usize,
    pub containers: Vec<TargetRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SolutionNode {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
    /// A target filed under it is hidden from this reader.
    pub partial: bool,
    pub repository_count: usize,
    pub open_issues: OpenIssues,
    pub projects: Vec<ProjectNode>,
    pub container_count: usize,
}

/// The repositories and images in no project that this reader may see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Unfiled {
    pub repository_count: usize,
    pub open_issues: OpenIssues,
    pub repositories: Vec<TargetRef>,
    pub container_count: usize,
    pub containers: Vec<TargetRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SolutionTree {
    pub solutions: Vec<SolutionNode>,
    pub unfiled: Unfiled,
}

/// The solution a project read on its own is in, named — `null` only were the row unreadable, never an
/// invented name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SolutionRef {
    pub id: i64,
    pub name: Option<String>,
}

/// A project read on its own: its node, field for field, with its solution named beside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectDetail {
    pub id: i64,
    pub solution_id: i64,
    pub solution: SolutionRef,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
    pub partial: bool,
    pub checklists_visible: bool,
    pub repository_count: usize,
    pub open_issues: OpenIssues,
    pub repositories: Vec<TargetRef>,
    pub detected_languages: Vec<Language>,
    pub languages_unknown_for: Vec<i64>,
    pub container_count: usize,
    pub containers: Vec<TargetRef>,
}

impl ProjectDetail {
    fn of(node: ProjectNode, solution: SolutionRef) -> Self {
        Self {
            id: node.id,
            solution_id: node.solution_id,
            solution,
            name: node.name,
            description: node.description,
            created_at: node.created_at,
            partial: node.partial,
            checklists_visible: node.checklists_visible,
            repository_count: node.repository_count,
            open_issues: node.open_issues,
            repositories: node.repositories,
            detected_languages: node.detected_languages,
            languages_unknown_for: node.languages_unknown_for,
            container_count: node.container_count,
            containers: node.containers,
        }
    }
}

// ---- what the tree is built from ----------------------------------------------------------------

/// A repository or an image, named as `TargetNaming.of` names it, and the project it is filed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiledTarget {
    pub target: ScanTarget,
    pub name: String,
    pub project: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRow {
    pub id: i64,
    pub solution_id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolutionRow {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
}

/// Who reads: the visibility, the projects granted as such, and whether the credential narrows it.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    pub visibility: &'a Visibility,
    pub granted_projects: &'a BTreeSet<i64>,
    /// The credential carries a restriction of its own — a key narrowed to a target.
    pub narrowed_by_credential: bool,
}

impl Reader<'_> {
    /// `RowVisibility.seesWholeProject`: everything; or the project granted as such; or every one of its
    /// repositories visible **and at least one** — "every one of none" would open an empty project to
    /// anybody. **A key narrowed to a repository is never a key to its project**, even its only one.
    /// Images play no part: a checklist speaks for the repositories.
    #[must_use]
    pub fn sees_whole_project(&self, project: i64, repositories: &[i64]) -> bool {
        if self.narrowed_by_credential {
            return false;
        }
        match self.visibility {
            Visibility::Everything => true,
            Visibility::Only(_) => {
                self.granted_projects.contains(&project)
                    || (!repositories.is_empty()
                        && repositories.iter().all(|id| {
                            self.visibility
                                .permits(ScanTarget::Repository(RepositoryId(*id)))
                        }))
            }
        }
    }
}

/// The figures read for the visible targets: open issues per target, languages per repository (one
/// missing is *unknown* — no completed scan, or no census).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Figures {
    pub open: HashMap<ScanTarget, OpenIssues>,
    pub languages: HashMap<i64, BTreeSet<Language>>,
}

impl Figures {
    fn open_over<'t>(&self, targets: impl Iterator<Item = &'t FiledTarget>) -> OpenIssues {
        targets
            .filter_map(|t| self.open.get(&t.target))
            .fold(OpenIssues::default(), |sum, open| sum.plus(*open))
    }
}

/// Every solution, project and target, by id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Estate {
    pub solutions: Vec<SolutionRow>,
    pub projects: Vec<ProjectRow>,
    pub targets: Vec<FiledTarget>,
}

fn by_name(a: &TargetRef, b: &TargetRef) -> std::cmp::Ordering {
    compare_case_insensitive(&a.name, &b.name).then(a.id.cmp(&b.id))
}

fn refs<'t>(targets: impl Iterator<Item = &'t FiledTarget>) -> Vec<TargetRef> {
    let mut refs: Vec<TargetRef> = targets
        .map(|t| TargetRef {
            id: t.target.id(),
            name: t.name.clone(),
        })
        .collect();
    refs.sort_by(by_name);
    refs
}

const fn is_repository(target: &FiledTarget) -> bool {
    matches!(target.target, ScanTarget::Repository(_))
}

/// One project's node over the targets of it this reader sees.
fn project_node(
    project: &ProjectRow,
    visible: &[&FiledTarget],
    filed: usize,
    checklists_visible: bool,
    figures: &Figures,
) -> ProjectNode {
    let repositories: Vec<&FiledTarget> = visible
        .iter()
        .copied()
        .filter(|t| is_repository(t))
        .collect();
    let containers: Vec<&FiledTarget> = visible
        .iter()
        .copied()
        .filter(|t| !is_repository(t))
        .collect();
    let mut union = BTreeSet::new();
    let mut unknown = Vec::new();
    for repository in &repositories {
        match figures.languages.get(&repository.target.id()) {
            Some(known) => union.extend(known.iter().copied()),
            None => unknown.push(repository.target.id()),
        }
    }
    unknown.sort_unstable();
    ProjectNode {
        id: project.id,
        solution_id: project.solution_id,
        name: project.name.clone(),
        description: project.description.clone(),
        created_at: project.created_at,
        partial: visible.len() < filed,
        checklists_visible,
        repository_count: repositories.len(),
        open_issues: figures.open_over(visible.iter().copied()),
        repositories: refs(repositories.iter().copied()),
        detected_languages: union.into_iter().collect(),
        languages_unknown_for: unknown,
        container_count: containers.len(),
        containers: refs(containers.iter().copied()),
    }
}

impl Estate {
    /// The targets this reader sees — what the figures are asked about, and nothing else.
    #[must_use]
    pub fn visible_targets(&self, reader: &Reader<'_>) -> BTreeSet<ScanTarget> {
        self.targets
            .iter()
            .map(|t| t.target)
            .filter(|t| reader.visibility.permits(*t))
            .collect()
    }

    /// The repositories whose languages the tree shows: visible and filed in a project — an unfiled one
    /// belongs to no project's union, and a hidden one's languages are its own.
    #[must_use]
    pub fn languages_asked(&self, reader: &Reader<'_>) -> Vec<i64> {
        self.targets
            .iter()
            .filter(|t| {
                is_repository(t) && t.project.is_some() && reader.visibility.permits(t.target)
            })
            .map(|t| t.target.id())
            .collect()
    }

    #[must_use]
    pub fn tree(&self, reader: &Reader<'_>, figures: &Figures) -> SolutionTree {
        let everything = matches!(reader.visibility, Visibility::Everything);
        let visible: Vec<&FiledTarget> = self
            .targets
            .iter()
            .filter(|t| reader.visibility.permits(t.target))
            .collect();
        let mut visible_by_project: HashMap<Option<i64>, Vec<&FiledTarget>> = HashMap::new();
        for target in &visible {
            visible_by_project
                .entry(target.project)
                .or_default()
                .push(target);
        }
        // Every filed target per project, visible or not: what `partial` is measured against; and every
        // filed repository, what the checklists' guard compares.
        let mut filed_by_project: HashMap<i64, usize> = HashMap::new();
        let mut repositories_by_project: HashMap<i64, Vec<i64>> = HashMap::new();
        for target in &self.targets {
            if let Some(project) = target.project {
                *filed_by_project.entry(project).or_default() += 1;
                if is_repository(target) {
                    repositories_by_project
                        .entry(project)
                        .or_default()
                        .push(target.target.id());
                }
            }
        }

        let mut nodes: Vec<ProjectNode> = self
            .projects
            .iter()
            .filter(|p| {
                everything
                    || reader.granted_projects.contains(&p.id)
                    || visible_by_project.contains_key(&Some(p.id))
            })
            .map(|p| {
                project_node(
                    p,
                    visible_by_project
                        .get(&Some(p.id))
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                    filed_by_project.get(&p.id).copied().unwrap_or_default(),
                    reader.sees_whole_project(
                        p.id,
                        repositories_by_project
                            .get(&p.id)
                            .map(Vec::as_slice)
                            .unwrap_or_default(),
                    ),
                    figures,
                )
            })
            .collect();
        // A stable sort, as `Stream.sorted` is: one name twice keeps the projects' order.
        nodes.sort_by(|a, b| compare_case_insensitive(&a.name, &b.name));
        let mut nodes_by_solution: HashMap<i64, Vec<ProjectNode>> = HashMap::new();
        for node in nodes {
            nodes_by_solution
                .entry(node.solution_id)
                .or_default()
                .push(node);
        }

        // Hidden targets per solution, over every project of it and not only the shown ones: a project
        // the reader cannot see at all still makes the solution partial.
        let solution_of: HashMap<i64, i64> = self
            .projects
            .iter()
            .map(|p| (p.id, p.solution_id))
            .collect();
        let mut filed_by_solution: HashMap<i64, usize> = HashMap::new();
        for (project, count) in &filed_by_project {
            if let Some(solution) = solution_of.get(project) {
                *filed_by_solution.entry(*solution).or_default() += count;
            }
        }

        let mut solutions: Vec<SolutionNode> = self
            .solutions
            .iter()
            .filter_map(|s| {
                let projects = match nodes_by_solution.remove(&s.id) {
                    Some(projects) => projects,
                    None if everything => Vec::new(),
                    None => return None,
                };
                let repositories: usize = projects.iter().map(|p| p.repository_count).sum();
                let containers: usize = projects.iter().map(|p| p.container_count).sum();
                Some(SolutionNode {
                    id: s.id,
                    name: s.name.clone(),
                    description: s.description.clone(),
                    created_at: s.created_at,
                    partial: repositories + containers
                        < filed_by_solution.get(&s.id).copied().unwrap_or_default(),
                    repository_count: repositories,
                    open_issues: projects
                        .iter()
                        .fold(OpenIssues::default(), |sum, p| sum.plus(p.open_issues)),
                    projects,
                    container_count: containers,
                })
            })
            .collect();
        solutions.sort_by(|a, b| compare_case_insensitive(&a.name, &b.name));

        let unfiled = visible_by_project.remove(&None).unwrap_or_default();
        let repositories: Vec<&FiledTarget> = unfiled
            .iter()
            .copied()
            .filter(|t| is_repository(t))
            .collect();
        let containers: Vec<&FiledTarget> = unfiled
            .iter()
            .copied()
            .filter(|t| !is_repository(t))
            .collect();
        SolutionTree {
            solutions,
            unfiled: Unfiled {
                repository_count: repositories.len(),
                open_issues: figures.open_over(unfiled.iter().copied()),
                repositories: refs(repositories.into_iter()),
                container_count: containers.len(),
                containers: refs(containers.into_iter()),
            },
        }
    }
}

/// One project as its node in the tree describes it, over the scope [`VisibleScope::require`] admitted —
/// the same rule and the same figures, computed over the project's targets only.
///
/// `filed`: every target filed in the project now, visible or not.
#[must_use]
pub fn project_detail(
    project: &ProjectRow,
    solution_name: Option<String>,
    filed: &[FiledTarget],
    scope: &VisibleScope,
    reader: &Reader<'_>,
    figures: &Figures,
) -> ProjectDetail {
    let visible: Vec<&FiledTarget> = filed
        .iter()
        .filter(|t| scope.targets.contains(&t.target))
        .collect();
    let repositories: Vec<i64> = filed
        .iter()
        .filter(|t| is_repository(t))
        .map(|t| t.target.id())
        .collect();
    let node = project_node(
        project,
        &visible,
        filed.len(),
        reader.sees_whole_project(project.id, &repositories),
        figures,
    );
    ProjectDetail::of(
        node,
        SolutionRef {
            id: project.solution_id,
            name: solution_name,
        },
    )
}

// ---- a project's components ---------------------------------------------------------------------

/// A target as a merged component names its carriers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ComponentTarget {
    /// `repository` or `container`.
    pub kind: TargetKind,
    pub id: i64,
    pub name: String,
}

wire_enum! {
    /// `ConsolidatedInventoryService.InventoryState`'s wire names.
    pub enum InventoryWire {
        Listed => "listed",
        Empty => "empty",
        Absent => "absent",
        NeverScanned => "never_scanned",
    }
}

impl From<InventoryState> for InventoryWire {
    fn from(state: InventoryState) -> Self {
        match state {
            InventoryState::Listed => Self::Listed,
            InventoryState::Empty => Self::Empty,
            InventoryState::Absent => Self::Absent,
            InventoryState::NeverScanned => Self::NeverScanned,
        }
    }
}

/// One visible target of the project and what the merge read of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetInventoryView {
    pub kind: TargetKind,
    pub id: i64,
    pub name: String,
    /// Its newest completed scan, `null` when it has none.
    pub scan_id: Option<i64>,
    /// When that scan was queued.
    pub scanned_at: Option<Instant>,
    pub inventory: InventoryWire,
    /// The components that scan listed, before the merge.
    pub component_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MergedComponentView {
    pub name: String,
    pub version: Option<String>,
    pub purl: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub targets: Vec<ComponentTarget>,
    /// `build` then `scanner`: who listed it across those targets.
    pub sources: Vec<String>,
}

/// `GET /api/v1/projects/{id}/components` — Java's `ConsolidatedInventory` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectComponents {
    /// `project`: a solution's is not offered.
    pub kind: String,
    pub id: i64,
    pub name: String,
    pub partial: bool,
    /// Every visible target's inventory is known; the components then speak for all of them.
    pub complete: bool,
    pub targets: Vec<TargetInventoryView>,
    pub components: Vec<MergedComponentView>,
}

impl ProjectComponents {
    /// `names`: the targets' names; one missing is `TargetNaming.DELETED`'s.
    #[must_use]
    pub fn of(
        scope: &VisibleScope,
        inventory: &ConsolidatedInventory,
        names: &HashMap<ScanTarget, String>,
    ) -> Self {
        let carrier = |target: ScanTarget| ComponentTarget {
            kind: target.kind(),
            id: target.id(),
            name: names
                .get(&target)
                .cloned()
                .unwrap_or_else(|| crate::solutions::DELETED.to_owned()),
        };
        Self {
            kind: "project".to_owned(),
            id: scope.id,
            name: scope.name.clone(),
            partial: scope.partial,
            complete: inventory.complete(),
            targets: inventory
                .targets
                .iter()
                .map(|read| {
                    let named = carrier(read.target);
                    TargetInventoryView {
                        kind: named.kind,
                        id: named.id,
                        name: named.name,
                        scan_id: read.scan.map(|scan| scan.scan_id),
                        scanned_at: read.scan.map(|scan| scan.created_at),
                        inventory: read.state.into(),
                        component_count: read.component_count,
                    }
                })
                .collect(),
            components: inventory
                .components
                .iter()
                .map(|merged| MergedComponentView {
                    name: merged.name.clone(),
                    version: merged.version.clone(),
                    purl: merged.purl.clone(),
                    kind: merged.kind.clone(),
                    targets: merged.targets.iter().copied().map(carrier).collect(),
                    sources: merged.sources().into_iter().map(str::to_owned).collect(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests;
