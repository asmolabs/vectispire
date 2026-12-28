//! The wire side of the domain's `solution_tree`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::solution_tree`.

use crate::issue::Severity;
use crate::rules::Language;
use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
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
    pub fn of(node: ProjectNode, solution: SolutionRef) -> Self {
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
