//! Solutions and the projects they hold — the writes' rules (Java's `SolutionAdministrationService`,
//! decision 0023): the forms parsed, the views a write answers, its refusals and the audit sentences.
//! The tree a reader is shown is [`crate::solution_tree`]'s.
//!
//! **One set of rules for both levels**: a solution is deleted only when it holds no project, a project's
//! name is unique within its solution, a solution's among solutions — each case aside — and a project
//! moves with everything that names it, since nothing names a solution but `t_project.solution_id`.

use crate::visibility::Visibility;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;

/// The width of `t_solution.name` and `t_project.name`.
pub const NAME_LENGTH: usize = 100;
/// The width of both `description` columns.
pub const DESCRIPTION_LENGTH: usize = 255;

/// The level of the tree a name is given at — which the refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Solution,
    Project,
}

impl Level {
    const fn label(self) -> &'static str {
        match self {
            Self::Solution => "A solution name",
            Self::Project => "A project name",
        }
    }
}

/// A form refused before anything is read — Java's `BoundedText` sentences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeInputError {
    #[error("{} is required.", .0.label())]
    NameRequired(Level),
    #[error("{} is longer than {NAME_LENGTH} characters.", .0.label())]
    NameTooLong(Level),
    #[error("The description is longer than {DESCRIPTION_LENGTH} characters.")]
    DescriptionTooLong,
}

/// Counted as Java counts `String.length()`: UTF-16 units, which is the conservative side of a
/// `varchar(n)` measured in characters.
fn fits(value: &str, max: usize) -> bool {
    value.encode_utf16().count() <= max
}

/// A solution's or a project's name: trimmed as `String.trim` trims — it is stored —, present, and within
/// its column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeName(String);

impl NodeName {
    pub fn parse(raw: Option<&str>, level: Level) -> Result<Self, NodeInputError> {
        let trimmed = java_trim(raw.unwrap_or_default());
        if trimmed.is_empty() {
            return Err(NodeInputError::NameRequired(level));
        }
        if !fits(trimmed, NAME_LENGTH) {
            return Err(NodeInputError::NameTooLong(level));
        }
        Ok(Self(trimmed.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A description as stored: trimmed, `None` when blank — an empty description and none read alike to
/// everyone, and storing both would make them compare differently.
fn description(raw: &str) -> Result<Option<String>, NodeInputError> {
    let trimmed = java_trim(raw);
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !fits(trimmed, DESCRIPTION_LENGTH) {
        return Err(NodeInputError::DescriptionTooLong);
    }
    Ok(Some(trimmed.to_owned()))
}

/// A solution or a project, created or changed: a name and a description, either absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NodeRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// A project changed: renamed, described, moved to another solution — any of the three absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectChangeRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub solution_id: Option<i64>,
}

/// A node to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewNode {
    pub name: NodeName,
    pub description: Option<String>,
}

impl NewNode {
    pub fn parse(request: &NodeRequest, level: Level) -> Result<Self, NodeInputError> {
        Ok(Self {
            name: NodeName::parse(request.name.as_deref(), level)?,
            description: request
                .description
                .as_deref()
                .map(description)
                .transpose()?
                .flatten(),
        })
    }
}

/// What a change does to the description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptionChange {
    /// Not sent: left as it is.
    Keep,
    /// Sent: set, or cleared by a blank one.
    Set(Option<String>),
}

/// A node changed: an absent name is left as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeChange {
    pub name: Option<NodeName>,
    pub description: DescriptionChange,
}

impl NodeChange {
    fn parse(
        name: Option<&str>,
        described: Option<&str>,
        level: Level,
    ) -> Result<Self, NodeInputError> {
        Ok(Self {
            name: name.map(|n| NodeName::parse(Some(n), level)).transpose()?,
            description: match described {
                None => DescriptionChange::Keep,
                Some(raw) => DescriptionChange::Set(description(raw)?),
            },
        })
    }

    pub fn of_solution(request: &NodeRequest) -> Result<Self, NodeInputError> {
        Self::parse(
            request.name.as_deref(),
            request.description.as_deref(),
            Level::Solution,
        )
    }
}

/// A project's change: the node's, and the solution it should end up in — `None` to leave it where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectChange {
    pub node: NodeChange,
    pub solution: Option<i64>,
}

impl TryFrom<&ProjectChangeRequest> for ProjectChange {
    type Error = NodeInputError;

    fn try_from(request: &ProjectChangeRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            node: NodeChange::parse(
                request.name.as_deref(),
                request.description.as_deref(),
                Level::Project,
            )?,
            solution: request.solution_id,
        })
    }
}

/// A solution as the writes answer it: its own columns, nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SolutionView {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
}

/// A project as the writes answer it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectView {
    pub id: i64,
    pub solution_id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
}

/// A write the tree's state refuses — absent (404), a name held (409), a solution not empty (409).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TreeRefusal {
    /// Absent and hidden in the same words.
    #[error("Solution not found.")]
    SolutionNotFound,
    #[error("Project not found.")]
    ProjectNotFound,
    #[error("A solution named \"{0}\" already exists.")]
    SolutionNameTaken(String),
    #[error("This solution already holds a project named \"{0}\".")]
    ProjectNameTaken(String),
    /// A move into a solution that already holds the name the project would carry there.
    #[error(
        "The solution {solution} already holds a project named \"{name}\". Rename one of the two before moving."
    )]
    ProjectNameTakenThere { solution: String, name: String },
    /// Deleting it would orphan its projects: they are moved or deleted first, one audited gesture each.
    #[error(
        "The solution {name} still holds {count} project(s). Move them to another solution or delete them first."
    )]
    SolutionNotEmpty { name: String, count: i64 },
}

impl TreeRefusal {
    /// A move rearranges the tree every reader is shown, so it is asked only of one who sees the whole
    /// estate; anyone narrower hears what an absent solution gets, so the refusal confirms nothing.
    pub fn require_whole_estate(visibility: &Visibility) -> Result<(), Self> {
        match visibility {
            Visibility::Everything => Ok(()),
            Visibility::Only(_) => Err(Self::SolutionNotFound),
        }
    }
}

/// `TargetNaming.DELETED`: a solution that can no longer be read is named so.
pub const DELETED: &str = "deleted target";

/// What a solution's change did, for its audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolutionUpdate {
    pub view: SolutionView,
    pub previous_name: String,
}

impl SolutionUpdate {
    /// `Solution Old updated → New`, or `Solution Old updated` when the name stayed.
    #[must_use]
    pub fn audit_description(&self) -> String {
        renamed("Solution", &self.previous_name, &self.view.name)
    }
}

fn renamed(level: &str, previous: &str, now: &str) -> String {
    if previous == now {
        format!("{level} {previous} updated")
    } else {
        format!("{level} {previous} updated → {now}")
    }
}

/// What a project's change did, for its audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectUpdate {
    pub view: ProjectView,
    pub previous_name: String,
    /// The solution it left and the one it is in now, named — `None` when it did not move.
    pub moved: Option<(String, String)>,
}

impl ProjectUpdate {
    #[must_use]
    pub fn audit_description(&self) -> String {
        let change = renamed("Project", &self.previous_name, &self.view.name);
        match &self.moved {
            None => change,
            Some((from, to)) => format!(
                "{change}; moved from solution {from} to {to} (its repositories, images, grants and checklists follow it)"
            ),
        }
    }
}

/// What a project's deletion did: its targets returned to no project, its grants revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectDeletion {
    pub name: String,
    pub repositories: u64,
    pub images: u64,
    pub grants: u64,
}

impl ProjectDeletion {
    #[must_use]
    pub fn audit_description(&self) -> String {
        format!(
            "Project deleted: {} ({} repository(ies) and {} image(s) returned to no project, {} grant(s) revoked)",
            self.name, self.repositories, self.images, self.grants
        )
    }

    /// A grant revoked is an access change, which the SOC hears of.
    #[must_use]
    pub const fn revoked_access(&self) -> bool {
        self.grants > 0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::target::ScanTarget;
    use vectispire_kernel::ids::RepositoryId;

    #[test]
    fn a_name_is_trimmed_as_java_trims_and_bounded_in_utf16_units() {
        assert_eq!(
            NodeName::parse(Some("  Payments \u{1f}"), Level::Solution)
                .unwrap()
                .as_str(),
            "Payments"
        );
        // `String.trim` keeps a no-break space: it is not at or below U+0020.
        assert_eq!(
            NodeName::parse(Some("\u{a0}P\u{a0}"), Level::Project)
                .unwrap()
                .as_str(),
            "\u{a0}P\u{a0}"
        );
        assert_eq!(
            NodeName::parse(Some("  "), Level::Solution)
                .unwrap_err()
                .to_string(),
            "A solution name is required."
        );
        assert_eq!(
            NodeName::parse(None, Level::Project)
                .unwrap_err()
                .to_string(),
            "A project name is required."
        );
        assert!(NodeName::parse(Some(&"s".repeat(100)), Level::Solution).is_ok());
        assert_eq!(
            NodeName::parse(Some(&"s".repeat(101)), Level::Solution)
                .unwrap_err()
                .to_string(),
            "A solution name is longer than 100 characters."
        );
        // Fifty emoji are a hundred UTF-16 units; fifty-one are refused, as `String.length()` counts.
        assert!(NodeName::parse(Some(&"😀".repeat(50)), Level::Project).is_ok());
        assert!(NodeName::parse(Some(&"😀".repeat(51)), Level::Project).is_err());
    }

    #[test]
    fn an_absent_field_is_kept_and_a_blank_description_clears() {
        let kept = NodeChange::of_solution(&NodeRequest::default()).unwrap();
        assert_eq!(kept.name, None);
        assert_eq!(kept.description, DescriptionChange::Keep);
        let cleared = NodeChange::of_solution(&NodeRequest {
            name: None,
            description: Some("  ".into()),
        })
        .unwrap();
        assert_eq!(cleared.description, DescriptionChange::Set(None));
        assert_eq!(
            ProjectChange::try_from(&ProjectChangeRequest {
                description: Some("d".repeat(256)),
                ..Default::default()
            })
            .unwrap_err()
            .to_string(),
            "The description is longer than 255 characters."
        );
        assert_eq!(
            NewNode::parse(
                &NodeRequest {
                    name: Some("P".into()),
                    description: Some(String::new())
                },
                Level::Project
            )
            .unwrap()
            .description,
            None
        );
    }

    #[test]
    fn only_a_reader_of_the_whole_estate_may_move_a_project() {
        assert_eq!(
            TreeRefusal::require_whole_estate(&Visibility::Everything),
            Ok(())
        );
        let narrow = Visibility::only([ScanTarget::Repository(RepositoryId(1))]);
        assert_eq!(
            TreeRefusal::require_whole_estate(&narrow)
                .unwrap_err()
                .to_string(),
            "Solution not found."
        );
    }

    #[test]
    fn the_audit_sentences_are_javas() {
        let view = ProjectView {
            id: 1,
            solution_id: 2,
            name: "New".into(),
            description: None,
            created_at: Instant::EPOCH,
        };
        assert_eq!(
            ProjectUpdate {
                view: view.clone(),
                previous_name: "Old".into(),
                moved: Some(("A".into(), "B".into())),
            }
            .audit_description(),
            "Project Old updated → New; moved from solution A to B (its repositories, images, grants and checklists follow it)"
        );
        assert_eq!(
            ProjectUpdate {
                view,
                previous_name: "New".into(),
                moved: None,
            }
            .audit_description(),
            "Project New updated"
        );
        assert_eq!(
            ProjectDeletion {
                name: "Doomed".into(),
                repositories: 1,
                images: 0,
                grants: 1
            }
            .audit_description(),
            "Project deleted: Doomed (1 repository(ies) and 0 image(s) returned to no project, 1 grant(s) revoked)"
        );
    }
}
