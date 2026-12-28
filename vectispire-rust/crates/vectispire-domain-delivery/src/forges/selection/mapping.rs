//! Solution/project placement proposal and import mapping rules.

use super::super::ForgeKind;
use super::super::FormRefusal;
use super::super::discovery::{FORGE_ID_LENGTH, PATH_LENGTH};
use super::{refused, without_slashes};
use std::collections::HashSet;
use vectispire_contracts::forges::selection::MappingRule;
use vectispire_kernel::text::java_trim;

/// `t_solution.name` and `t_project.name`.
pub const PLACE_NAME_LENGTH: usize = 100;
const MAX_RULES: usize = 5_000;

/// Where one repository goes: both `None` for no project, both set otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Placement {
    pub solution: Option<String>,
    pub project: Option<String>,
}

impl Placement {
    #[must_use]
    pub const fn filed(&self) -> bool {
        self.project.is_some()
    }

    /// The proposal for a repository, before any rule (answer 3): GitLab's top-level group is the solution
    /// and the parent group below it the project; GitHub's organisation is the solution and each repository
    /// its own project; a personal namespace neither.
    #[must_use]
    pub fn proposed(kind: ForgeKind, namespace_path: &str, name: &str, personal: bool) -> Self {
        let namespace = without_slashes(namespace_path);
        if personal || namespace.is_empty() {
            return Self::default();
        }
        match kind {
            ForgeKind::Gitlab => match namespace.split_once('/') {
                None => Self {
                    solution: Some(namespace.clone()),
                    project: Some(namespace),
                },
                Some((top, rest)) => Self {
                    solution: Some(top.to_owned()),
                    project: Some(rest.to_owned()),
                },
            },
            ForgeKind::Github => Self {
                solution: Some(namespace),
                project: Some(name.to_owned()),
            },
        }
    }
}

/// The rules, validated: each names a namespace or a repository, changes something, and is the only one
/// for what it names. The most specific word on each field wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportMapping(Vec<MappingRule>);

fn place_name(raw: &str, what: &str) -> Result<String, FormRefusal> {
    let name = java_trim(raw);
    if name.is_empty() {
        return refused(format!("{what} is required."));
    }
    if name.encode_utf16().count() > PLACE_NAME_LENGTH {
        return refused(format!(
            "{what} is longer than {PLACE_NAME_LENGTH} characters."
        ));
    }
    Ok(name.to_owned())
}

impl ImportMapping {
    /// # Errors
    /// [`FormRefusal`] in Java's words.
    pub fn of(raw: Option<&[MappingRule]>) -> Result<Self, FormRefusal> {
        let Some(raw) = raw.filter(|r| !r.is_empty()) else {
            return Ok(Self::default());
        };
        if raw.len() > MAX_RULES {
            return refused(format!("At most {MAX_RULES} mapping rules per import."));
        }
        let mut rules = Vec::new();
        let mut named = HashSet::new();
        for rule in raw {
            let namespace = rule
                .namespace_path
                .as_deref()
                .map(java_trim)
                .filter(|n| !n.is_empty());
            let forge_id = rule
                .forge_id
                .as_deref()
                .map(java_trim)
                .filter(|n| !n.is_empty());
            let (namespace, forge_id) = match (namespace, forge_id) {
                (Some(namespace), None) => {
                    let namespace = without_slashes(namespace);
                    if namespace.encode_utf16().count() > PATH_LENGTH {
                        return refused(format!(
                            "A mapping rule's namespacePath is longer than {PATH_LENGTH} characters."
                        ));
                    }
                    (Some(namespace), None)
                }
                (None, Some(forge_id)) => {
                    if forge_id.encode_utf16().count() > FORGE_ID_LENGTH {
                        return refused(format!(
                            "A mapping rule's forgeId is longer than {FORGE_ID_LENGTH} characters."
                        ));
                    }
                    (None, Some(forge_id.to_owned()))
                }
                _ => {
                    return refused(
                        "A mapping rule names a namespacePath or a forgeId, not both and not neither.",
                    );
                }
            };
            let no_project = rule.no_project == Some(true);
            let solution = rule
                .solution
                .as_deref()
                .map(|s| place_name(s, "A solution name"))
                .transpose()?;
            let project = rule
                .project
                .as_deref()
                .map(|p| place_name(p, "A project name"))
                .transpose()?;
            let what = namespace.as_ref().map_or_else(
                || format!("repository {}", forge_id.as_deref().unwrap_or_default()),
                |n| format!("namespace {n}"),
            );
            if no_project && (solution.is_some() || project.is_some()) {
                return refused(format!(
                    "The rule for {what} files into no project and names one: choose."
                ));
            }
            if !no_project && solution.is_none() && project.is_none() {
                return refused(format!(
                    "The rule for {what} changes nothing: name a solution, a project, or no project."
                ));
            }
            let key = namespace.as_ref().map_or_else(
                || format!("r:{}", forge_id.as_deref().unwrap_or_default()),
                |n| format!("n:{}", n.to_lowercase()),
            );
            if !named.insert(key) {
                return refused(format!("Two mapping rules name {what}."));
            }
            rules.push(MappingRule {
                namespace_path: namespace,
                forge_id,
                solution,
                project,
                no_project: Some(no_project),
            });
        }
        Ok(Self(rules))
    }

    /// Where the repository goes once the rules are applied, from the shallowest namespace to the deepest
    /// and then the repository's own; or why it cannot be filed so.
    #[must_use]
    pub fn place(
        &self,
        kind: ForgeKind,
        forge_id: &str,
        namespace_path: &str,
        name: &str,
        personal: bool,
    ) -> (Placement, Option<String>) {
        let mut placed = Placement::proposed(kind, namespace_path, name, personal);
        let namespace = without_slashes(namespace_path).to_lowercase();
        let mut covering: Vec<&MappingRule> = self
            .0
            .iter()
            .filter(|rule| {
                rule.namespace_path.as_deref().is_some_and(|ns| {
                    let ns = ns.to_lowercase();
                    namespace == ns || namespace.starts_with(&format!("{ns}/"))
                })
            })
            .collect();
        covering.sort_by_key(|rule| {
            rule.namespace_path
                .as_deref()
                .map_or(0, |ns| ns.encode_utf16().count())
        });
        let own = self
            .0
            .iter()
            .find(|rule| rule.forge_id.as_deref() == Some(forge_id));
        for rule in covering.into_iter().chain(own) {
            placed = if rule.no_project == Some(true) {
                Placement::default()
            } else {
                Placement {
                    solution: rule.solution.clone().or(placed.solution),
                    project: rule.project.clone().or(placed.project),
                }
            };
        }
        let refusal = match (&placed.solution, &placed.project) {
            (None, Some(project)) => Some(format!(
                "A project belongs to a solution: name the solution of project \"{project}\"."
            )),
            (Some(solution), None) => Some(format!(
                "A repository is filed into a project of solution \"{solution}\": name the project, or choose no project."
            )),
            (Some(solution), Some(project)) => {
                if solution.encode_utf16().count() > PLACE_NAME_LENGTH {
                    Some(format!(
                        "The solution name is longer than {PLACE_NAME_LENGTH} characters."
                    ))
                } else if project.encode_utf16().count() > PLACE_NAME_LENGTH {
                    Some(format!(
                        "The project name is longer than {PLACE_NAME_LENGTH} characters."
                    ))
                } else {
                    None
                }
            }
            (None, None) => None,
        };
        (placed, refusal)
    }
}
