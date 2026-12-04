//! What a target is called beside a row that names it by id — Java's `TargetNaming.Names`.

use std::collections::HashMap;

/// The name of a target that is gone: a row keeps its id after its target was deleted.
pub const DELETED: &str = "deleted target";

/// Display names by id: a repository's `RepositoryUrl.displayName`, an image's `image:tag`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetNames {
    pub repositories: HashMap<i64, String>,
    pub containers: HashMap<i64, String>,
}

impl TargetNames {
    /// The repository's name when the row names one, the image's otherwise, [`DELETED`] for a target
    /// that is gone and for a row naming neither. Never empty: a row always reads as *something*.
    #[must_use]
    pub fn of(&self, repository: Option<i64>, container: Option<i64>) -> String {
        let found = match (repository, container) {
            (Some(id), _) => self.repositories.get(&id),
            (None, Some(id)) => self.containers.get(&id),
            (None, None) => None,
        };
        found.map_or_else(|| DELETED.to_owned(), Clone::clone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_repository_wins_and_a_gone_target_is_named_so() {
        let names = TargetNames {
            repositories: HashMap::from([(1, "org/app".to_owned())]),
            containers: HashMap::from([(1, "app:1".to_owned())]),
        };
        assert_eq!(names.of(Some(1), Some(1)), "org/app");
        assert_eq!(names.of(None, Some(1)), "app:1");
        assert_eq!(names.of(Some(2), None), DELETED);
        assert_eq!(names.of(None, None), DELETED);
    }
}
