//! A list narrowed to the targets a caller sees, in the statement — never filtered after the read,
//! which would page the estate and hand a restricted reader what is left of each page.
//!
//! **The identifiers are written into the statement as integer literals**, as Java's
//! `IssueSpecifications.literalIn` writes them: a visibility is sized by the estate, and both drivers
//! refuse a statement past 65,535 bound parameters. Nothing but an `i64` is ever written this way —
//! its decimal form cannot carry anything else, which is why an integer is a [`crate::Fragment`] and a
//! column's name must be a `&'static str` — and every value a caller sends is still bound.

use crate::{SqlText, text};
use std::collections::BTreeSet;
use vectispire_domain::target::ScanTarget;

const fn repository(target: &ScanTarget) -> Option<i64> {
    match target {
        ScanTarget::Repository(id) => Some(id.0),
        ScanTarget::Container(_) => None,
    }
}

const fn container(target: &ScanTarget) -> Option<i64> {
    match target {
        ScanTarget::Container(id) => Some(id.0),
        ScanTarget::Repository(_) => None,
    }
}

fn list(targets: &BTreeSet<ScanTarget>, of: fn(&ScanTarget) -> Option<i64>) -> SqlText {
    SqlText::joined(targets.iter().filter_map(of), ", ")
}

/// The alternatives, any of them: nothing matches nothing (`1 = 0`), never everything.
fn any_of(either: Vec<SqlText>) -> SqlText {
    if either.is_empty() {
        SqlText::from("1 = 0")
    } else {
        text!("({})", SqlText::joined(either, " or "))
    }
}

/// A predicate true of a row whose target is one of `targets`: matched by its repository column, or —
/// naming none — by its image column, as every per-target table reads its pair of columns. An empty
/// set matches nothing (`1 = 0`), never everything: `in ()` is a syntax error on one engine and the
/// whole estate on others.
#[must_use]
pub(crate) fn targets_in(
    repository_column: &'static str,
    container_column: &'static str,
    targets: &BTreeSet<ScanTarget>,
) -> SqlText {
    let repositories = list(targets, repository);
    let containers = list(targets, container);
    let mut either = Vec::with_capacity(2);
    if !repositories.is_empty() {
        either.push(text!(
            "{repository_column} in ({repositories})",
            repository_column,
            repositories
        ));
    }
    if !containers.is_empty() {
        either.push(text!(
            "({repository_column} is null and {container_column} in ({containers}))",
            repository_column,
            container_column,
            containers
        ));
    }
    any_of(either)
}

/// The predicate for a table of repositories itself (`t_repository`): its id among the repositories of
/// `targets`. An image grants no repository; an empty set matches nothing.
#[must_use]
pub(crate) fn repositories_in(id_column: &'static str, targets: &BTreeSet<ScanTarget>) -> SqlText {
    ids_in(id_column, &list(targets, repository))
}

/// The same for a table of images itself (`t_container`): a repository grants no image.
#[must_use]
pub(crate) fn containers_in(id_column: &'static str, targets: &BTreeSet<ScanTarget>) -> SqlText {
    ids_in(id_column, &list(targets, container))
}

/// `id_column` among the ids in `list`; an empty list matches nothing.
pub(crate) fn ids_in(id_column: &'static str, list: &SqlText) -> SqlText {
    if list.is_empty() {
        SqlText::from("1 = 0")
    } else {
        text!("{id_column} in ({list})", id_column, list)
    }
}

/// The same predicate for a table naming its target by kind and identifier (`target_kind`, `target_id`) —
/// each kind by its own value, since a repository and an image may carry the same number. Empty matches
/// nothing.
#[must_use]
pub(crate) fn kind_and_id_in(
    kind_column: &'static str,
    id_column: &'static str,
    targets: &BTreeSet<ScanTarget>,
) -> SqlText {
    let repositories = list(targets, repository);
    let containers = list(targets, container);
    let mut either = Vec::with_capacity(2);
    if !repositories.is_empty() {
        either.push(text!(
            "({kind_column} = 'repository' and {id_column} in ({repositories}))",
            kind_column,
            id_column,
            repositories
        ));
    }
    if !containers.is_empty() {
        either.push(text!(
            "({kind_column} = 'container' and {id_column} in ({containers}))",
            kind_column,
            id_column,
            containers
        ));
    }
    any_of(either)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};

    #[test]
    fn nothing_matches_nothing_and_an_image_needs_no_repository() {
        assert_eq!(
            targets_in("repo_id", "container_id", &BTreeSet::new()),
            "1 = 0"
        );
        let targets = BTreeSet::from([
            ScanTarget::Repository(RepositoryId(2)),
            ScanTarget::Repository(RepositoryId(1)),
            ScanTarget::Container(ContainerId(9)),
        ]);
        assert_eq!(
            targets_in("s.repo_id", "s.container_id", &targets),
            "(s.repo_id in (1, 2) or (s.repo_id is null and s.container_id in (9)))"
        );
        assert_eq!(kind_and_id_in("k", "i", &BTreeSet::new()), "1 = 0");
        assert_eq!(repositories_in("r.id", &BTreeSet::new()), "1 = 0");
        assert_eq!(repositories_in("r.id", &targets), "r.id in (1, 2)");
        assert_eq!(
            repositories_in(
                "r.id",
                &BTreeSet::from([ScanTarget::Container(ContainerId(9))])
            ),
            "1 = 0"
        );
        assert_eq!(containers_in("c.id", &targets), "c.id in (9)");
        assert_eq!(
            containers_in(
                "c.id",
                &BTreeSet::from([ScanTarget::Repository(RepositoryId(1))])
            ),
            "1 = 0"
        );
        assert_eq!(
            kind_and_id_in("k", "i", &targets),
            "((k = 'repository' and i in (1, 2)) or (k = 'container' and i in (9)))"
        );
    }
}
