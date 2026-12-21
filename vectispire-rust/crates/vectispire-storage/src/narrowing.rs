//! A list narrowed to the targets a caller sees, in the statement — never filtered after the read,
//! which would page the estate and hand a restricted reader what is left of each page.
//!
//! **The identifiers are written into the statement as integer literals**, as Java's
//! `IssueSpecifications.literalIn` writes them: a visibility is sized by the estate, and both drivers
//! refuse a statement past 65,535 bound parameters. Nothing but an `i64` is ever written this way —
//! its decimal form cannot carry anything else — and every value a caller sends is still bound.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use vectispire_domain::target::ScanTarget;

/// A predicate true of a row whose target is one of `targets`: matched by its repository column, or —
/// naming none — by its image column, as every per-target table reads its pair of columns. An empty
/// set matches nothing (`1 = 0`), never everything: `in ()` is a syntax error on one engine and the
/// whole estate on others.
#[must_use]
pub(crate) fn targets_in(
    repository_column: &str,
    container_column: &str,
    targets: &BTreeSet<ScanTarget>,
) -> String {
    let list = |ids: &mut dyn Iterator<Item = i64>| {
        let mut out = String::new();
        for (index, id) in ids.enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{id}");
        }
        out
    };
    let repositories = list(&mut targets.iter().filter_map(|t| match t {
        ScanTarget::Repository(id) => Some(id.0),
        ScanTarget::Container(_) => None,
    }));
    let containers = list(&mut targets.iter().filter_map(|t| match t {
        ScanTarget::Container(id) => Some(id.0),
        ScanTarget::Repository(_) => None,
    }));
    let mut either = Vec::with_capacity(2);
    if !repositories.is_empty() {
        either.push(format!("{repository_column} in ({repositories})"));
    }
    if !containers.is_empty() {
        either.push(format!(
            "({repository_column} is null and {container_column} in ({containers}))"
        ));
    }
    if either.is_empty() {
        "1 = 0".to_owned()
    } else {
        format!("({})", either.join(" or "))
    }
}

/// The predicate for a table of repositories itself (`t_repository`): its id among the repositories of
/// `targets`. An image grants no repository; an empty set matches nothing.
#[must_use]
pub(crate) fn repositories_in(id_column: &str, targets: &BTreeSet<ScanTarget>) -> String {
    ids_in(
        id_column,
        targets.iter().filter_map(|t| match t {
            ScanTarget::Repository(id) => Some(id.0),
            ScanTarget::Container(_) => None,
        }),
    )
}

/// The same for a table of images itself (`t_container`): a repository grants no image.
#[must_use]
pub(crate) fn containers_in(id_column: &str, targets: &BTreeSet<ScanTarget>) -> String {
    ids_in(
        id_column,
        targets.iter().filter_map(|t| match t {
            ScanTarget::Container(id) => Some(id.0),
            ScanTarget::Repository(_) => None,
        }),
    )
}

/// `id_column` among `ids`, written as literals; an empty list matches nothing.
#[must_use]
pub(crate) fn ids_in(id_column: &str, ids: impl Iterator<Item = i64>) -> String {
    let mut list = String::new();
    for (index, id) in ids.enumerate() {
        if index > 0 {
            list.push_str(", ");
        }
        let _ = write!(list, "{id}");
    }
    if list.is_empty() {
        "1 = 0".to_owned()
    } else {
        format!("{id_column} in ({list})")
    }
}

/// The same predicate for a table naming its target by kind and identifier (`target_kind`, `target_id`) —
/// each kind by its own value, since a repository and an image may carry the same number. Empty matches
/// nothing.
#[must_use]
pub(crate) fn kind_and_id_in(
    kind_column: &str,
    id_column: &str,
    targets: &BTreeSet<ScanTarget>,
) -> String {
    let ids = |of: fn(&ScanTarget) -> Option<i64>| {
        let mut out = String::new();
        for (index, id) in targets.iter().filter_map(of).enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{id}");
        }
        out
    };
    let repositories = ids(|t| match t {
        ScanTarget::Repository(id) => Some(id.0),
        ScanTarget::Container(_) => None,
    });
    let containers = ids(|t| match t {
        ScanTarget::Container(id) => Some(id.0),
        ScanTarget::Repository(_) => None,
    });
    let mut either = Vec::with_capacity(2);
    if !repositories.is_empty() {
        either.push(format!(
            "({kind_column} = 'repository' and {id_column} in ({repositories}))"
        ));
    }
    if !containers.is_empty() {
        either.push(format!(
            "({kind_column} = 'container' and {id_column} in ({containers}))"
        ));
    }
    if either.is_empty() {
        "1 = 0".to_owned()
    } else {
        format!("({})", either.join(" or "))
    }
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
