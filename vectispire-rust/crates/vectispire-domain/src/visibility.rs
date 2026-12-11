//! Which targets a caller may see — Java's `Visibility`.
//!
//! **A role marker is not authorization.** Being signed in says nothing about whose estate a
//! response describes. Every route naming a target resolves a `Visibility` and either passes it to
//! the query or refuses through [`Visibility::require`], which answers *not found*: a refusal has
//! to be indistinguishable from an absence, or it confirms the thing exists.

use crate::target::ScanTarget;
use std::collections::BTreeSet;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// `target_visibility`: what a non-administrator sees — Java's `VisibilityMode`.
    pub enum VisibilityMode {
        /// Every signed-in account sees every target.
        Everyone => "everyone",
        /// An account sees the targets granted to it, and nothing without a grant.
        Assigned => "assigned",
    }
}

impl VisibilityMode {
    /// `VisibilityMode.of`: trimmed and case-folded, and **anything but `everyone`** — a typo, an empty value
    /// — partitions: an unreadable setting never opens the estate.
    #[must_use]
    pub fn of(setting: &str) -> Self {
        match Self::from_wire(&vectispire_kernel::text::java_trim(setting).to_lowercase()) {
            Some(Self::Everyone) => Self::Everyone,
            Some(Self::Assigned) | None => Self::Assigned,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Visibility {
    Everything,
    Only(BTreeSet<ScanTarget>),
}

/// The target is not visible — which the caller is told as "not found".
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not found")]
pub struct NotVisible;

impl Visibility {
    #[must_use]
    pub fn only(targets: impl IntoIterator<Item = ScanTarget>) -> Self {
        Self::Only(targets.into_iter().collect())
    }

    #[must_use]
    pub fn nothing() -> Self {
        Self::Only(BTreeSet::new())
    }

    #[must_use]
    pub fn permits(&self, target: ScanTarget) -> bool {
        match self {
            Self::Everything => true,
            Self::Only(targets) => targets.contains(&target),
        }
    }

    /// A row's target, which a broken row may not name: such a row is seen by an unrestricted reader
    /// only — never handed to a restricted one because its columns say nothing.
    #[must_use]
    pub fn permits_row(&self, target: Option<ScanTarget>) -> bool {
        match target {
            Some(target) => self.permits(target),
            None => matches!(self, Self::Everything),
        }
    }

    /// `Ok` when visible, [`NotVisible`] otherwise — the one refusal a target route answers.
    pub fn require(&self, target: ScanTarget) -> Result<(), NotVisible> {
        if self.permits(target) {
            Ok(())
        } else {
            Err(NotVisible)
        }
    }

    /// The set a query must be narrowed to, or `None` for no narrowing.
    #[must_use]
    pub fn as_filter(&self) -> Option<&BTreeSet<ScanTarget>> {
        match self {
            Self::Everything => None,
            Self::Only(targets) => Some(targets),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Only(targets) if targets.is_empty())
    }

    /// The intersection — an account's grant narrowed by its credential's restriction.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Everything, other) | (other, Self::Everything) => other,
            (Self::Only(mine), Self::Only(theirs)) => {
                Self::Only(mine.intersection(&theirs).copied().collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};

    #[test]
    fn only_everyone_opens_the_estate_and_anything_unreadable_partitions() {
        for everyone in ["everyone", " Everyone\t", "EVERYONE"] {
            assert_eq!(
                VisibilityMode::of(everyone),
                VisibilityMode::Everyone,
                "{everyone:?}"
            );
        }
        for assigned in [
            "assigned",
            "",
            "everyone,",
            "every one",
            "everybody",
            "\u{a0}everyone",
        ] {
            assert_eq!(
                VisibilityMode::of(assigned),
                VisibilityMode::Assigned,
                "{assigned:?}"
            );
        }
    }

    #[test]
    fn intersection_narrows_and_everything_is_neutral() {
        let a = ScanTarget::Repository(RepositoryId(1));
        let b = ScanTarget::Container(ContainerId(1));
        let both = Visibility::only([a, b]);
        assert_eq!(Visibility::Everything.and(both.clone()), both);
        assert_eq!(
            both.clone().and(Visibility::only([b])),
            Visibility::only([b])
        );
        assert!(Visibility::only([a]).and(Visibility::only([b])).is_empty());
        assert_eq!(Visibility::only([a]).require(b), Err(NotVisible));
    }
}
