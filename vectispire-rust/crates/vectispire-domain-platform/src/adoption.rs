//! "Is this being used?" — the tally behind the page, kept apart from the storage so it is tested without one.

pub use vectispire_contracts::adoption::{ADOPTION_DAYS, Adoption, ChecklistReach, RoleAdoption};

use crate::role::Role;
use crate::view::ViewMode;

/// What the tally reads of one active account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub role: Role,
    /// Its own choice, `None` while it never chose.
    pub view: Option<ViewMode>,
    pub signed_in: bool,
}

/// Each role's counts, every role listed. **"Switched" is a choice against the role's own view**, not any stored
/// choice: an account that once picked the view its role opens on anyway changed nothing.
#[must_use]
pub fn tally(accounts: &[Seen]) -> Vec<RoleAdoption> {
    Role::ALL
        .iter()
        .map(|&role| {
            let theirs: Vec<&Seen> = accounts.iter().filter(|a| a.role == role).collect();
            let default = ViewMode::of(role, None);
            RoleAdoption {
                role,
                accounts: theirs.len(),
                signed_in: theirs.iter().filter(|a| a.signed_in).count(),
                simplified: theirs
                    .iter()
                    .filter(|a| ViewMode::of(role, a.view) == ViewMode::Simplified)
                    .count(),
                switched: theirs
                    .iter()
                    .filter(|a| a.view.is_some_and(|v| v != default))
                    .count(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_choice_counts_as_a_switch_only_against_the_roles_own_view() {
        let seen = |role, view, signed_in| Seen {
            role,
            view,
            signed_in,
        };
        let roles = tally(&[
            seen(Role::User, None, true),
            seen(Role::User, Some(ViewMode::Simplified), false),
            seen(Role::User, Some(ViewMode::Normal), true),
            seen(Role::Ciso, Some(ViewMode::Simplified), true),
            seen(Role::Ciso, Some(ViewMode::Normal), false),
        ]);
        assert_eq!(roles.len(), Role::ALL.len());
        let of = |role| *roles.iter().find(|r| r.role == role).expect("listed");
        assert_eq!(
            of(Role::User),
            RoleAdoption {
                role: Role::User,
                accounts: 3,
                signed_in: 2,
                simplified: 2,
                switched: 1
            }
        );
        assert_eq!(
            of(Role::Ciso),
            RoleAdoption {
                role: Role::Ciso,
                accounts: 2,
                signed_in: 1,
                simplified: 1,
                switched: 1
            }
        );
        assert_eq!(of(Role::Developer).accounts, 0);
    }
}
