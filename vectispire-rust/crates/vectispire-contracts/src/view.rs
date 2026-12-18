//! The view an account reads the interface in: simplified, or everything.
//!
//! **A view is not authorization.** It chooses which screens the menu offers; the server answers every route exactly as it did, whichever view the account keeps. So nothing
//! here is read by a guard, and a route must never be: a person who switches to the full view has gained no
//! right, and one who stays on the simplified view has lost none.

use crate::role::Role;
use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

wire_enum! {
    pub enum ViewMode {
        /// The few screens somebody who is not a security specialist needs, in plain words.
        Simplified => "simplified",
        /// Every screen the role is offered.
        Normal => "normal",
    }
}

impl ViewMode {
    /// The view an account opens on: **its own last choice, and until it made one, its role's**. Kept
    /// apart from the stored choice on purpose — an account that never chose follows its role when an
    /// administrator changes it (a plain account made CISO opens on everything), while one that chose
    /// keeps what it chose.
    #[must_use]
    pub const fn of(role: Role, chosen: Option<Self>) -> Self {
        match chosen {
            Some(view) => view,
            None if role.starts_simplified() => Self::Simplified,
            None => Self::Normal,
        }
    }

    /// What a summary written before the view existed is read as — the interface as it was.
    #[must_use]
    pub const fn unstated() -> Self {
        Self::Normal
    }

    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Simplified => Self::Normal,
            Self::Normal => Self::Simplified,
        }
    }
}

/// What the account's own switch sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ViewChoice {
    pub view: ViewMode,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_that_never_chose_follows_its_role_and_one_that_chose_keeps_its_choice() {
        for role in [Role::User, Role::Developer] {
            assert_eq!(ViewMode::of(role, None), ViewMode::Simplified, "{role:?}");
            assert_eq!(ViewMode::of(role, Some(ViewMode::Normal)), ViewMode::Normal);
        }
        for role in [
            Role::Superuser,
            Role::Admin,
            Role::Ciso,
            Role::SecurityChampion,
            Role::Auditor,
            Role::AuditReader,
        ] {
            assert_eq!(ViewMode::of(role, None), ViewMode::Normal, "{role:?}");
            assert_eq!(
                ViewMode::of(role, Some(ViewMode::Simplified)),
                ViewMode::Simplified
            );
        }
    }
}
