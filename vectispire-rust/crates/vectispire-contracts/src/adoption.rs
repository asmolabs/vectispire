//! "Is this being used?": how the accounts take to the interface, **counted by role, never named**. The page asks
//! whether the simplified view brings people in; a list of who signed in when would answer a different question —
//! how each person works — that nobody asked for.

use crate::role::Role;
use serde::Deserialize;
use serde::Serialize;

/// The window the sign-ins are counted over.
pub const ADOPTION_DAYS: u32 = 30;

/// One role's active accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RoleAdoption {
    pub role: Role,
    pub accounts: usize,
    /// Signed in at least once in the window, as the audit trail records it.
    pub signed_in: usize,
    /// Open on the simplified view — their own choice, or their role's while they never chose.
    pub simplified: usize,
    /// Chose the other view than their role opens on: what the switch is used for.
    pub switched: usize,
}

/// Whom the checklists wait on — the weekly reminder's own reading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChecklistReach {
    /// Accounts a reminder goes to: lines of their profiles are unanswered or waiting for confirmation.
    pub waited_on: usize,
    /// Of those, the accounts with no sign-in in the window.
    pub waited_on_absent: usize,
    pub lines: usize,
    /// Profiles with lines waiting that no reminder reaches: nobody linked, or an account gone, inactive,
    /// unable to fill the checklist in or without an address.
    pub unreached_profiles: usize,
}

/// `GET /api/v1/adoption`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Adoption {
    pub window_days: u32,
    /// Every role, in the role list's order — a role nobody holds stays, at zero.
    pub roles: Vec<RoleAdoption>,
    pub checklists: ChecklistReach,
}
