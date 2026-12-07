//! The session, browser side.
//!
//! **The token lives in memory, never in `localStorage`** — as the Angular interface kept it.
//! Anything in `localStorage` is readable by every script on the page, so the smallest XSS
//! exfiltrates it, and it outlives the tab. The price, accepted: a reload signs out.

use dioxus::prelude::*;
use vectispire_domain::api::UserSummary;
use vectispire_domain::role::Role;

#[derive(Clone, PartialEq)]
pub struct Session {
    pub token: String,
    pub user: UserSummary,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("user", &self.user.username)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// An unknown role grants nothing.
    #[must_use]
    pub fn role(&self) -> Option<Role> {
        Role::from_wire(&self.user.role)
    }

    #[must_use]
    pub fn can_read_governance(&self) -> bool {
        self.role().is_some_and(Role::can_read_governance)
    }

    /// A security lead: changes governance — a checklist template among it.
    #[must_use]
    pub fn can_write_governance(&self) -> bool {
        self.role().is_some_and(Role::can_write_governance)
    }

    /// The administration screens: the server refuses the rest anyway.
    #[must_use]
    pub fn can_administer(&self) -> bool {
        self.role().is_some_and(Role::is_administrative)
    }

    /// The platform governor: declares the sources that may deposit reports.
    #[must_use]
    pub fn governs_platform(&self) -> bool {
        self.role().is_some_and(Role::governs_platform)
    }

    /// May record a triage decision — the auditor and the governor observe and do not decide.
    #[must_use]
    pub fn can_triage(&self) -> bool {
        self.role().is_some_and(Role::can_cause_effects)
    }

    /// A settling decision settles rather than waiting for a second person — when four-eyes is on,
    /// which the server decides; the screen only words the button for what most likely happens.
    #[must_use]
    pub fn can_approve_triage(&self) -> bool {
        self.role().is_some_and(Role::can_approve_triage)
    }
}

/// The signal every screen reads; `None` when signed out.
pub type SessionSignal = Signal<Option<Session>>;

#[must_use]
pub fn use_session() -> SessionSignal {
    use_context::<SessionSignal>()
}
