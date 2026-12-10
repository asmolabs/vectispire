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

/// Why the sign-in is shown in place of the page asked for — `None`: nobody was signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionNotice {
    /// The server stopped accepting the session's token: it expired, or was revoked.
    Expired,
    /// An administrator's second factor was just turned on from the restricted session the password opened:
    /// that session is over, and the next sign-in asks for the code.
    SignInAgain,
}

/// The notice the sign-in shows, beside the session it explains.
pub type NoticeSignal = Signal<Option<SessionNotice>>;

#[must_use]
pub fn use_notice() -> NoticeSignal {
    use_context::<NoticeSignal>()
}

/// What a request presents, and so what a `401` answering it means. **The one decision of the session's
/// end**: `Api` makes it for every call, so that no screen has to recognise an expired session — before it,
/// each screen showed "authentication required" as one more error, on every page, until the person found
/// the sign-out button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential<'a> {
    /// Nothing: a `401` answers what was sent — a password, a code, a sign-on's hand-off.
    Anonymous,
    /// The session's token: a `401` means the server no longer knows it.
    Session(&'a str),
    /// The session's token beside a password it proves again (the password change, the second factor's
    /// enrolment): the server answers a wrong password `401` too, and that is no reason to sign anyone out.
    Proving(&'a str),
    /// Signing out: the token is forgotten whatever the answer, and an expired one is no news.
    Leaving(&'a str),
}

impl<'a> Credential<'a> {
    #[must_use]
    pub const fn token(self) -> Option<&'a str> {
        match self {
            Self::Anonymous => None,
            Self::Session(token) | Self::Proving(token) | Self::Leaving(token) => Some(token),
        }
    }

    /// The token this answer ended, if it ended one.
    #[must_use]
    pub const fn ended_by(self, status: u16) -> Option<&'a str> {
        match self {
            Self::Session(token) if status == 401 => Some(token),
            _ => None,
        }
    }
}

/// The session and its notice, as `Api` holds them: a `401` on the session's token signs out here, once,
/// and the shell shows the sign-in **at the same address** — so the page the person was on is the one
/// the next sign-in opens.
#[derive(Clone, Copy, PartialEq)]
pub struct SessionEnd {
    session: SessionSignal,
    notice: NoticeSignal,
}

impl std::fmt::Debug for SessionEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionEnd")
    }
}

impl SessionEnd {
    #[must_use]
    pub const fn new(session: SessionSignal, notice: NoticeSignal) -> Self {
        Self { session, notice }
    }

    /// Signs out the session whose token the server refused. A refusal of an older token — answered late,
    /// after the person signed in again — leaves the new session alone.
    pub fn expired(mut self, token: &str) {
        let current = self.session.peek().as_ref().map(|s| s.token == token);
        if current == Some(true) {
            self.session.set(None);
            self.notice.set(Some(SessionNotice::Expired));
        }
    }
}
