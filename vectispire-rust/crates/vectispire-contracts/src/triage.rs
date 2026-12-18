//! The wire side of the domain's `triage`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::triage`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

/// The longest review delay, in days: ten years, as for an API key's lifetime.
pub const MAX_REVIEW_DAYS: i64 = 3650;

/// `POST /api/v1/issues/{id}/triage`, as the screen sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageRequest {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub justification: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    /// The review delay; absent is "no review date".
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

/// `POST /api/v1/issues/triage`: the same decision on several issues.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BulkTriageRequest {
    #[serde(default)]
    pub ids: Vec<i64>,
    #[serde(flatten)]
    pub decision: TriageRequest,
}

wire_enum! {
    /// How the exception an issue or a standing rule carries was approved — `t_issue.triage_approval`,
    /// `t_triage_rule.approval` (V12). Absent while nothing is approved.
    pub enum Approval {
        /// A second person approved what somebody else asked for, under the rules of 2.1 and later: the
        /// author and the approver are both recorded, and differ.
        FourEyes => "four_eyes",
        /// Approved before 2.1 recorded the approval: one person may have both asked and settled, and no
        /// second person can be named. Kept as it was, never read as four-eyes.
        Legacy => "legacy",
    }
}

wire_enum! {
    /// `four_eyes_champion_approves`: whose requests a security champion may approve — an exception waiting
    /// on an issue, a `fixed` waiting under four-eyes, a standing rule waiting for its second person. The
    /// administrator and the CISO approve any request but their own whatever it says.
    pub enum ChampionScope {
        /// Any request but the champion's own — the rule before this setting existed, and the catalogue's
        /// default: an organisation with no CISO must not find its queue stranded by an upgrade.
        AnyRequest => "any_request",
        /// Only what a developer (`DEVELOPER`) asked for. Two champions can then no longer approve each other's
        /// exceptions: a champion's request, like anybody else's, waits for a CISO or an administrator.
        DevelopersOnly => "developers_only",
        /// As [`Self::DevelopersOnly`], and a champion's approval of a developer's **exception** (`not_affected`,
        /// `will_not_fix`) is an endorsement: the request keeps waiting, and a CISO or an administrator grants
        /// it — who may also grant it without one. A developer's `fixed` is still the champion's to settle:
        /// the next scan contradicts a fix that was not one, an exemption nobody checks again. A standing
        /// triage rule, an exemption for every issue it will meet, is then a CISO's or an administrator's.
        DevelopersEndorsed => "developers_endorsed",
    }
}

impl ChampionScope {
    /// The stored value read: no row is the catalogue's default; a value this version does not know — a
    /// hand's edit, the route refuses it — is read as the narrowest scope, never as a wider one.
    #[must_use]
    pub fn from_setting(stored: Option<&str>) -> Self {
        match stored {
            None => Self::AnyRequest,
            Some(value) => Self::from_wire(value).unwrap_or(Self::DevelopersEndorsed),
        }
    }

    /// Whether `approver`'s approval of an exception settles it or only endorses it: a champion's, under
    /// [`Self::DevelopersEndorsed`]. Asked after [`Self::admits`], which already kept the champion to
    /// developers' requests.
    #[must_use]
    pub fn endorses(self, approver: crate::role::Role) -> bool {
        matches!(
            (self, approver),
            (
                Self::DevelopersEndorsed,
                crate::role::Role::SecurityChampion
            )
        )
    }

    /// Whether `approver`'s role may approve a standing triage rule proposed by an account holding `proposer`
    /// now. A rule is an exemption granted ahead for issues nobody has seen yet, so where a champion only
    /// endorses an exception ([`Self::DevelopersEndorsed`]) it approves no rule at all.
    #[must_use]
    pub fn admits_rule(
        self,
        approver: crate::role::Role,
        proposer: Option<crate::role::Role>,
    ) -> bool {
        !self.endorses(approver) && self.admits(approver, proposer)
    }

    /// Whether `approver`'s role may approve a request raised by an account holding `requester` **now** —
    /// `None` when no account answers to the requester's name: a request older than the history, a deleted
    /// account, a tracker's webhook. Unknown is refused to a champion under [`Self::DevelopersOnly`]: a
    /// name nobody can vouch for is not a developer's. Says nothing of the other conditions of an approval
    /// (a role that approves, another person, an independent one).
    #[must_use]
    pub fn admits(self, approver: crate::role::Role, requester: Option<crate::role::Role>) -> bool {
        use crate::role::Role;
        match (self, approver) {
            (Self::DevelopersOnly | Self::DevelopersEndorsed, Role::SecurityChampion) => {
                requester == Some(Role::Developer)
            }
            _ => true,
        }
    }
}

/// `approver-out-of-scope`: the approval is reserved to a CISO or an administrator
/// ([`ChampionScope::DevelopersOnly`]).
pub const APPROVER_OUT_OF_SCOPE: &str = "approver-out-of-scope";

/// `exception-already-endorsed`: a champion has endorsed this request already; a CISO or an administrator
/// grants it now ([`ChampionScope::DevelopersEndorsed`]).
pub const ALREADY_ENDORSED: &str = "exception-already-endorsed";
