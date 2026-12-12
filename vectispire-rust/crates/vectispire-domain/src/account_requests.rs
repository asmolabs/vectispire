//! The account changes four-eyes holds for a second administrator (#126, option 2): an account created
//! with a role that approves, a role raised to one, the password of an account holding one reset — Java's
//! `AccountRequestService`, `AccountRequestView`, `ApproverNotIndependentException` and
//! `PasswordKnownException`: the views, the refusals and their sentences, the audit sentences.
//!
//! **Two administrators, not one acting twice, and not one and their own second name.** The approver is
//! not the requester; nobody approves a change to their own account; and, within the independence window,
//! neither administered the other's account — creating it, resetting its password, changing its role.
//! A raise to an approving role is refused, besides, when either of them set the account's password.

use crate::account_admin::AccountGesture;
use crate::role::Role;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// `t_account_request.kind`.
    pub enum RequestKind {
        Create => "create",
        Change => "change",
    }
}

wire_enum! {
    /// `t_account_request.status`. A decided request leaves the list; the audit log keeps it.
    pub enum RequestStatus {
        Pending => "pending",
        Approved => "approved",
        Rejected => "rejected",
    }
}

/// A request as the screen shows it — **never the password hash it carries**, only whether it carries
/// one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AccountRequestView {
    pub id: i64,
    pub kind: RequestKind,
    /// The account a change is about; `None` for a creation.
    pub account_id: Option<i64>,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// The role the account held when the change was filed; `None` for a creation.
    pub held_role: Option<Role>,
    /// The role asked for; `None` for a change that keeps the role.
    pub requested_role: Option<Role>,
    /// Whether it sets a password the requester typed — a reset, or a creation's.
    pub password_reset: bool,
    pub requested_by_id: i64,
    pub requested_by: String,
    pub requested_at: Instant,
}

/// `GET /api/v1/account-requests`: a page of the requests waiting, oldest first, and how many wait.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AccountRequestListing {
    pub requests: Vec<AccountRequestView>,
    pub total: u64,
}

/// Why a change cannot be filed, in Java's order of asking.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilingRefusal {
    /// 404.
    #[error("Account not found.")]
    AccountGone,
    /// A rule the change breaks with the requester acting — 400, the rule's sentence.
    #[error("{0}")]
    Rule(String),
    /// 409, code `password-known-to-administrator`: the requester created the account or reset its
    /// password within the window, and the raise would hand them an approver (lower, reset, raise).
    #[error("{}", password_known(administrator, account, *gesture, *window_days))]
    PasswordKnown {
        administrator: String,
        account: String,
        gesture: AccountGesture,
        window_days: i64,
    },
    /// 409: one request waits per account.
    #[error("A change to {0} is already waiting for approval: have it approved or rejected first.")]
    ChangeWaiting(String),
    /// 409.
    #[error("An account named \"{0}\" is already waiting for approval.")]
    CreationWaiting(String),
}

/// What the approver's or the requester's independence came short of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Independence {
    /// The requester administered the approver's account (`ofApprover`).
    RequesterAdministeredApprover,
    /// The approver administered the requester's account (`ofRequester`): the requester may be the
    /// approver's own second name.
    ApproverAdministeredRequester,
}

/// Why an approval or a rejection is refused, in Java's order of asking.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecisionRefusal {
    /// 404.
    #[error("Account request not found.")]
    NotFound,
    /// 409.
    #[error("This request was already {status} by {by}.")]
    AlreadyDecided { status: String, by: String },
    /// 409, code `own-account-request`.
    #[error("You filed this request: four-eyes needs another administrator to approve it.")]
    OwnRequest,
    /// 400.
    #[error("You cannot approve a change to your own account.")]
    OwnAccount,
    /// 409: a requester deactivated or demoted since — often on suspicion — has nobody behind the request.
    #[error(
        "{0} is no longer an active administrator: reject this request, and file the change again if it is still wanted."
    )]
    RequesterGone(String),
    /// 409, code `approver-not-independent`, members `gesture` and `windowDays`.
    #[error("{}", not_independent(requester, *gesture, *window_days, independence))]
    NotIndependent {
        requester: String,
        gesture: AccountGesture,
        window_days: i64,
        independence: Independence,
    },
    /// 409.
    #[error(
        "The role of {0} changed since this request was filed: reject it, and file the change again if it is still wanted."
    )]
    RoleMoved(String),
    /// 409, code `password-known-to-administrator`, members `gesture` and `windowDays`.
    #[error("{}", password_known(administrator, account, *gesture, *window_days))]
    PasswordKnown {
        administrator: String,
        account: String,
        gesture: AccountGesture,
        window_days: i64,
    },
    /// The account a change is about is gone: 404, as `requireAccount` answers.
    #[error("Account not found.")]
    AccountGone,
    /// A rule the change breaks with the approver acting — 400, the rule's sentence.
    #[error("{0}")]
    Rule(String),
}

impl DecisionRefusal {
    /// The problem code beside `conflict`, where Java gives the refusal one of its own.
    #[must_use]
    pub const fn cause(&self) -> Option<&'static str> {
        match self {
            Self::OwnRequest => Some("own-account-request"),
            Self::NotIndependent { .. } => Some("approver-not-independent"),
            Self::PasswordKnown { .. } => Some("password-known-to-administrator"),
            _ => None,
        }
    }
}

/// `ApproverNotIndependentException.done`.
#[must_use]
pub fn done(gesture: AccountGesture, account: &str) -> String {
    match gesture {
        AccountGesture::Created => format!("created {account}"),
        AccountGesture::PasswordReset => format!("reset the password of {account}"),
        AccountGesture::RoleChanged => format!("changed the role of {account}"),
    }
}

fn not_independent(
    requester: &str,
    gesture: AccountGesture,
    window_days: i64,
    independence: &Independence,
) -> String {
    match independence {
        Independence::RequesterAdministeredApprover => format!(
            "{requester} {} within the last {window_days} days, so you cannot approve what {requester} asked for: four-eyes needs an approver {requester} did not administer. Somebody else has to approve it.",
            done(gesture, "your account")
        ),
        Independence::ApproverAdministeredRequester => format!(
            "You {} within the last {window_days} days, so you cannot approve {requester}'s account requests: an administrator you made could be your own second name. Somebody else has to approve it.",
            done(gesture, &format!("{requester}'s account"))
        ),
    }
}

fn password_known(
    administrator: &str,
    account: &str,
    gesture: AccountGesture,
    window_days: i64,
) -> String {
    format!(
        "{administrator} {} within the last {window_days} days and may know its password, so {account} cannot be given a role that approves through a request {administrator} filed or approves. Another administrator has to file and approve it, or it waits until the window has passed.",
        done(gesture, account)
    )
}

/// The audit sentences, Java's.
pub mod sentences {
    use crate::role::Role;

    /// `ACCOUNT_REQUEST_FILED`, under the request's id.
    #[must_use]
    pub fn filed(description: &str, id: i64) -> String {
        format!(
            "{description} — four-eyes: waiting for another administrator (account request #{id})"
        )
    }

    #[must_use]
    pub fn creation_requested(username: &str, role: Role) -> String {
        format!("Account creation requested: {username} ({role})")
    }

    /// `role X → Y`, `password reset`, in that order.
    #[must_use]
    pub fn change_requested(
        username: &str,
        held: Role,
        raised: Option<Role>,
        reset: bool,
    ) -> String {
        let mut asked = Vec::new();
        if let Some(role) = raised {
            asked.push(format!("role {held} → {role}"));
        }
        if reset {
            asked.push("password reset".to_owned());
        }
        format!(
            "Account change requested for {username}: {}",
            asked.join(", ")
        )
    }

    /// Appended to the applied change's own entry.
    #[must_use]
    pub fn provenance(requester: &str, approver: &str, id: i64) -> String {
        format!(", requested by {requester} and approved by {approver} (account request #{id})")
    }

    /// `ACCOUNT_REQUEST_APPROVED`.
    #[must_use]
    pub fn approved(id: i64, requester: &str) -> String {
        format!("Account request #{id} by {requester} approved")
    }

    /// `ACCOUNT_REQUEST_REJECTED`: its requester dropping it withdraws it.
    #[must_use]
    pub fn rejected(id: i64, requester: &str, decider: &str) -> String {
        let how = if requester == decider {
            "withdrawn"
        } else {
            "rejected"
        };
        format!("Account request #{id} by {requester} {how}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusals_say_what_java_says() {
        let refused = DecisionRefusal::NotIndependent {
            requester: "alice".into(),
            gesture: AccountGesture::Created,
            window_days: 30,
            independence: Independence::RequesterAdministeredApprover,
        };
        assert_eq!(
            refused.to_string(),
            "alice created your account within the last 30 days, so you cannot approve what alice asked for: four-eyes needs an approver alice did not administer. Somebody else has to approve it."
        );
        assert_eq!(refused.cause(), Some("approver-not-independent"));
        let reverse = DecisionRefusal::NotIndependent {
            requester: "alice".into(),
            gesture: AccountGesture::PasswordReset,
            window_days: 7,
            independence: Independence::ApproverAdministeredRequester,
        };
        assert_eq!(
            reverse.to_string(),
            "You reset the password of alice's account within the last 7 days, so you cannot approve alice's account requests: an administrator you made could be your own second name. Somebody else has to approve it."
        );
        let known = DecisionRefusal::PasswordKnown {
            administrator: "bob".into(),
            account: "dave".into(),
            gesture: AccountGesture::PasswordReset,
            window_days: 30,
        };
        assert_eq!(
            known.to_string(),
            "bob reset the password of dave within the last 30 days and may know its password, so dave cannot be given a role that approves through a request bob filed or approves. Another administrator has to file and approve it, or it waits until the window has passed."
        );
        assert_eq!(
            DecisionRefusal::AlreadyDecided {
                status: "approved".into(),
                by: "carol".into()
            }
            .to_string(),
            "This request was already approved by carol."
        );
        assert_eq!(DecisionRefusal::RoleMoved("x".into()).cause(), None);
    }

    #[test]
    fn the_audit_sentences_are_javas() {
        assert_eq!(
            sentences::change_requested("dave", Role::Auditor, Some(Role::Ciso), true),
            "Account change requested for dave: role AUDITOR → CISO, password reset"
        );
        assert_eq!(
            sentences::filed("Account creation requested: x (ADMIN)", 4),
            "Account creation requested: x (ADMIN) — four-eyes: waiting for another administrator (account request #4)"
        );
        assert_eq!(
            sentences::rejected(4, "alice", "alice"),
            "Account request #4 by alice withdrawn"
        );
        assert_eq!(
            sentences::rejected(4, "alice", "bob"),
            "Account request #4 by alice rejected"
        );
    }
}
