//! The wire side of the domain's `account_admin`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::account_admin`.

use crate::role::Role;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;

/// `POST /api/v1/users`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CreateAccountRequest {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<Secret>,
    /// Absent or blank: `USER`.
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
}

/// `PATCH /api/v1/users/{id}`: every member optional, absent leaving it as it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UpdateAccountRequest {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub active: Option<bool>,
    /// A reset: the account must change it at its next sign-in.
    #[serde(default)]
    pub password: Option<Secret>,
    /// Blank clears it; the address the account holds changes nothing.
    #[serde(default)]
    pub email: Option<String>,
}

/// An account on the administration screen. **No password hash, ever**: a hash that leaves the server
/// is a hash to crack offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub id: i64,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Role,
    pub active: bool,
    pub must_change_password: bool,
    pub federated: bool,
    pub created_at: Instant,
    pub active_sessions: i64,
    /// A local second factor is enrolled: the screen offers to reset it only then.
    pub mfa_enabled: bool,
    /// The screen says before it is tried that the address is the directory's.
    pub scim_managed: bool,
}

/// `GET /api/v1/users`: a page, and which account is the caller's own — so the screen does not offer
/// what the server will refuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AccountListing {
    pub accounts: Vec<AccountSummary>,
    pub current_account_id: i64,
    /// Every account, whether or not the page shows them all.
    pub total: u64,
}

/// `AccountRules.refuseGovernorAdministration`: only a platform governor grants, removes or administers
/// the governor role — **the separation of duties rests on it**. An administrator could otherwise make
/// itself governor, lift four-eyes, turn back and settle alone.
///
/// `current`: the account's role before, `None` for a creation; `next`: after, `None` when untouched.
pub fn refuse_governor_administration(
    acting: Role,
    current: Option<Role>,
    next: Option<Role>,
) -> Result<(), AccountRefusal> {
    let touches = [current, next]
        .into_iter()
        .flatten()
        .any(Role::governs_platform);
    if touches && !acting.governs_platform() {
        Err(AccountRefusal::GovernorOnly)
    } else {
        Ok(())
    }
}

/// `last-senior-approver`: the code of [`AccountRefusal::LastSeniorApprover`].
pub const LAST_SENIOR_APPROVER: &str = "last-senior-approver";

/// A rule an account change breaks: 400, its sentence the detail — but for
/// [`AccountRefusal::LastSeniorApprover`], a 409 with its own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountRefusal {
    #[error("You cannot deactivate your own account.")]
    OwnDeactivation,
    #[error("You cannot remove your own administrator role.")]
    OwnDemotion,
    #[error(
        "This is the last active administrator: removing them would leave Vectispire with nobody able to administer it."
    )]
    LastAdministrator,
    #[error(
        "Only a platform governor can grant, remove or administer the platform governor role: it is the role that lifts the rules the others act under."
    )]
    GovernorOnly,
    #[error("You cannot change your own role: another administrator has to.")]
    OwnRole,
    #[error("You cannot delete your own account.")]
    OwnDeletion,
    #[error(
        "This is the last active administrator: deleting them would leave Vectispire with nobody able to administer it."
    )]
    LastAdministratorDeleted,
    /// 409 [`LAST_SENIOR_APPROVER`]: while `four_eyes_champion_approves` keeps security champions from
    /// approving every request, the change would leave no active administrator or CISO — the only roles that
    /// approve what a champion may not — so those requests would wait for nobody.
    #[error(
        "This is the last active administrator or CISO, and four_eyes_champion_approves reserves some approvals to them: without one, those requests would wait for nobody. Give the role to another account first, or have the platform governor set four_eyes_champion_approves back to any_request."
    )]
    LastSeniorApprover,
    #[error("You cannot lift your own password-change requirement: change your password.")]
    OwnPasswordRequirement,
    #[error(
        "This account signs in with its password, which somebody else chose: it lifts the requirement itself by changing it. Only an account that signs in through the identity provider can have it lifted."
    )]
    SignsInWithItsPassword,
    #[error("You cannot reset your own second factor: disable it with a current code.")]
    OwnSecondFactor,
}
