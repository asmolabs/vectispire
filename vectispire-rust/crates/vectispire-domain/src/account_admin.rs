//! An administrator managing other people's accounts — Java's `AccountRules`, `AccountGesture` and the
//! rules of `AccountAdministrationService`; the requests and the views are the screen's own (camelCase).
//!
//! **There is no rescue screen.** With no active administrator left, recovery means a database
//! session: every rule here describes a change the screen would happily send and nobody could come
//! back from, and each is refused at the account level, so three tabs open on two accounts cannot empty
//! the administrator list.

use crate::account::{InvalidPassword, InvalidUsername, NewPassword, Username};
use crate::brand::Brand;
use crate::password_policy::PasswordContext;
use crate::role::Role;
use serde::{Deserialize, Serialize};
use std::fmt;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::{java_trim, truncate_utf16};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// What one administrator does to another account that makes the account partly theirs
    /// (`t_account_administration.gesture`): four-eyes reads them to refuse an approver the requester made.
    pub enum AccountGesture {
        Created => "created",
        PasswordReset => "password_reset",
        RoleChanged => "role_changed",
    }
}

/// The width of `t_user.email` and `t_user.display_name`, in UTF-16 units.
pub const BOUNDED_COLUMN: usize = 255;

/// Input refused before anything is looked up: 400, its sentence the detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountInputError {
    #[error(transparent)]
    Username(#[from] InvalidUsername),
    #[error(transparent)]
    Password(#[from] InvalidPassword),
    /// The role as it was read, upper-cased, cut at 64 characters.
    #[error("Unknown role: {0}.")]
    UnknownRole(String),
    #[error("The e-mail address is longer than {BOUNDED_COLUMN} characters.")]
    EmailTooLong,
    #[error("The e-mail address must read like name@example.org.")]
    EmailShape,
    #[error("The display name is longer than {BOUNDED_COLUMN} characters.")]
    DisplayNameTooLong,
}

/// A rule an account change breaks: 400, its sentence the detail.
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
    #[error("You cannot lift your own password-change requirement: change your password.")]
    OwnPasswordRequirement,
    #[error(
        "This account signs in with its password, which somebody else chose: it lifts the requirement itself by changing it. Only an account that signs in through the identity provider can have it lifted."
    )]
    SignsInWithItsPassword,
    #[error("You cannot reset your own second factor: disable it with a current code.")]
    OwnSecondFactor,
}

/// An e-mail address: trimmed, at most 255 units, shaped like one.
///
/// **A shape, not a deliverability check** (Java's `AccountRules.validateEmail`): one `@`, something on
/// each side, a dot inside the domain, and nothing a mail header reads as a separator — whitespace,
/// controls, the invisible format characters, private-use characters, `< > ( ) [ ] , ; : "` and the
/// backslash. Non-ASCII letters are accepted. The address goes into a message's `To:`, where a comma or
/// a line break is a second recipient.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct Email(String);

impl Email {
    /// `None` for a blank address — no address.
    pub fn parse(typed: &str) -> Result<Option<Self>, AccountInputError> {
        let trimmed = java_trim(typed);
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.encode_utf16().count() > BOUNDED_COLUMN {
            return Err(AccountInputError::EmailTooLong);
        }
        let Some((local, domain)) = trimmed.split_once('@') else {
            return Err(AccountInputError::EmailShape);
        };
        let dotted = domain
            .char_indices()
            .any(|(at, c)| c == '.' && at > 0 && at + 1 < domain.len());
        let clean = |part: &str| !part.is_empty() && part.chars().all(address_character);
        if clean(local) && clean(domain) && dotted {
            Ok(Some(Self(trimmed.to_owned())))
        } else {
            Err(AccountInputError::EmailShape)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `[^\s\p{Z}\p{C}@<>()\[\],;:"\\]` — but for unassigned code points (`Cn`), which only a Unicode
/// table could name and which no address typed by a person holds.
fn address_character(c: char) -> bool {
    let separator = matches!(
        c,
        '@' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | ':' | '"' | '\\'
    );
    let format = matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    );
    let private_use = matches!(
        c,
        '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}'
    );
    !(separator || format || private_use || c.is_whitespace() || c.is_control())
}

/// A display name: trimmed, `None` when blank, at most 255 units.
fn display_name(typed: Option<&str>) -> Result<Option<String>, AccountInputError> {
    let trimmed = typed.map(java_trim).unwrap_or_default();
    if trimmed.is_empty() {
        Ok(None)
    } else if trimmed.encode_utf16().count() > BOUNDED_COLUMN {
        Err(AccountInputError::DisplayNameTooLong)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

/// A role as typed: trimmed, upper-cased, then exactly one of the six — `admin` would otherwise mean
/// whatever else arrives in that field.
fn role(typed: &str) -> Result<Role, AccountInputError> {
    let upper = java_trim(typed).to_uppercase();
    Role::from_wire(&upper)
        .ok_or_else(|| AccountInputError::UnknownRole(truncate_utf16(&upper, 64).to_owned()))
}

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

/// An account to create, every field read. Its password is a pass the administrator typed: the account
/// must change it at its first sign-in.
#[derive(Debug, Clone)]
pub struct NewAccount {
    pub username: Username,
    pub password: NewPassword,
    pub role: Role,
    pub email: Option<Email>,
    pub display_name: Option<String>,
}

impl NewAccount {
    /// In Java's order: the name, the password, the address, the role, the display name. The password is
    /// judged against the name just read and the installation's `brand` ([`NewPassword::parse`]).
    pub fn parse(request: CreateAccountRequest, brand: &Brand) -> Result<Self, AccountInputError> {
        let username = Username::try_from(java_trim(request.username.as_deref().unwrap_or("")))?;
        // An absent password is refused as an empty one is (`InvalidPassword::Empty`), in Java's words.
        let password = NewPassword::parse(
            request.password.unwrap_or_else(|| Secret::new("")),
            &PasswordContext::new(brand, username.as_str()),
        )?;
        let email = Email::parse(request.email.as_deref().unwrap_or(""))?;
        let role = match request.role.as_deref().map(java_trim) {
            None | Some("") => Role::User,
            Some(typed) => role(typed)?,
        };
        Ok(Self {
            username,
            password,
            role,
            email,
            display_name: display_name(request.display_name.as_deref())?,
        })
    }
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

/// What a change asks of the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailRequest {
    Untouched,
    Cleared,
    Typed(Email),
}

/// A change, every member read.
#[derive(Debug, Clone)]
pub struct AccountChange {
    /// `Some` when a role was sent, even the one held: sending one confirms it after the directory
    /// lowered it.
    pub role: Option<Role>,
    pub active: Option<bool>,
    pub password: Option<NewPassword>,
    pub email: EmailRequest,
}

impl AccountChange {
    /// In Java's order: the role, the password, the address. A reset is judged against the account it
    /// resets (`context`): the route reads the account first, so an unknown one is a 404 before any rule.
    pub fn parse(
        request: UpdateAccountRequest,
        context: &PasswordContext<'_>,
    ) -> Result<Self, AccountInputError> {
        let role = request.role.as_deref().map(role).transpose()?;
        let password = request
            .password
            .map(|typed| NewPassword::parse(typed, context))
            .transpose()?;
        let email = match request.email.as_deref().map(Email::parse).transpose()? {
            None => EmailRequest::Untouched,
            Some(None) => EmailRequest::Cleared,
            Some(Some(email)) => EmailRequest::Typed(email),
        };
        Ok(Self {
            role,
            active: request.active,
            password,
            email,
        })
    }
}

/// An account as its administration reads it. The password hash is not here: only whether there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdministeredAccount {
    pub id: i64,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Role,
    pub active: bool,
    pub must_change_password: bool,
    pub mfa_enabled: bool,
    /// Bound to an identity provider's subject: it signs in through the provider.
    pub federated: bool,
    /// Written by the SCIM directory, which replaces its address on every synchronisation.
    pub scim_managed: bool,
    /// The role the directory lowered it from, until an administrator sets one (V93).
    pub scim_lowered_from: Option<String>,
    pub has_password: bool,
    pub created_at: Instant,
}

impl AdministeredAccount {
    /// Whether it counts towards "somebody can still administer Vectispire".
    #[must_use]
    pub const fn administers(&self) -> bool {
        self.role.is_administrative() && self.active
    }

    /// Holds a password and no provider subject: the password is how it signs in.
    #[must_use]
    pub const fn signs_in_with_its_password(&self) -> bool {
        self.has_password && !self.federated
    }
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

impl AccountSummary {
    #[must_use]
    pub fn of(account: &AdministeredAccount, active_sessions: i64) -> Self {
        Self {
            id: account.id,
            username: account.username.clone(),
            email: account.email.clone(),
            display_name: account.display_name.clone(),
            role: account.role,
            active: account.active,
            must_change_password: account.must_change_password,
            federated: account.federated,
            created_at: account.created_at,
            active_sessions,
            mfa_enabled: account.mfa_enabled,
            scim_managed: account.scim_managed,
        }
    }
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

/// The situation a change is judged in (`AccountRules.Change`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockout {
    pub is_self: bool,
    /// Administrative and active before the change.
    pub was_administrator: bool,
    pub will_administer: bool,
    pub will_be_active: bool,
    /// Active administrators **other than this account**.
    pub other_active_administrators: i64,
}

/// `AccountRules.refuseSelfLockout`.
pub fn refuse_lockout(change: Lockout) -> Result<(), AccountRefusal> {
    if change.is_self && !change.will_be_active {
        return Err(AccountRefusal::OwnDeactivation);
    }
    if change.is_self && change.was_administrator && !change.will_administer {
        return Err(AccountRefusal::OwnDemotion);
    }
    let loses = change.was_administrator && !(change.will_administer && change.will_be_active);
    if loses && change.other_active_administrators == 0 {
        return Err(AccountRefusal::LastAdministrator);
    }
    Ok(())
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

/// `AccountRules.refuseOwnRoleChange`: the way up is the escalation's, the way down another's to take.
pub fn refuse_own_role_change(
    is_self: bool,
    current: Role,
    next: Role,
) -> Result<(), AccountRefusal> {
    if is_self && current != next {
        Err(AccountRefusal::OwnRole)
    } else {
        Ok(())
    }
}

/// `AccountRules.refuseDeletion`.
pub fn refuse_deletion(
    is_self: bool,
    administers: bool,
    other_active_administrators: i64,
) -> Result<(), AccountRefusal> {
    if is_self {
        Err(AccountRefusal::OwnDeletion)
    } else if administers && other_active_administrators == 0 {
        Err(AccountRefusal::LastAdministratorDeleted)
    } else {
        Ok(())
    }
}

/// What a change does to the address, decided against the account (`emailChange`): resending the one
/// held is no change, so a screen sending the whole form is not refused on a directory's account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailOutcome {
    Kept,
    Cleared,
    Set(Email),
}

impl EmailOutcome {
    #[must_use]
    pub fn of(request: &EmailRequest, held: Option<&str>) -> Self {
        match request {
            EmailRequest::Untouched => Self::Kept,
            EmailRequest::Cleared if held.is_none() => Self::Kept,
            EmailRequest::Cleared => Self::Cleared,
            EmailRequest::Typed(email) if held == Some(email.as_str()) => Self::Kept,
            EmailRequest::Typed(email) => Self::Set(email.clone()),
        }
    }

    #[must_use]
    pub const fn changes(&self) -> bool {
        !matches!(self, Self::Kept)
    }
}

/// A change decided: what is written, and the account it is written over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecidedChange {
    pub role: Role,
    /// A role was sent: the directory's lowering is confirmed, whatever the role.
    pub role_sent: bool,
    pub active: bool,
    pub password_hash: Option<String>,
    pub email: EmailOutcome,
}

impl DecidedChange {
    /// **Three gestures close the sessions**: deactivating; a password reset — the incident-response
    /// gesture, which left a stolen token working for twelve hours when it did not; a role change, made
    /// explicit rather than left to the role being re-read on each request.
    #[must_use]
    pub fn closes_sessions(&self, before: &AdministeredAccount) -> bool {
        !self.active || self.password_hash.is_some() || self.role != before.role
    }

    /// The gestures four-eyes remembers (`t_account_administration`).
    #[must_use]
    pub fn gestures(&self, before: &AdministeredAccount) -> Vec<AccountGesture> {
        let mut made = Vec::new();
        if self.password_hash.is_some() {
            made.push(AccountGesture::PasswordReset);
        }
        if self.role != before.role {
            made.push(AccountGesture::RoleChanged);
        }
        made
    }

    /// The changes as the audit entry lists them, in Java's order. **Never the address itself**: the
    /// log is read by people who are not the account's owner, and exported to a SIEM that keeps it longer
    /// than the account.
    #[must_use]
    pub fn described(&self, before: &AdministeredAccount, revoked_keys: usize) -> Vec<String> {
        let mut changes = Vec::new();
        if self.role != before.role {
            changes.push(format!("role {} → {}", before.role, self.role));
        }
        if self.active != before.active {
            changes.push(
                if self.active {
                    "reactivated"
                } else {
                    "deactivated"
                }
                .to_owned(),
            );
        }
        if self.password_hash.is_some() {
            changes.push("password reset".to_owned());
        }
        match (&self.email, &before.email) {
            (EmailOutcome::Kept, _) => {}
            (EmailOutcome::Cleared, _) => changes.push("e-mail address cleared".to_owned()),
            (EmailOutcome::Set(_), None) => changes.push("e-mail address set".to_owned()),
            (EmailOutcome::Set(_), Some(_)) => changes.push("e-mail address changed".to_owned()),
        }
        if let (true, Some(lowered)) = (self.role_sent, &before.scim_lowered_from) {
            changes.push(format!(
                "role confirmed after the directory lowered it from {lowered}"
            ));
        }
        match revoked_keys {
            0 => {}
            1 => changes.push("1 API key revoked".to_owned()),
            n => changes.push(format!("{n} API keys revoked")),
        }
        changes
    }
}

/// The administrator making a change: who — a change to one's own account is judged differently — and
/// with which role, since who may administer the governor's role depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Acting {
    pub id: i64,
    pub role: Role,
}

/// What a change asks, every member read: `None` keeps the stored value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub email: EmailRequest,
    pub role: Option<Role>,
    pub active: Option<bool>,
    pub password_hash: Option<String>,
}

/// The guard rails of a change, judged on the account as the lock found it — `refuseInvalidChange`, in
/// Java's order: the governor's role, the lockout, one's own role. `other_active_administrators` counts the
/// administrators other than this account. The same rules for the requester who files a change and for the
/// approver who applies it, each acting in turn.
pub fn decide(
    before: &AdministeredAccount,
    other_active_administrators: i64,
    acting: Acting,
    asked: Asked,
) -> Result<DecidedChange, AccountRefusal> {
    let next_role = asked.role.unwrap_or(before.role);
    let next_active = asked.active.unwrap_or(before.active);
    let is_self = acting.id == before.id;
    refuse_governor_administration(acting.role, Some(before.role), Some(next_role))?;
    refuse_lockout(Lockout {
        is_self,
        was_administrator: before.administers(),
        will_administer: next_role.is_administrative(),
        will_be_active: next_active,
        other_active_administrators,
    })?;
    refuse_own_role_change(is_self, before.role, next_role)?;
    Ok(DecidedChange {
        role: next_role,
        role_sent: asked.role.is_some(),
        active: next_active,
        password_hash: asked.password_hash,
        email: EmailOutcome::of(&asked.email, before.email.as_deref()),
    })
}

/// What the audit sentence adds when four-eyes would have held the change back and nobody else could
/// approve it: the one case in which an administrator makes an approver alone, said where it is read.
pub const APPLIED_ALONE: &str =
    " — four-eyes: applied without a second administrator, as there is no other";

/// The setting that holds a change making an approver for a second administrator; on unless a row says
/// otherwise (`Setting.FOUR_EYES_APPROVAL_REQUIRED`).
pub const FOUR_EYES_SETTING: &str = "triage_four_eyes_required";

/// Whether four-eyes is on: the stored value is exactly `true`, or there is no row.
#[must_use]
pub fn four_eyes_enabled(stored: Option<&str>) -> bool {
    stored.is_none_or(|value| value == "true")
}

/// The window, in days, in which a lowering of another administrator still counts against being alone
/// — at least thirty, whatever `four_eyes_independence_days` says.
pub const INDEPENDENCE_SETTING: &str = "four_eyes_independence_days";
const INDEPENDENCE_DEFAULT_DAYS: i64 = 30;
const INDEPENDENCE_MAX_DAYS: i64 = 3650;

/// `Math.max(windowDays(), 30)`: the setting read as Java reads it — trimmed, its default when it does
/// not parse, clamped to `0..=3650` — then never below thirty.
#[must_use]
pub fn lowering_window_days(stored: Option<&str>) -> i64 {
    let days = stored
        .and_then(|value| java_trim(value).parse::<i64>().ok())
        .unwrap_or(INDEPENDENCE_DEFAULT_DAYS)
        .clamp(0, INDEPENDENCE_MAX_DAYS);
    days.max(30)
}

/// Whether a change makes an approver, which four-eyes holds for a second administrator: a role that
/// approves given, or the password of an account that holds or will hold one reset.
#[must_use]
pub fn makes_an_approver(before: Role, after: Role, password_reset: bool) -> bool {
    (after != before && after.approves())
        || (password_reset && (before.approves() || after.approves()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lockout(
        is_self: bool,
        was: bool,
        will: bool,
        active: bool,
        others: i64,
    ) -> Result<(), AccountRefusal> {
        refuse_lockout(Lockout {
            is_self,
            was_administrator: was,
            will_administer: will,
            will_be_active: active,
            other_active_administrators: others,
        })
    }

    #[test]
    fn the_lockout_rules_of_account_rules_test() {
        assert_eq!(lockout(false, true, true, true, 1), Ok(()));
        assert_eq!(
            lockout(true, true, true, false, 1),
            Err(AccountRefusal::OwnDeactivation)
        );
        assert_eq!(
            lockout(true, true, false, true, 1),
            Err(AccountRefusal::OwnDemotion)
        );
        assert_eq!(
            lockout(false, true, false, true, 0),
            Err(AccountRefusal::LastAdministrator)
        );
        assert_eq!(
            lockout(false, true, true, false, 0),
            Err(AccountRefusal::LastAdministrator)
        );
        assert_eq!(lockout(false, true, false, true, 1), Ok(()));
        assert_eq!(lockout(false, false, true, true, 0), Ok(()));
        assert!(
            AccountRefusal::LastAdministrator
                .to_string()
                .contains("last active administrator")
        );
    }

    #[test]
    fn deletion() {
        assert_eq!(
            refuse_deletion(true, true, 5),
            Err(AccountRefusal::OwnDeletion)
        );
        assert_eq!(
            refuse_deletion(false, true, 0),
            Err(AccountRefusal::LastAdministratorDeleted)
        );
        assert_eq!(refuse_deletion(false, false, 0), Ok(()));
    }

    #[test]
    fn only_a_governor_touches_the_governor_role() {
        use Role::{Admin, Ciso, Superuser, User};
        let refused = Err(AccountRefusal::GovernorOnly);
        assert_eq!(
            refuse_governor_administration(Admin, Some(Admin), Some(Superuser)),
            refused
        );
        assert_eq!(
            refuse_governor_administration(Admin, None, Some(Superuser)),
            refused
        );
        assert_eq!(
            refuse_governor_administration(Admin, Some(Superuser), None),
            refused
        );
        assert_eq!(
            refuse_governor_administration(Admin, Some(Superuser), Some(User)),
            refused
        );
        assert_eq!(
            refuse_governor_administration(Superuser, Some(Admin), Some(Superuser)),
            Ok(())
        );
        assert_eq!(
            refuse_governor_administration(Admin, Some(User), Some(Ciso)),
            Ok(())
        );
        assert_eq!(
            refuse_governor_administration(Admin, Some(Admin), None),
            Ok(())
        );
    }

    #[test]
    fn nobody_changes_their_own_role() {
        assert_eq!(
            refuse_own_role_change(true, Role::Admin, Role::Superuser),
            Err(AccountRefusal::OwnRole)
        );
        assert_eq!(
            refuse_own_role_change(true, Role::Ciso, Role::User),
            Err(AccountRefusal::OwnRole)
        );
        assert_eq!(
            refuse_own_role_change(true, Role::Admin, Role::Admin),
            Ok(())
        );
        assert_eq!(
            refuse_own_role_change(false, Role::Admin, Role::Superuser),
            Ok(())
        );
    }

    #[test]
    fn addresses_are_shaped_like_one() {
        for good in [
            "jdoe@example.org",
            " a@b.c ",
            "jürgen@exämple.de",
            "a@..c",
            "a.b+c@sub.example.org",
        ] {
            assert!(matches!(Email::parse(good), Ok(Some(_))), "{good}");
        }
        for bad in [
            "jdoe",
            "jdoe at corp",
            "a@b",
            "@b.c",
            "a@.c",
            "a@b.",
            "a@b@c.d",
            "a,b@c.d",
            "a@b.c\nBcc: x@y.z",
            "a\u{200B}@b.c",
            "a@b\u{00A0}.c",
            "\"a\"@b.c",
            "a@[b].c",
        ] {
            assert_eq!(
                Email::parse(bad),
                Err(AccountInputError::EmailShape),
                "{bad:?}"
            );
        }
        assert_eq!(Email::parse("   "), Ok(None));
        let long = format!("{}@x.io", "a".repeat(251));
        assert_eq!(Email::parse(&long), Err(AccountInputError::EmailTooLong));
    }

    #[test]
    fn a_creation_is_read_in_javas_order_with_user_by_default() {
        let read = |json: serde_json::Value| {
            NewAccount::parse(
                serde_json::from_value::<CreateAccountRequest>(json).expect("shape"),
                &Brand::default(),
            )
        };
        let account = read(serde_json::json!({"username": " bob ", "password": "a long passphrase", "displayName": "  "}))
            .expect("valid");
        assert_eq!(
            (
                account.username.as_str(),
                account.role,
                account.display_name
            ),
            ("bob", Role::User, None)
        );
        assert_eq!(
            read(serde_json::json!({"username": "b", "password": "short", "role": "root"}))
                .map(|_| ()),
            Err(AccountInputError::Username(InvalidUsername::Grammar))
        );
        assert_eq!(
            read(serde_json::json!({"username": "bob", "password": "short", "role": "root"}))
                .map(|_| ()),
            Err(AccountInputError::Password(InvalidPassword::TooShort))
        );
        // The password is judged against the name read before it.
        assert_eq!(
            read(serde_json::json!({"username": "robert", "password": "Robert-2026!!", "role": "root"}))
                .map(|_| ()),
            Err(AccountInputError::Password(InvalidPassword::BuiltOnUsername))
        );
        assert_eq!(
            read(serde_json::json!({"username": "bob", "password": "a long passphrase", "role": " ciso "}))
                .map(|a| a.role),
            Ok(Role::Ciso)
        );
        assert_eq!(
            read(serde_json::json!({"username": "bob", "password": "a long passphrase", "role": "root"}))
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Err("Unknown role: ROOT.".to_owned())
        );
    }

    #[test]
    fn a_change_reads_an_empty_role_as_unknown_and_a_blank_address_as_cleared() {
        let read = |json: serde_json::Value| {
            AccountChange::parse(
                serde_json::from_value::<UpdateAccountRequest>(json).expect("shape"),
                &PasswordContext::new(&Brand::default(), "bob"),
            )
        };
        assert_eq!(
            read(serde_json::json!({"role": ""}))
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Err("Unknown role: .".to_owned())
        );
        assert_eq!(
            read(serde_json::json!({"password": "Qwerty123456"})).map(|_| ()),
            Err(AccountInputError::Password(InvalidPassword::Common))
        );
        let change = read(serde_json::json!({"email": " "})).expect("valid");
        assert_eq!(change.email, EmailRequest::Cleared);
        assert_eq!(EmailOutcome::of(&change.email, None), EmailOutcome::Kept);
        let typed = EmailRequest::Typed(Email("a@b.c".to_owned()));
        assert_eq!(EmailOutcome::of(&typed, Some("a@b.c")), EmailOutcome::Kept);
    }

    #[test]
    fn what_makes_an_approver() {
        assert!(makes_an_approver(Role::User, Role::SecurityChampion, false));
        assert!(!makes_an_approver(Role::User, Role::Auditor, false));
        assert!(makes_an_approver(Role::Ciso, Role::Ciso, true));
        assert!(!makes_an_approver(Role::User, Role::User, true));
        assert!(
            !makes_an_approver(Role::Admin, Role::User, false),
            "a lowering applies at once"
        );
    }

    #[test]
    fn the_settings_are_read_as_java_reads_them() {
        assert!(four_eyes_enabled(None));
        assert!(four_eyes_enabled(Some("true")));
        assert!(!four_eyes_enabled(Some("false")));
        assert!(!four_eyes_enabled(Some("TRUE")));
        assert_eq!(lowering_window_days(None), 30);
        assert_eq!(lowering_window_days(Some(" 90 ")), 90);
        assert_eq!(lowering_window_days(Some("7")), 30);
        assert_eq!(lowering_window_days(Some("x")), 30);
        assert_eq!(lowering_window_days(Some("99999")), 3650);
    }
}
