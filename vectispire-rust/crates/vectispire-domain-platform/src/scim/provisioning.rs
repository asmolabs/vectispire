//! What the directory does to an account: a creation, a replacement (`PUT`), a patch — decided on the
//! account as it stands, by pure functions the storage calls under the row's lock.

use super::document::{PatchOperation, UserDocument};
use super::{IDENTITY_COLUMN, Protected, ScimRefusal, require_provisionable};
use crate::account::Username;
use crate::role::Role;
use serde_json::Value;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{java_trim, non_blank};

/// An account as SCIM reads and writes it: `t_user`'s columns under their meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedAccount {
    pub id: i64,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Role,
    pub active: bool,
    /// `keycloak_id`: the identity provider's subject, `externalId` on the wire.
    pub external_id: Option<String>,
    pub mfa_enabled: bool,
    /// `scim_lowered_from`: the privileged role the directory lowered this unbound account out of.
    pub lowered_from: Option<String>,
    pub created_at: Instant,
    pub updated_at: Instant,
}

/// An account as the directory describes it, read out of the SCIM document (`attributesOf`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserAttributes {
    pub user_name: Option<String>,
    /// The flat `displayName` when it is not blank, else `name.formatted` when it is not — each trimmed.
    pub display_name: Option<String>,
    /// The first address's `value`, as sent: not trimmed, not checked — the directory's own.
    pub email: Option<String>,
    pub external_id: Option<String>,
    pub active: Option<bool>,
    pub role: Option<String>,
}

impl From<UserDocument> for UserAttributes {
    fn from(document: UserDocument) -> Self {
        // `isBlank` is `String.strip`'s whitespace, the trim `String.trim`'s: `"\u{a0}"` is a name, kept.
        let named =
            |value: Option<&str>| non_blank(value).and(value.map(|v| java_trim(v).to_owned()));
        Self {
            display_name: named(document.display_name.as_deref())
                .or_else(|| named(document.formatted_name.as_deref())),
            user_name: document.user_name,
            email: document.first_email,
            external_id: document.external_id,
            active: document.active,
            role: document.first_role,
        }
    }
}

/// The username a creation stores: trimmed (`String.trim`), lower-cased (`Locale.ROOT`), then the grammar
/// every account name follows.
pub fn username(user_name: Option<&str>) -> Result<Username, ScimRefusal> {
    let typed = java_trim(user_name.unwrap_or_default()).to_lowercase();
    Ok(Username::try_from(typed.as_str())?)
}

/// `BoundedText.within(value, 255, …)`, in UTF-16 units as Java counts them.
fn bounded(value: Option<&str>, attribute: &'static str) -> Result<Option<String>, ScimRefusal> {
    match value {
        Some(text) if text.encode_utf16().count() > IDENTITY_COLUMN => Err(ScimRefusal::TooLong {
            attribute,
            max: IDENTITY_COLUMN,
        }),
        other => Ok(other.map(str::to_owned)),
    }
}

/// The role the directory asked for, if it may grant it. `unchanged` is kept when the document names no
/// role, or one this version does not know: the account's own on a replacement — a replacement without
/// `roles`, which many directories send, used to demote whoever it named — and USER on a creation.
///
/// **Only a plain account** ([`Role::is_privileged`], the rule the binding of an external identity reads):
/// the token held in the identity provider — a third system, with its own operators — could otherwise make
/// any account a CISO, an auditor or an audit reader, and it could make a security champion, whose
/// approvals settle. An administrator who makes an approver waits for a second one under four-eyes
/// (`account_admin::makes_an_approver`); the directory made one alone, and two accounts it controlled
/// could request and approve an exception between them. Naming the role an account already holds is not a
/// grant, so a directory that sends it back is not refused; lowering an account to USER is always its to do.
pub fn grantable(requested: Option<&str>, unchanged: Role) -> Result<Role, ScimRefusal> {
    let Some(role) = requested.and_then(|r| Role::from_wire(&java_trim(r).to_uppercase())) else {
        return Ok(unchanged);
    };
    if role == unchanged {
        return Ok(unchanged);
    }
    if role.is_privileged() {
        return Err(ScimRefusal::Ungrantable(role));
    }
    Ok(role)
}

/// `ExternalIdentityService.privileged`: everything but a plain account — [`Role::is_privileged`], the one
/// rule single sign-on's binding reads too.
const fn privileged(role: Role) -> bool {
    role.is_privileged()
}

/// A creation: what the directory sent, held to the columns and the grantable roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProvisionedAccount {
    pub username: Username,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub external_id: Option<String>,
    /// Absent is active.
    pub active: bool,
    pub role: Role,
}

impl NewProvisionedAccount {
    /// Java's order after the username's own checks: the display name, the address, the subject, the role.
    pub fn new(username: Username, attributes: &UserAttributes) -> Result<Self, ScimRefusal> {
        Ok(Self {
            username,
            display_name: bounded(attributes.display_name.as_deref(), "displayName")?,
            email: bounded(attributes.email.as_deref(), "emails")?,
            external_id: bounded(attributes.external_id.as_deref(), "externalId")?,
            active: attributes.active.unwrap_or(true),
            role: grantable(attributes.role.as_deref(), Role::User)?,
        })
    }
}

/// Why a replacement or a patch writes nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error(transparent)]
    Protected(#[from] Protected),
    #[error(transparent)]
    Input(#[from] ScimRefusal),
    /// Another account is bound to this `externalId`: 409 `uniqueness`.
    #[error("An account with this externalId already exists.")]
    ExternalIdTaken,
    /// The directory would take away the last administrator or CISO a narrower champion scope needs: 409.
    #[error(transparent)]
    LastSeniorApprover(#[from] crate::account_admin::AccountRefusal),
}

impl Replacement {
    /// The rule the account screens apply, on the directory's change: [`crate::account_admin::refuse_stranding`].
    pub fn refuse_stranding(
        &self,
        current: &ProvisionedAccount,
        remaining: crate::account_admin::Remaining,
    ) -> Result<(), Refused> {
        Ok(crate::account_admin::refuse_stranding(
            (current.role, current.active),
            (self.role, self.active),
            remaining,
        )?)
    }
}

impl Patched {
    /// As [`Replacement::refuse_stranding`]: a patch changes the activation only.
    pub fn refuse_stranding(
        &self,
        current: &ProvisionedAccount,
        remaining: crate::account_admin::Remaining,
    ) -> Result<(), Refused> {
        Ok(crate::account_admin::refuse_stranding(
            (current.role, current.active),
            (current.role, self.active),
            remaining,
        )?)
    }
}

/// What a replacement writes. A display name or an address the document leaves out is cleared — the
/// replacement is the directory's whole description of the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub external_id: Option<String>,
    pub active: bool,
    pub role: Role,
    pub lowered_from: Option<String>,
    /// The audit sentence, and whether the sessions close with the write.
    pub outcome: ReplacementOutcome,
}

/// Which of the three entries a replacement records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplacementOutcome {
    /// A role change on an active account: its sessions close — an open one would keep what the directory
    /// just took away.
    RoleChanged {
        from: Role,
        to: Role,
    },
    /// Deactivated: out when the directory says so, not when the session happens to expire.
    Deactivated,
    Updated,
}

impl ReplacementOutcome {
    #[must_use]
    pub const fn closes_sessions(self) -> bool {
        !matches!(self, Self::Updated)
    }

    #[must_use]
    pub fn described(self, username: &str) -> String {
        match self {
            Self::RoleChanged { from, to } => format!(
                "SCIM changed the role of {username} from {from} to {to} and revoked its sessions"
            ),
            Self::Deactivated => {
                format!("SCIM deactivated account and revoked all active sessions for {username}")
            }
            Self::Updated => format!("SCIM updated account: {username}"),
        }
    }
}

/// `replaceUser`, decided on the account as the lock found it. `holder` is the account another binding of
/// `externalId` belongs to, read before; `link_privileged` is `vectispire.oidc.link-privileged-accounts`.
pub fn replace(
    current: &ProvisionedAccount,
    attributes: &UserAttributes,
    holder: Option<i64>,
    link_privileged: bool,
) -> Result<Replacement, Refused> {
    require_provisionable(&current.username, current.role)?;
    let now_active = attributes.active.unwrap_or(true);
    let role = grantable(attributes.role.as_deref(), current.role)?;
    let display_name = bounded(attributes.display_name.as_deref(), "displayName")?;
    let email = bounded(attributes.email.as_deref(), "emails")?;
    let mut external_id = current.external_id.clone();
    if let Some(requested) = bounded(attributes.external_id.as_deref(), "externalId")? {
        if current.external_id.is_none() && holder.is_some_and(|other| other != current.id) {
            return Err(Refused::ExternalIdTaken);
        }
        bind_once(current, &requested, link_privileged)?;
        external_id = Some(requested);
    }
    // Lowering stays the directory's to do — taking a privilege away must not wait for anybody — but the
    // account keeps what it held, for the binding: see `bind_once`.
    let lowered_from = if external_id.is_none()
        && current.lowered_from.is_none()
        && privileged(current.role)
        && !privileged(role)
    {
        Some(current.role.wire_name().to_owned())
    } else {
        current.lowered_from.clone()
    };
    let outcome = if role != current.role && now_active {
        ReplacementOutcome::RoleChanged {
            from: current.role,
            to: role,
        }
    } else if current.active && !now_active {
        ReplacementOutcome::Deactivated
    } else {
        ReplacementOutcome::Updated
    };
    Ok(Replacement {
        display_name,
        email,
        external_id,
        active: now_active,
        role,
        lowered_from,
        outcome,
    })
}

/// Sets the identity-provider subject once. **Rebinding it is how an account is taken over** — the next
/// OIDC sign-in with the new subject lands on it — and so is a first binding of an account that holds
/// something: a privileged one (unless the operator allows privileged linking), one with a local second
/// factor (never), one the directory has just lowered out of a privileged role (until an administrator sets
/// its role). A binding the account already has is not a binding, and passes.
fn bind_once(
    current: &ProvisionedAccount,
    requested: &str,
    link_privileged: bool,
) -> Result<(), ScimRefusal> {
    match &current.external_id {
        Some(bound) if bound != requested => Err(ScimRefusal::AlreadyBound),
        Some(_) => Ok(()),
        None if current.mfa_enabled => Err(ScimRefusal::SecondFactor),
        None if privileged(current.role) && !link_privileged => Err(ScimRefusal::Privileged),
        None => match &current.lowered_from {
            Some(held) if !link_privileged => Err(ScimRefusal::Lowered(held.clone())),
            _ => Ok(()),
        },
    }
}

/// What a patch writes: the activation and the display name, each as the operations left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patched {
    pub active: bool,
    pub display_name: Option<String>,
    /// Deactivated by this patch: the sessions close, and the entry says so — a patch that does not
    /// deactivate records nothing.
    pub deactivated: bool,
}

impl Patched {
    #[must_use]
    pub fn described(&self, username: &str) -> String {
        format!("SCIM deactivated account and revoked active sessions for {username}")
    }
}

/// `patchUser`: each operation in order — its `op` is not read: `path` `active` with a boolean, or a value
/// carrying `active` (a boolean) and `displayName` (a text, held to its column).
pub fn patch(
    current: &ProvisionedAccount,
    operations: &[PatchOperation],
) -> Result<Patched, Refused> {
    require_provisionable(&current.username, current.role)?;
    let mut active = current.active;
    let mut display_name = current.display_name.clone();
    for operation in operations {
        let path = operation.path.as_deref().unwrap_or_default().to_lowercase();
        match &operation.value {
            Some(Value::Bool(flag)) if path == "active" => active = *flag,
            Some(Value::Object(members)) => {
                if let Some(Value::Bool(flag)) = members.get("active") {
                    active = *flag;
                }
                if let Some(Value::String(name)) = members.get("displayName") {
                    display_name = bounded(Some(name), "displayName")?;
                }
            }
            _ => {}
        }
    }
    Ok(Patched {
        active,
        display_name,
        deactivated: current.active && !active,
    })
}
