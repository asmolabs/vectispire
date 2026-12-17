//! SCIM 2.0 provisioning (RFC 7643, 7644) — what an identity provider may do to accounts and teams, Java's
//! `ScimProvisioningService` and the two controllers' readings, written as rules over typed values.
//!
//! **An external contract**: identity providers (Okta, Entra ID, Ping) call `/scim/v2/Users` and `/Groups`.
//! The bodies are read as Spring Boot 4.1's Jackson 3 mapper reads the DTO records ([`document`], measured on
//! Jackson 3.1.5), the answers are written as those records serialise ([`wire`]), and every sentence is
//! Java's. The string rules a stored or looked-up value goes through — `String.trim`, `isBlank`,
//! `toLowerCase(Locale.ROOT)`, the filter's regular expression, `Long.parseLong` — are proven by the JVM
//! (`parity/Scim.java`, `tests/java_parity_scim.rs`).
//!
//! **What the directory may not do**, each limit Java's and each with the defect that put it there:
//! an administrative account is not the directory's to change ([`Protected`]); it grants no privileged
//! role — none that administers, approves, or sees the whole estate ([`grantable`]); an absent role leaves the role as it is; `externalId` is
//! bound once, never to a privileged account, one with a local second factor, or one the directory has just
//! lowered out of a privileged role ([`provisioning::Replacement`]); a role change and a deactivation close
//! the sessions.
//!
//! **SCIM's memberships are marked as SCIM's** (`origin = 'scim'`): the OIDC claim's reconciliation removes
//! only its own, and the directory's would otherwise be carried away by the first sign-in.

mod document;
mod filter;
mod groups;
mod provisioning;
pub mod wire;

#[cfg(test)]
mod tests;

pub use document::{GroupDocument, PatchDocument, PatchOperation, Unreadable, UserDocument};
pub use filter::{InvalidFilter, UserFilter};
pub use groups::{
    GroupMember, GroupName, GroupStep, MemberRef, ProvisionedGroup, group_steps, replacement_name,
};
pub use provisioning::{
    NewProvisionedAccount, Patched, ProvisionedAccount, Refused, Replacement, ReplacementOutcome,
    UserAttributes, grantable, patch, replace, username,
};

use crate::account::InvalidUsername;
use crate::paging::ListWindow;
use crate::role::Role;

/// Who acted, in the audit trail: the identity provider through its token. A space keeps it apart from
/// every account name (the username grammar has none), so a provisioning never reads as an account acting
/// on itself.
pub const ACTOR: &str = "SCIM provisioning";

/// Where the routes live, and what `Location` and `meta.location` start with — relative, as Java's
/// `URI.create` writes them.
pub const USERS_PATH: &str = "/scim/v2/Users";
pub const GROUPS_PATH: &str = "/scim/v2/Groups";

/// The media type every answer carries, and one of the two a body may be sent as.
pub const MEDIA_TYPE: &str = "application/scim+json";

/// The width of `display_name`, `email` and `keycloak_id`.
pub const IDENTITY_COLUMN: usize = 255;

/// The most resources a page answers: the figure every list route pages by.
pub const MAX_COUNT: u32 = ListWindow::MAX_LIMIT;

/// A refusal written for the directory, answered 400 in SCIM's error schema (Java's
/// `InvalidInputException`s): the sentences are part of the contract — a directory logs them against the
/// user it was provisioning.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScimRefusal {
    #[error(transparent)]
    Username(#[from] InvalidUsername),
    /// `BoundedText.within`: refused rather than cut — a truncated address is somebody else's, and a
    /// truncated external id binds the account to a subject that does not exist.
    #[error("The SCIM attribute {attribute} is longer than {max} characters.")]
    TooLong { attribute: &'static str, max: usize },
    #[error(
        "SCIM cannot grant the {0} role: roles that administer, approve or see the whole estate are granted in Vectispire."
    )]
    Ungrantable(Role),
    #[error(
        "externalId is immutable once set: this account is already bound to another identity-provider subject."
    )]
    AlreadyBound,
    #[error(
        "This account has a local second factor, so the directory does not bind it to an identity-provider subject. \
         Its owner turns the second factor off first, or the directory provisions a new account."
    )]
    SecondFactor,
    #[error(
        "This account holds a privileged role, so the directory does not bind it to an identity-provider subject. \
         Provision a new account and have an administrator grant it the role in Vectispire, or allow it with \
         vectispire.oidc.link-privileged-accounts."
    )]
    Privileged,
    #[error(
        "This account held the {0} role until the directory lowered it, so the directory does not bind it to an \
         identity-provider subject until an administrator sets its role in Vectispire."
    )]
    Lowered(String),
    #[error("Group displayName cannot be blank.")]
    GroupNameBlank,
    #[error("Group displayName must be a string.")]
    GroupNameNotText,
    #[error("Group members must be a list.")]
    MembersNotList,
}

/// An administrative account (ADMIN, SUPERUSER): the directory may read it, not change it — administered in
/// Vectispire, under the account screens' rules and audit. Answered 403 in SCIM's error schema.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The account \"{0}\" holds an administrative role and is administered in Vectispire, not through SCIM."
)]
pub struct Protected(pub String);

/// `requireProvisionable`: the account, or why the directory may not change it.
pub fn require_provisionable(username: &str, role: Role) -> Result<(), Protected> {
    if role.is_administrative() {
        Err(Protected(username.to_owned()))
    } else {
        Ok(())
    }
}

/// One page of a SCIM list, as RFC 7644 §3.4.2.4 pages it — **SCIM's rule, not [`ListWindow`]'s**: the RFC
/// does not let a provider refuse these two, so a `startIndex` below 1 is read as 1, a negative `count` as 0
/// (which answers the total alone), and a `count` past [`MAX_COUNT`] as [`MAX_COUNT`]. Asked neither, every
/// resource — a client written against 0.11.0 reads what it read; a `startIndex` alone answers every
/// resource from there. An identity provider answered 400 stops synchronising.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// The 1-based index of the first resource, as interpreted — what the answer's `startIndex` says.
    pub start_index: i32,
    from: usize,
    to: usize,
}

impl Page {
    #[must_use]
    pub fn of(total: usize, start_index: Option<i32>, count: Option<i32>) -> Self {
        let start = start_index.map_or(1, |index| index.max(1));
        let from = usize::try_from(start - 1).unwrap_or(0).min(total);
        let size = count.map_or(total, |count| {
            usize::try_from(count.clamp(0, i32::try_from(MAX_COUNT).unwrap_or(i32::MAX)))
                .unwrap_or(0)
        });
        Self {
            start_index: start,
            from,
            to: from.saturating_add(size).min(total),
        }
    }

    /// The resources this page holds, cut from every resource the request matched.
    #[must_use]
    pub fn cut<'a, T>(&self, all: &'a [T]) -> &'a [T] {
        all.get(self.from..self.to).unwrap_or_default()
    }
}
