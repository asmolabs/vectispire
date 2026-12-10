//! Single sign-on — who the identity provider says somebody is, and whether that opens an account here.
//! Java's `ExternalIdentityService`, `FederatedSecondFactorPolicy` and `SignInMethodPolicy`.
//!
//! **The provider authenticates; Vectispire still issues the session.** It answers one question — who is
//! this — and everything downstream reads the same session row a password opens. So signing on is not
//! authorization: an identity no account here is bound to opens nothing, and the first binding of an
//! account to a subject is held to rules, because **a claim is whatever the realm lets people write** —
//! in a realm with self-registration anybody can call themselves `admin`:
//!
//! - **a verified email only, unless the operator states that the realm controls usernames**
//!   (`VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES`): a `preferred_username` is whatever the realm lets a person
//!   choose, while an address the provider verified is one they own. Java linked by `preferred_username`
//!   first, on by default;
//! - no unverified email used as the name;
//! - the name must be the account's, accent for accent — MySQL's collation finds `admin` for `ádmin`;
//! - no privileged account bound on a claim unless the operator allows it
//!   (`VECTISPIRE_OIDC_LINK_PRIVILEGED_ACCOUNTS`), nor one the directory lowered out of a privileged role;
//! - never an account with a local second factor: a sign-on skips the local TOTP, so binding it by name
//!   would trade the factor its owner enrolled for a claim somebody else may have written;
//! - and nothing at all on a claim when the operator switched it off (`VECTISPIRE_OIDC_LINK_BY_CLAIM`).
//!
//! Once bound, the subject is the only thing that matters: a rename changes nothing, and a binding is
//! never moved.
//!
//! The string rules (`String.trim`, `toLowerCase(Locale.ROOT)`) are proven against the JVM
//! (`parity/Oidc.java`, `tests/java_parity_oidc.rs`).

pub mod id_token;

use crate::role::Role;
use crate::session::Assurance;
use std::collections::BTreeSet;
use vectispire_kernel::text::{is_java_blank, java_trim};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Why a sign-on was refused, as the code the sign-in screen translates — `?sso=refused&reason=…`.
    /// **A code, never a sentence**: the sentence used to travel in the redirect, and the screen displayed
    /// whatever a link said in Vectispire's own words.
    pub enum Refusal {
        NoSubject => "no_subject",
        NoAccount => "no_account",
        AlreadyLinked => "already_linked",
        Privileged => "privileged",
        NoUsername => "no_username",
        UnverifiedEmail => "unverified_email",
        Deactivated => "deactivated",
        /// Java's, when the principal was not an OpenID one: an ID token is always read here, so nothing
        /// produces it — the screen still translates it.
        NoIdentity => "no_identity",
        MfaRequired => "mfa_required",
        LocalMfa => "local_mfa",
        /// Linking by a verified email only, and the provider stated none.
        NoVerifiedEmail => "no_verified_email",
    }
}

/// A sign-on refused: the audit entry's sentence (Java's, word for word) and the screen's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignOnRefused {
    #[error("The identity provider returned no usable subject.")]
    NoSubject,
    #[error(
        "No account is linked to this identity, and linking by name is switched off (vectispire.oidc.link-by-claim). Only an account provisioning bound to it signs in."
    )]
    NotLinked,
    #[error(
        "No Vectispire account matches this identity. An administrator has to create it first."
    )]
    NoAccount,
    #[error(
        "This account is already linked to a different identity, and a link is never moved: a new identity signs in to a new account."
    )]
    AlreadyLinked,
    #[error(
        "This account is protected by its own second factor, so it is not linked by name. Sign in with its password and code; to sign on through the provider, its owner turns the second factor off first."
    )]
    LocalMfa,
    #[error(
        "This account holds a privileged role, so it is not linked by name. Sign in with its password; to sign on through the provider, an administrator grants the role to an account the provider is linked to."
    )]
    Privileged,
    #[error(
        "This account held a privileged role until the directory lowered it, so it is not linked by name until an administrator sets its role."
    )]
    Lowered,
    #[error("This account is deactivated.")]
    Deactivated,
    #[error("The identity provider returned no username to match an account on.")]
    NoUsername,
    #[error(
        "The identity provider returned no username, and an email address it has not verified."
    )]
    UnverifiedEmail,
    #[error(
        "The identity provider stated no second factor for this sign-on, and this deployment requires one."
    )]
    MfaRequired,
    #[error(
        "This account is an administrator's, and an administrator signs in with a second factor: the identity provider stated none for this sign-on."
    )]
    AdministratorWithoutSecondFactor,
    #[error(
        "The identity provider returned no email address it has verified, and an account is linked by a verified email only unless the realm controls usernames (vectispire.oidc.realm-controls-usernames)."
    )]
    NoVerifiedEmail,
}

impl SignOnRefused {
    /// The code the screen translates.
    #[must_use]
    pub const fn code(self) -> Refusal {
        match self {
            Self::NoSubject => Refusal::NoSubject,
            Self::NotLinked | Self::NoAccount => Refusal::NoAccount,
            Self::AlreadyLinked => Refusal::AlreadyLinked,
            Self::LocalMfa => Refusal::LocalMfa,
            Self::Privileged | Self::Lowered => Refusal::Privileged,
            Self::Deactivated => Refusal::Deactivated,
            Self::NoUsername => Refusal::NoUsername,
            Self::UnverifiedEmail => Refusal::UnverifiedEmail,
            Self::MfaRequired | Self::AdministratorWithoutSecondFactor => Refusal::MfaRequired,
            Self::NoVerifiedEmail => Refusal::NoVerifiedEmail,
        }
    }

    /// The audit entry's description: `Single sign-on refused: <sentence>`.
    #[must_use]
    pub fn audited(self) -> String {
        format!("Single sign-on refused: {self}")
    }
}

/// The provider's `sub`, stable for the life of the account — `t_user.keycloak_id`. Not blank, and at
/// most 255 characters, the column's size and OpenID Connect's own bound on it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject(String);

impl Subject {
    /// Java's `subject == null || subject.isBlank()` refusal; the issuer must be present too, and is not
    /// part of the lookup.
    ///
    /// # Errors
    /// [`SignOnRefused::NoSubject`].
    pub fn parse(subject: Option<&str>, issuer: Option<&str>) -> Result<Self, SignOnRefused> {
        match (subject, issuer) {
            (Some(subject), Some(issuer))
                if !is_java_blank(subject)
                    && !is_java_blank(issuer)
                    && subject.encode_utf16().count() <= 255 =>
            {
                Ok(Self(subject.to_owned()))
            }
            _ => Err(SignOnRefused::NoSubject),
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What the provider said about the person, as far as binding an account goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claimed {
    /// `preferred_username`.
    pub username: Option<String>,
    /// `email`, used only when `email_verified` and no username came.
    pub email: Option<String>,
    /// `email_verified`; absent reads as false.
    pub email_verified: bool,
}

/// The name an account is looked up by on a first sign-on: the claim, trimmed and lowered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedName(String);

impl Claimed {
    /// The name an account is looked up by, `String.trim` and `toLowerCase(Locale.ROOT)`: under
    /// [`LinkClaim::Username`] Java's `nameToMatch` — the username, else a verified email; under
    /// [`LinkClaim::VerifiedEmail`] the verified email alone, whatever username came with it.
    ///
    /// # Errors
    /// [`LinkClaim::Username`]: [`SignOnRefused::NoUsername`] with neither, [`SignOnRefused::UnverifiedEmail`]
    /// with only an unverified address. [`LinkClaim::VerifiedEmail`]: [`SignOnRefused::NoVerifiedEmail`]
    /// without a verified address.
    pub fn name_to_match(&self, claim: LinkClaim) -> Result<ClaimedName, SignOnRefused> {
        let username = java_trim(self.username.as_deref().unwrap_or_default());
        if claim == LinkClaim::Username && !username.is_empty() {
            return Ok(ClaimedName(username.to_lowercase()));
        }
        let email = java_trim(self.email.as_deref().unwrap_or_default());
        if !email.is_empty() && self.email_verified {
            return Ok(ClaimedName(email.to_lowercase()));
        }
        Err(match claim {
            LinkClaim::VerifiedEmail => SignOnRefused::NoVerifiedEmail,
            LinkClaim::Username if email.is_empty() => SignOnRefused::NoUsername,
            LinkClaim::Username => SignOnRefused::UnverifiedEmail,
        })
    }
}

/// Which claim a first sign-on looks an account up by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkClaim {
    /// An email address the provider verified, matched against the account's username — the default. A realm
    /// with self-registration, or one letting people edit their profile, lets anybody choose `admin` as their
    /// `preferred_username`; it does not let them verify an address they do not own.
    VerifiedEmail,
    /// `preferred_username`, else a verified email — Java's rule — for a realm whose usernames only its
    /// administrators set: `VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES`.
    Username,
}

impl ClaimedName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// **The collation found it; the name has to agree too.** MySQL's default collation answers
    /// `admin` for `ádmin` — a different identity, registered to look the same. Only case is forgiven.
    #[must_use]
    pub fn is_name_of(&self, username: &str) -> bool {
        username.to_lowercase() == self.0
    }
}

/// The operator's linking switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkRules {
    /// `vectispire.oidc.link-by-claim`: whether any account is bound on its first sign-on by a claim.
    pub by_claim: bool,
    /// Which claim: a verified email unless `vectispire.oidc.realm-controls-usernames` says the realm's
    /// usernames can be trusted.
    pub claim: LinkClaim,
    /// `vectispire.oidc.link-privileged-accounts`: whether a privileged account may be.
    pub privileged: bool,
}

impl Default for LinkRules {
    fn default() -> Self {
        Self {
            by_claim: true,
            claim: LinkClaim::VerifiedEmail,
            privileged: false,
        }
    }
}

impl LinkRules {
    /// Each switch is legitimate alone; together they bind an administrator, a CISO or the governor to
    /// whoever first signs on under its name. Said at every start so that it stays a choice somebody sees.
    #[must_use]
    pub const fn warrant_a_warning(self) -> bool {
        self.by_claim && self.privileged
    }
}

/// An account as the binding reads it, under its row's lock.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    pub external_id: Option<&'a str>,
    pub mfa_enabled: bool,
    pub role: Role,
    /// `scim_lowered_from`: lowered out of a privileged role by the directory while unbound.
    pub lowered_from: Option<&'a str>,
    pub active: bool,
}

/// What a first sign-on does to the account it found by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// Bound to this very subject already — a concurrent first sign-on of the same identity got there
    /// first, under the same lock.
    Already,
    /// Bound now.
    New,
}

impl Candidate<'_> {
    /// **An administrator signs on with the provider's second factor, or not at all** (ASVS V6.3.3). A
    /// sign-on skips the local TOTP by design — the provider authenticates —, so a local factor enrolled
    /// later would never be asked for on this way in: the provider's statement is the only second factor
    /// a federated session can carry. Asked before anything is bound.
    ///
    /// # Errors
    /// [`SignOnRefused::AdministratorWithoutSecondFactor`].
    pub const fn admits(&self, stated: Assurance) -> Result<(), SignOnRefused> {
        match (self.role.is_administrative(), stated) {
            (true, Assurance::Password) => Err(SignOnRefused::AdministratorWithoutSecondFactor),
            _ => Ok(()),
        }
    }

    /// An account bound to the subject: it signs in while it is active. **A deactivated account stays
    /// out, whatever the realm says** — otherwise disabling an account would mean nothing for those that
    /// sign on, which is all of them once single sign-on is on.
    ///
    /// # Errors
    /// [`SignOnRefused::Deactivated`].
    pub const fn signs_in(&self) -> Result<(), SignOnRefused> {
        if self.active {
            Ok(())
        } else {
            Err(SignOnRefused::Deactivated)
        }
    }

    /// Java's `bind`, past the lookup: whether this account, found by the claimed name, may be bound to
    /// `subject` — in Java's order of refusals.
    ///
    /// # Errors
    /// The refusal, nothing bound.
    pub fn may_link(&self, subject: &Subject, rules: LinkRules) -> Result<Link, SignOnRefused> {
        match self.external_id {
            Some(bound) if bound == subject.as_str() => {
                return self.signs_in().map(|()| Link::Already);
            }
            Some(_) => return Err(SignOnRefused::AlreadyLinked),
            None => {}
        }
        if self.mfa_enabled {
            return Err(SignOnRefused::LocalMfa);
        }
        if self.role.is_privileged() && !rules.privileged {
            return Err(SignOnRefused::Privileged);
        }
        if self.lowered_from.is_some() && !rules.privileged {
            return Err(SignOnRefused::Lowered);
        }
        self.signs_in().map(|()| Link::New)
    }
}

/// The groups claim, as the reconciliation reads it: each name `String.trim`med, a blank one skipped.
/// **Absent or empty is not a revocation**: a forgotten mapper reads as a configuration failure, not as
/// "this person is in no team" — `None` then, and nothing is reconciled.
#[must_use]
pub fn claimed_groups(groups: Option<&[String]>) -> Option<Vec<String>> {
    let groups = groups.filter(|g| !g.is_empty())?;
    Some(
        groups
            .iter()
            .filter(|name| !is_java_blank(name))
            .map(|name| java_trim(name).to_owned())
            .collect(),
    )
}

/// What the provider states about the second factor of a sign-on, and whether that is enough.
///
/// **A federated session skips Vectispire's own TOTP, by design**: delegating authentication delegates
/// the second factor with it. But "the provider handles MFA" was an assumption nobody could check, so
/// the provider now says what it did — RFC 8176's `amr` values, or an `acr` level the operator names —,
/// that is written into the audit entry of every federated sign-in, and a deployment that requires it
/// refuses a sign-on that does not carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondFactorPolicy {
    required: bool,
    amr: BTreeSet<String>,
    acr: BTreeSet<String>,
}

/// `vectispire.oidc.mfa-amr`'s default.
pub const DEFAULT_MFA_AMR: &str = "mfa,otp,hwk,fido";

impl Default for SecondFactorPolicy {
    fn default() -> Self {
        Self::new(false, DEFAULT_MFA_AMR, "")
    }
}

impl SecondFactorPolicy {
    /// `vectispire.oidc.require-mfa`, `mfa-amr` and `mfa-acr`, each list comma-separated.
    #[must_use]
    pub fn new(required: bool, amr: &str, acr: &str) -> Self {
        Self {
            required,
            amr: values(amr),
            acr: values(acr),
        }
    }

    /// The evidence the token carries, for the audit entry: `amr=otp,pwd` (the values as the token
    /// spells them), `acr=gold`, or `None` when it states no second factor.
    #[must_use]
    pub fn evidence(&self, amr: Option<&[String]>, acr: Option<&str>) -> Option<String> {
        let methods = amr.unwrap_or_default();
        let by_method = methods.iter().any(|m| self.amr.contains(&normalized(m)));
        let by_level = acr.is_some_and(|level| self.acr.contains(&normalized(level)));
        if by_method {
            Some(format!("amr={}", methods.join(",")))
        } else if by_level {
            Some(format!("acr={}", acr.unwrap_or_default()))
        } else {
            None
        }
    }

    /// What the sign-on proved, for the session it opens: a second factor only when the token states one.
    #[must_use]
    pub fn assurance(&self, amr: Option<&[String]>, acr: Option<&str>) -> Assurance {
        Assurance::from_flag(self.evidence(amr, acr).is_some())
    }

    /// The audit entry's words on the second factor, or the refusal when one is required and none stated.
    ///
    /// # Errors
    /// [`SignOnRefused::MfaRequired`].
    pub fn require(
        &self,
        amr: Option<&[String]>,
        acr: Option<&str>,
    ) -> Result<String, SignOnRefused> {
        match self.evidence(amr, acr) {
            Some(found) => Ok(format!("second factor stated by the provider ({found})")),
            None if self.required => Err(SignOnRefused::MfaRequired),
            None => Ok("no second factor stated by the provider".to_owned()),
        }
    }
}

fn values(configured: &str) -> BTreeSet<String> {
    configured
        .split(',')
        .map(normalized)
        .filter(|v| !v.is_empty())
        .collect()
}

fn normalized(value: &str) -> String {
    java_trim(value).to_lowercase()
}

/// Which ways in this deployment accepts — Java's `SignInMethodPolicy`.
///
/// **`VECTISPIRE_PASSWORD_LOGIN=false` closes the password door**, and single sign-on then carries
/// whatever the realm requires. **Honoured only when a provider is configured**: closing the only door
/// that works would lock everybody out of a security tool, and the person best placed to notice is the
/// one who can no longer sign in. The way back is an operator's act on the host — the variable and a
/// restart —, never a button, which the attacker this setting stops would reach too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInMethods {
    single_sign_on: bool,
    password: bool,
}

impl SignInMethods {
    #[must_use]
    pub const fn new(single_sign_on: bool, password_requested: bool) -> Self {
        Self {
            single_sign_on,
            password: password_requested || !single_sign_on,
        }
    }

    /// Whether a password may be exchanged for a session at all.
    #[must_use]
    pub const fn password_allowed(self) -> bool {
        self.password
    }

    #[must_use]
    pub const fn single_sign_on(self) -> bool {
        self.single_sign_on
    }

    /// Asked for no password with no provider behind it: refused, and to be said loudly at start.
    #[must_use]
    pub const fn refused_to_close_the_only_door(self, password_requested: bool) -> bool {
        !password_requested && !self.single_sign_on
    }
}

impl Default for SignInMethods {
    fn default() -> Self {
        Self::new(false, true)
    }
}

/// The audit entry of a password sign-in refused because the deployment accepts single sign-on only.
pub const PASSWORD_DISABLED_AUDITED: &str = "Password sign-in is disabled on this deployment";

/// The answer to a password sign-in on such a deployment.
pub const PASSWORD_DISABLED: &str = "Password sign-in is disabled here. Use single sign-on.";

/// `Signed in through <issuer>, <second factor>` — a federated sign-in's audit entry.
#[must_use]
pub fn signed_in_through(issuer: &str, second_factor: &str) -> String {
    format!("Signed in through {issuer}, {second_factor}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(s: &str) -> Subject {
        Subject::parse(Some(s), Some("https://idp.example/realms/v"))
            .unwrap_or_else(|_| Subject(String::new()))
    }

    fn plain() -> Candidate<'static> {
        Candidate {
            external_id: None,
            mfa_enabled: false,
            role: Role::User,
            lowered_from: None,
            active: true,
        }
    }

    /// `ExternalIdentityServiceTest`, the rules after the lookup, in Java's order.
    #[test]
    fn a_first_binding_is_held_to_the_rules() {
        let sub = subject("sub-1");
        let rules = LinkRules::default();
        assert_eq!(plain().may_link(&sub, rules), Ok(Link::New));
        assert_eq!(
            Candidate {
                external_id: Some("sub-2"),
                ..plain()
            }
            .may_link(&sub, rules),
            Err(SignOnRefused::AlreadyLinked)
        );
        assert_eq!(
            Candidate {
                external_id: Some("sub-1"),
                ..plain()
            }
            .may_link(&sub, rules),
            Ok(Link::Already)
        );
        // A local second factor is never traded for a claim, whatever the setting.
        let trusting = LinkRules {
            by_claim: true,
            claim: LinkClaim::Username,
            privileged: true,
        };
        assert_eq!(
            Candidate {
                mfa_enabled: true,
                role: Role::Admin,
                ..plain()
            }
            .may_link(&sub, trusting),
            Err(SignOnRefused::LocalMfa)
        );
        for role in Role::ALL.iter().copied() {
            let found = Candidate { role, ..plain() };
            let expected = if role == Role::User {
                Ok(Link::New)
            } else {
                Err(SignOnRefused::Privileged)
            };
            assert_eq!(found.may_link(&sub, rules), expected, "{role}");
            assert_eq!(found.may_link(&sub, trusting), Ok(Link::New), "{role}");
        }
        assert_eq!(
            Candidate {
                lowered_from: Some("CISO"),
                ..plain()
            }
            .may_link(&sub, rules),
            Err(SignOnRefused::Lowered)
        );
        assert_eq!(
            Candidate {
                lowered_from: Some("CISO"),
                ..plain()
            }
            .may_link(&sub, trusting),
            Ok(Link::New)
        );
        assert_eq!(
            Candidate {
                active: false,
                ..plain()
            }
            .may_link(&sub, rules),
            Err(SignOnRefused::Deactivated)
        );
        assert_eq!(SignOnRefused::Lowered.code(), Refusal::Privileged);
        // An administrator signs on with the provider's second factor; nobody else needs it here.
        for role in Role::ALL.iter().copied() {
            let found = Candidate { role, ..plain() };
            assert_eq!(found.admits(Assurance::SecondFactor), Ok(()), "{role}");
            let expected = if role.is_administrative() {
                Err(SignOnRefused::AdministratorWithoutSecondFactor)
            } else {
                Ok(())
            };
            assert_eq!(found.admits(Assurance::Password), expected, "{role}");
        }
        assert_eq!(
            SignOnRefused::AdministratorWithoutSecondFactor.code(),
            Refusal::MfaRequired
        );
        assert_eq!(SignOnRefused::NotLinked.code().wire_name(), "no_account");
    }

    /// By default a first sign-on is linked by a verified email only: a `preferred_username` names an account
    /// only where the operator states that the realm controls usernames.
    #[test]
    fn a_username_links_only_where_the_realm_controls_it() {
        let claims = |username: Option<&str>, email: Option<&str>, verified: bool| Claimed {
            username: username.map(str::to_owned),
            email: email.map(str::to_owned),
            email_verified: verified,
        };
        let name =
            |claimed: &Claimed, claim| claimed.name_to_match(claim).map(|n| n.as_str().to_owned());
        let admin = claims(Some("admin"), None, false);
        assert_eq!(
            name(&admin, LinkClaim::VerifiedEmail),
            Err(SignOnRefused::NoVerifiedEmail),
            "a chosen username names nothing by default"
        );
        assert_eq!(name(&admin, LinkClaim::Username).as_deref(), Ok("admin"));
        let both = claims(Some("admin"), Some(" Alice@Example.org "), true);
        assert_eq!(
            name(&both, LinkClaim::VerifiedEmail).as_deref(),
            Ok("alice@example.org"),
            "the verified address, not the username beside it"
        );
        assert_eq!(name(&both, LinkClaim::Username).as_deref(), Ok("admin"));
        assert_eq!(
            name(
                &claims(None, Some("alice@example.org"), false),
                LinkClaim::VerifiedEmail
            ),
            Err(SignOnRefused::NoVerifiedEmail)
        );
        assert_eq!(LinkRules::default().claim, LinkClaim::VerifiedEmail);
        assert_eq!(
            SignOnRefused::NoVerifiedEmail.code().wire_name(),
            "no_verified_email"
        );
    }

    #[test]
    fn a_subject_is_required_and_bounded() {
        assert_eq!(
            Subject::parse(Some("  "), Some("i")),
            Err(SignOnRefused::NoSubject)
        );
        assert_eq!(
            Subject::parse(Some("s"), Some("")),
            Err(SignOnRefused::NoSubject)
        );
        assert_eq!(
            Subject::parse(None, Some("i")),
            Err(SignOnRefused::NoSubject)
        );
        assert!(Subject::parse(Some(&"s".repeat(255)), Some("i")).is_ok());
        assert_eq!(
            Subject::parse(Some(&"s".repeat(256)), Some("i")),
            Err(SignOnRefused::NoSubject)
        );
    }

    #[test]
    fn an_empty_groups_claim_revokes_nothing() {
        assert_eq!(claimed_groups(None), None);
        assert_eq!(claimed_groups(Some(&[])), None);
        assert_eq!(
            claimed_groups(Some(&[
                " AppSec ".to_owned(),
                "\u{2003}".to_owned(),
                "x".to_owned()
            ])),
            Some(vec!["AppSec".to_owned(), "x".to_owned()])
        );
    }

    /// `SignInMethodPolicyTest`.
    #[test]
    fn the_password_door_closes_only_behind_a_provider() {
        assert!(SignInMethods::new(false, true).password_allowed());
        assert!(SignInMethods::new(true, true).password_allowed());
        assert!(!SignInMethods::new(true, false).password_allowed());
        let alone = SignInMethods::new(false, false);
        assert!(alone.password_allowed(), "the only door stays open");
        assert!(alone.refused_to_close_the_only_door(false));
    }
}
