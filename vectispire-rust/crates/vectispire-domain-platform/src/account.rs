//! What an account is named and what a password must be — parsed once, at the edge.
//!
//! A [`Username`] or a [`NewPassword`] that exists has passed its rule: code that holds one does not
//! check it again, and code that needs one cannot be handed a bare string by mistake.

use crate::password_policy::{self, ContextWord, PasswordContext};
use std::fmt;
use vectispire_kernel::secret::Secret;

/// A sign-in name: 2 to 64 of ASCII letters, digits, `.`, `_`, `-`.
///
/// **The grammar is also a security rule**: MySQL's collation reads past characters no account
/// name contains (U+00AD, U+200B…), so a typed name outside the grammar must open no account — it
/// is answered as an unknown one, before any lookup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Username(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidUsername {
    #[error("A username is required.")]
    Empty,
    #[error("Invalid username: 2 to 64 characters, letters, digits, \". _ -\".")]
    Grammar,
}

impl TryFrom<&str> for Username {
    type Error = InvalidUsername;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        if value.is_empty() {
            return Err(InvalidUsername::Empty);
        }
        let well_formed = (2..=64).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if well_formed {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidUsername::Grammar)
        }
    }
}

impl Username {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A password an account may be given. `Debug` never shows it.
///
/// **Only [`NewPassword::parse`] makes one**, and it needs the account's [`PasswordContext`]: there is no
/// `TryFrom<String>` a caller could reach for and skip the context words with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPassword(Secret);

/// Why a password is refused, **in the order the rules are applied** — the first that fails is the
/// answer: required, long enough, not common, not built on a context word, and for a change, not the
/// current one. None of the sentences repeats the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPassword {
    #[error("A password is required.")]
    Empty,
    #[error("The password must be at least {min} characters.", min = NewPassword::MIN_LENGTH)]
    TooShort,
    #[error(
        "This password is one of the most common passwords, the first an attacker tries: choose another one."
    )]
    Common,
    #[error(
        "The password is the account's username with only digits or symbols added: choose another one."
    )]
    BuiltOnUsername,
    #[error(
        "The password is this installation's name with only digits or symbols added: choose another one."
    )]
    BuiltOnBrand,
    #[error(
        "The password is the product's name, Vectispire, with only digits or symbols added: choose another one."
    )]
    BuiltOnProduct,
    #[error("The new password is the same as the old one.")]
    Unchanged,
    /// On the operator's list of breached passwords (`VECTISPIRE_BREACHED_PASSWORDS_FILE`), checked by the
    /// server after every rule above: the list is a file, read where the password is set.
    #[error(
        "This password appears in a known data breach, so attackers already try it: choose another one."
    )]
    Breached,
    /// The embedded list did not inflate: fails closed, a 500 — never a password let through unchecked.
    #[error("The list of common passwords could not be read.")]
    ListUnavailable,
    /// The breached-password file could not be read: fails closed as [`Self::ListUnavailable`] does.
    #[error("The list of breached passwords could not be read.")]
    BreachListUnavailable,
}

impl InvalidPassword {
    /// The problem's `code`, one per rule, so the screen names the rule in the reader's language (Java
    /// answers every one `invalid-request` with an English sentence). `None` for the list that could not
    /// be read, which is no refusal of the password but a 500.
    #[must_use]
    pub fn code(self) -> Option<&'static str> {
        match self {
            Self::Empty => Some("password-required"),
            Self::TooShort => Some("password-too-short"),
            Self::Common => Some("password-too-common"),
            Self::BuiltOnUsername => Some("password-built-on-username"),
            Self::BuiltOnBrand => Some("password-built-on-brand"),
            Self::BuiltOnProduct => Some("password-built-on-product"),
            Self::Unchanged => Some("password-unchanged"),
            Self::Breached => Some("password-breached"),
            Self::ListUnavailable | Self::BreachListUnavailable => None,
        }
    }
}

impl From<ContextWord> for InvalidPassword {
    fn from(word: ContextWord) -> Self {
        match word {
            ContextWord::Username => Self::BuiltOnUsername,
            ContextWord::Brand => Self::BuiltOnBrand,
            ContextWord::Product => Self::BuiltOnProduct,
        }
    }
}

impl NewPassword {
    /// Counted in UTF-16 units, as the Java control plane counts them: one rule for one database.
    pub const MIN_LENGTH: usize = 12;

    /// A password for the account `context` names: required, long enough, not on the common list, not
    /// built on a context word — in that order.
    pub fn parse(
        candidate: impl Into<Secret>,
        context: &PasswordContext<'_>,
    ) -> Result<Self, InvalidPassword> {
        let candidate: Secret = candidate.into();
        let typed = candidate.expose();
        if typed.is_empty() {
            return Err(InvalidPassword::Empty);
        }
        if typed.encode_utf16().count() < Self::MIN_LENGTH {
            return Err(InvalidPassword::TooShort);
        }
        match password_policy::is_common(typed) {
            None => return Err(InvalidPassword::ListUnavailable),
            Some(true) => return Err(InvalidPassword::Common),
            Some(false) => {}
        }
        if let Some(word) = context.built_on(typed) {
            return Err(word.into());
        }
        Ok(Self(candidate))
    }

    /// A replacement for `current`: every rule of [`Self::parse`], then not the same.
    pub fn replacing(
        candidate: impl Into<Secret>,
        current: &str,
        context: &PasswordContext<'_>,
    ) -> Result<Self, InvalidPassword> {
        let password = Self::parse(candidate, context)?;
        if password.0 == Secret::new(current) {
            Err(InvalidPassword::Unchanged)
        } else {
            Ok(password)
        }
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }

    /// The password, to be hashed.
    #[must_use]
    pub fn into_secret(self) -> Secret {
        self.0
    }
}

/// The password an account proves itself with before it changes it. `Debug` never shows it.
///
/// **Checked against no rule**: a password set before a rule existed must still prove its owner. Only an empty
/// one is refused, and before the throttle: a form sent unfilled is not a guess, and must not be answered
/// "the current password is incorrect" nor spend a try of the account's budget. Java read an absent member as
/// `""` and answered exactly that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentPassword(Secret);

/// An empty current password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("The current password is required.")]
pub struct MissingCurrentPassword;

impl CurrentPassword {
    /// # Errors
    /// [`MissingCurrentPassword`] when nothing was typed.
    pub fn parse(typed: impl Into<Secret>) -> Result<Self, MissingCurrentPassword> {
        let typed: Secret = typed.into();
        if typed.is_empty() {
            Err(MissingCurrentPassword)
        } else {
            Ok(Self(typed))
        }
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }

    /// The password, to be verified.
    #[must_use]
    pub fn into_secret(self) -> Secret {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brand::Brand;

    #[test]
    fn a_current_password_is_anything_typed_and_never_shown() {
        assert_eq!(
            CurrentPassword::parse(String::new()),
            Err(MissingCurrentPassword)
        );
        // No rule: a short, old password still proves its owner; spaces are typed characters.
        let typed = CurrentPassword::parse(" ab".to_owned()).expect("typed");
        assert_eq!(typed.expose(), " ab");
        assert_eq!(format!("{typed:?}"), "CurrentPassword(<redacted>)");
        vectispire_kernel::secret::assert_redacted(&typed, " ab");
    }

    #[test]
    fn usernames_follow_the_grammar() {
        assert!(Username::try_from("alice.b-2_x").is_ok());
        assert_eq!(Username::try_from(""), Err(InvalidUsername::Empty));
        assert_eq!(Username::try_from("a"), Err(InvalidUsername::Grammar));
        assert_eq!(
            Username::try_from("b\u{00AD}ob"),
            Err(InvalidUsername::Grammar),
            "what the collation would read past"
        );
        assert_eq!(
            Username::try_from("x".repeat(65).as_str()),
            Err(InvalidUsername::Grammar)
        );
    }

    #[test]
    fn passwords_are_refused_in_the_documented_order() {
        let brand = Brand::new(Some("Acme"));
        let context = PasswordContext::new(&brand, "laurent.boucher");
        let parse = |typed: &str| NewPassword::parse(typed.to_owned(), &context);
        assert_eq!(parse(""), Err(InvalidPassword::Empty));
        assert_eq!(parse("short"), Err(InvalidPassword::TooShort));
        // `vectispire` is common-looking and built on the product, but too short comes first.
        assert_eq!(parse("vectispire1"), Err(InvalidPassword::TooShort));
        assert_eq!(parse("Qwerty123456"), Err(InvalidPassword::Common));
        assert_eq!(parse("PASSWORD1234"), Err(InvalidPassword::Common));
        assert_eq!(
            parse("Laurent.Boucher-2026"),
            Err(InvalidPassword::BuiltOnUsername)
        );
        assert_eq!(parse("acme-acme-2026"), Err(InvalidPassword::BuiltOnBrand));
        assert_eq!(
            parse("Vectispire2026!"),
            Err(InvalidPassword::BuiltOnProduct)
        );
        assert_eq!(
            NewPassword::replacing("same passphrase", "same passphrase", &context),
            Err(InvalidPassword::Unchanged)
        );
        // A common password equal to the current one is answered as common: the list comes first.
        assert_eq!(
            NewPassword::replacing("qwerty123456", "qwerty123456", &context),
            Err(InvalidPassword::Common)
        );
        let ok = NewPassword::replacing("a new passphrase", "old one", &context).expect("valid");
        assert_eq!(format!("{ok:?}"), "NewPassword(<redacted>)");
        assert!(parse("correct horse battery staple").is_ok());
        assert!(parse("my vectispire horse battery").is_ok());
    }

    #[test]
    fn no_refusal_repeats_the_password() {
        let brand = Brand::default();
        let context = PasswordContext::new(&brand, "admin");
        for typed in ["qwerty123456", "admin2026!!!!", "Vectispire2026!"] {
            let refused = NewPassword::parse(typed.to_owned(), &context).expect_err(typed);
            assert!(refused.code().is_some(), "{typed}");
            assert!(!refused.to_string().contains(typed), "{refused}");
        }
    }
}
