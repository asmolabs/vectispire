//! What an account is named and what a password must be — parsed once, at the edge.
//!
//! A [`Username`] or a [`NewPassword`] that exists has passed its rule: code that holds one does not
//! check it again, and code that needs one cannot be handed a bare string by mistake.

use std::fmt;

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
#[derive(Clone, PartialEq, Eq)]
pub struct NewPassword(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPassword {
    #[error("A password is required.")]
    Empty,
    #[error("The password must be at least {min} characters.", min = NewPassword::MIN_LENGTH)]
    TooShort,
    #[error("The new password is the same as the old one.")]
    Unchanged,
}

impl NewPassword {
    /// Counted in UTF-16 units, as the Java control plane counts them: one rule for one database.
    pub const MIN_LENGTH: usize = 12;

    /// A replacement for `current`: long enough, and not the same.
    pub fn replacing(candidate: String, current: &str) -> Result<Self, InvalidPassword> {
        let password = Self::try_from(candidate)?;
        if password.0 == current {
            Err(InvalidPassword::Unchanged)
        } else {
            Ok(password)
        }
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl TryFrom<String> for NewPassword {
    type Error = InvalidPassword;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty() {
            Err(InvalidPassword::Empty)
        } else if value.encode_utf16().count() < Self::MIN_LENGTH {
            Err(InvalidPassword::TooShort)
        } else {
            Ok(Self(value))
        }
    }
}

impl fmt::Debug for NewPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewPassword(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn passwords_are_long_enough_and_new() {
        assert_eq!(
            NewPassword::try_from(String::new()),
            Err(InvalidPassword::Empty)
        );
        assert_eq!(
            NewPassword::try_from("short".to_owned()),
            Err(InvalidPassword::TooShort)
        );
        assert_eq!(
            NewPassword::replacing("same passphrase".into(), "same passphrase"),
            Err(InvalidPassword::Unchanged)
        );
        let ok = NewPassword::replacing("a new passphrase".into(), "old one").expect("valid");
        assert_eq!(format!("{ok:?}"), "NewPassword(<redacted>)");
    }
}
