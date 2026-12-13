//! A checklist's contact profiles and the accounts linked to them (decision 0044) — Java's
//! `ContactProfiles` and `ChecklistContactService`'s rules: a template's contact column names roles
//! (`PO/Arch`), each a profile a project links to one account, reminded of the lines still to fill in.

use super::text::normalize;
use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

/// The profile no person holds: the lines Vectispire measures itself.
pub const AUTOMATIC: &str = "AUTO";

/// A profile: its key, upper-cased as the route names it, and the column's own spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub key: String,
    pub label: String,
}

/// A profile's key: normalised, upper-cased; empty for a blank name or one holding a `/`.
#[must_use]
pub fn key_of(name: &str) -> String {
    let normalized = normalize(name);
    if normalized.is_empty() || normalized.contains('/') {
        return String::new();
    }
    normalized.to_uppercase()
}

/// The profiles one contact cell names, each once, the automatic one left out.
#[must_use]
pub fn of(contact: &str) -> Vec<Profile> {
    let mut named: Vec<Profile> = Vec::new();
    for part in contact.split('/') {
        let label = normalize(part);
        if label.is_empty() {
            continue;
        }
        let key = key_of(&label);
        if key != AUTOMATIC && !named.iter().any(|p| p.key == key) {
            named.push(Profile { key, label });
        }
    }
    named
}

/// The keys of the profiles one contact cell names — what a line carries as `profiles`, so that a screen
/// filters by the reminders' own split and never by one of its own, which would disagree with them on
/// `PO / BA`, on `Arch` against `ARCH` and on `AUTO`.
#[must_use]
pub fn keys_of(contact: &str) -> Vec<String> {
    of(contact).into_iter().map(|profile| profile.key).collect()
}

/// The profiles of every line, in their first appearance.
#[must_use]
pub fn of_all<'a>(contacts: impl IntoIterator<Item = &'a str>) -> Vec<Profile> {
    let mut named: Vec<Profile> = Vec::new();
    for contact in contacts {
        for profile in of(contact) {
            if !named.iter().any(|p| p.key == profile.key) {
                named.push(profile);
            }
        }
    }
    named
}

wire_enum! {
    /// Why the account linked to a profile would not be reminded.
    pub enum Gap {
        AccountGone => "account_gone",
        AccountInactive => "account_inactive",
        CannotFill => "cannot_fill",
        NoEmail => "no_email",
    }
}

/// The account a profile is linked to, as far as a reminder is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Linked<'a> {
    pub active: bool,
    /// A role that causes effects, and the whole project visible to it.
    pub fills: bool,
    pub email: Option<&'a str>,
}

impl Gap {
    /// What would keep the linked account from being reminded, in that order: gone, deactivated, unable to
    /// fill the checklist in, no address.
    #[must_use]
    pub fn of(account: Option<Linked<'_>>) -> Option<Self> {
        match account {
            None => Some(Self::AccountGone),
            Some(a) if !a.active => Some(Self::AccountInactive),
            Some(a) if !a.fills => Some(Self::CannotFill),
            Some(a) if a.email.is_none_or(|e| e.trim().is_empty()) => Some(Self::NoEmail),
            Some(_) => None,
        }
    }
}

/// What a caller who may not relink the account is told of any gap.
pub const NOT_REMINDED: &str = "not_reminded";

/// `AccountNames.displayNameOf`: the display name, unless blank or an address.
#[must_use]
pub fn display_name(display_name: Option<&str>, email: Option<&str>) -> Option<String> {
    let name = vectispire_kernel::text::java_strip(display_name?);
    if name.is_empty() {
        return None;
    }
    let looks_like_address = name.split_whitespace().any(|word| {
        let mut parts = word.split('@');
        let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let bad = |c: char| c == '<' || c == '>';
        !local.is_empty()
            && !local.contains(bad)
            && domain
                .split_once('.')
                .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !domain.contains(bad))
    });
    let is_email = email.is_some_and(|e| {
        vectispire_kernel::text::java_equals_ignore_case(
            name,
            vectispire_kernel::text::java_strip(e),
        )
    });
    (!looks_like_address && !is_email).then(|| name.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ContactView {
    pub profile: String,
    pub label: String,
    pub open_lines: usize,
    pub account_id: Option<i64>,
    pub account_name: Option<String>,
    pub warning: Option<String>,
    /// Whether the account linked is the caller's — an API key's owner as a session's: the lines a screen
    /// offers as "mine" are this profile's, those the weekly reminder names to the caller.
    pub mine: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ContactsView {
    pub project_id: i64,
    /// The newest revision, whose version named the profiles; `None` while the project has none.
    pub revision: Option<i64>,
    pub draft: bool,
    pub profiles: Vec<ContactView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub account_id: i64,
    pub name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_contact_cell_names_its_profiles_once() {
        let profiles = of(" PO / Arch/auto/po ");
        assert_eq!(
            profiles,
            vec![
                Profile {
                    key: "PO".to_owned(),
                    label: "PO".to_owned()
                },
                Profile {
                    key: "ARCH".to_owned(),
                    label: "Arch".to_owned()
                },
            ]
        );
        assert_eq!(key_of("a/b"), "");
        assert_eq!(keys_of("PO / BA"), vec!["PO".to_owned(), "BA".to_owned()]);
        assert_eq!(keys_of("Arch"), keys_of("ARCH"));
        assert!(keys_of(" auto ").is_empty());
        assert_eq!(display_name(Some(" Ada "), None).as_deref(), Some("Ada"));
        assert_eq!(display_name(Some("ada@example.org"), None), None);
        assert_eq!(display_name(Some("ADA"), Some("ada")), None);
    }
}

#[cfg(test)]
mod gap_tests {
    use super::{Gap, Linked};

    #[test]
    fn a_gap_is_named_in_the_order_a_reminder_meets_it() {
        let ready = Linked {
            active: true,
            fills: true,
            email: Some("a@example.org"),
        };
        assert_eq!(Gap::of(Some(ready)), None);
        assert_eq!(Gap::of(None), Some(Gap::AccountGone));
        let inactive = Linked {
            active: false,
            fills: false,
            ..ready
        };
        assert_eq!(Gap::of(Some(inactive)), Some(Gap::AccountInactive));
        let cannot = Linked {
            fills: false,
            email: None,
            ..ready
        };
        assert_eq!(Gap::of(Some(cannot)), Some(Gap::CannotFill));
        let blank = Linked {
            email: Some("  "),
            ..ready
        };
        assert_eq!(Gap::of(Some(blank)), Some(Gap::NoEmail));
    }
}
