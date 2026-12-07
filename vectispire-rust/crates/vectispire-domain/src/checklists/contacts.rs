//! A checklist's contact profiles and the accounts linked to them (decision 0044) — Java's
//! `ContactProfiles` and `ChecklistContactService`'s rules: a template's contact column names roles
//! (`PO/Arch`), each a profile a project links to one account, reminded of the lines still to fill in.

use super::text::normalize;
use serde::{Deserialize, Serialize};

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

/// What a caller who may not relink the account is told of any gap.
pub const NOT_REMINDED: &str = "not_reminded";

/// `AccountNames.displayNameOf`: the display name, unless blank or an address.
#[must_use]
pub fn display_name(display_name: Option<&str>, email: Option<&str>) -> Option<String> {
    let name = crate::text::java_strip(display_name?);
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
    let is_email = email
        .is_some_and(|e| crate::text::java_equals_ignore_case(name, crate::text::java_strip(e)));
    (!looks_like_address && !is_email).then(|| name.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactView {
    pub profile: String,
    pub label: String,
    pub open_lines: usize,
    pub account_id: Option<i64>,
    pub account_name: Option<String>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactsView {
    pub project_id: i64,
    /// The newest revision, whose version named the profiles; `None` while the project has none.
    pub revision: Option<i64>,
    pub draft: bool,
    pub profiles: Vec<ContactView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        assert_eq!(display_name(Some(" Ada "), None).as_deref(), Some("Ada"));
        assert_eq!(display_name(Some("ada@example.org"), None), None);
        assert_eq!(display_name(Some("ADA"), Some("ada")), None);
    }
}
