//! The view an account reads the interface in: simplified, or everything — and the language it reads it in.
//!
//! **A view is not authorization.** It chooses which screens the menu offers; the server answers every route exactly as it did, whichever view the account keeps. So nothing
//! here is read by a guard, and a route must never be: a person who switches to the full view has gained no
//! right, and one who stays on the simplified view has lost none.

use crate::role::Role;
use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

wire_enum! {
    pub enum ViewMode {
        /// The few screens somebody who is not a security specialist needs, in plain words.
        Simplified => "simplified",
        /// Every screen the role is offered.
        Normal => "normal",
    }
}

impl ViewMode {
    /// The view an account opens on: **its own last choice, and until it made one, its role's**. Kept
    /// apart from the stored choice on purpose — an account that never chose follows its role when an
    /// administrator changes it (a plain account made CISO opens on everything), while one that chose
    /// keeps what it chose.
    #[must_use]
    pub const fn of(role: Role, chosen: Option<Self>) -> Self {
        match chosen {
            Some(view) => view,
            None if role.starts_simplified() => Self::Simplified,
            None => Self::Normal,
        }
    }

    /// What a summary written before the view existed is read as — the interface as it was.
    #[must_use]
    pub const fn unstated() -> Self {
        Self::Normal
    }

    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Simplified => Self::Normal,
            Self::Normal => Self::Simplified,
        }
    }
}

wire_enum! {
    /// The language the interface reads in. **A preference, never a right**, as the view is: no route
    /// answers differently for it, and an export or a report keeps its own `language` parameter.
    pub enum InterfaceLanguage {
        English => "en",
        French => "fr",
    }
}

impl InterfaceLanguage {
    /// What an installation that never chose opens in — the interface as it was before the setting.
    #[must_use]
    pub const fn unstated() -> Self {
        Self::English
    }

    /// The installation's default as `default_language` holds it — **a value nobody can name is read as the
    /// unstated default**, never refused: the sign-in page reads it before anyone is signed in, and a word
    /// written by a later version must not leave that page unable to open.
    #[must_use]
    pub fn of_setting(stored: Option<&str>) -> Self {
        stored
            .and_then(|word| Self::from_wire(word.trim()))
            .unwrap_or_else(Self::unstated)
    }
}

/// What the account's own language switch sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LanguageChoice {
    pub language: InterfaceLanguage,
}

/// What the account's own switch sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ViewChoice {
    pub view: ViewMode,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_language_falls_back_to_english_on_anything_it_cannot_name() {
        assert_eq!(
            InterfaceLanguage::of_setting(None),
            InterfaceLanguage::English
        );
        assert_eq!(
            InterfaceLanguage::of_setting(Some("")),
            InterfaceLanguage::English
        );
        assert_eq!(
            InterfaceLanguage::of_setting(Some("de")),
            InterfaceLanguage::English
        );
        assert_eq!(
            InterfaceLanguage::of_setting(Some(" fr ")),
            InterfaceLanguage::French
        );
    }

    /// The settings screen offers exactly the languages the interface knows, and defaults to the unstated one.
    #[test]
    fn the_setting_offers_the_interface_languages() {
        use crate::settings::catalogue::Setting;
        let spelled: Vec<&str> = InterfaceLanguage::ALL
            .iter()
            .map(|l| l.wire_name())
            .collect();
        assert_eq!(Setting::DefaultLanguage.choices(), Some(spelled.as_slice()));
        assert_eq!(
            InterfaceLanguage::from_wire(Setting::DefaultLanguage.default_value()),
            Some(InterfaceLanguage::unstated())
        );
    }

    #[test]
    fn an_account_that_never_chose_follows_its_role_and_one_that_chose_keeps_its_choice() {
        for role in [Role::User, Role::Developer] {
            assert_eq!(ViewMode::of(role, None), ViewMode::Simplified, "{role:?}");
            assert_eq!(ViewMode::of(role, Some(ViewMode::Normal)), ViewMode::Normal);
        }
        for role in [
            Role::Superuser,
            Role::Admin,
            Role::Ciso,
            Role::SecurityChampion,
            Role::Auditor,
            Role::AuditReader,
        ] {
            assert_eq!(ViewMode::of(role, None), ViewMode::Normal, "{role:?}");
            assert_eq!(
                ViewMode::of(role, Some(ViewMode::Simplified)),
                ViewMode::Simplified
            );
        }
    }
}
