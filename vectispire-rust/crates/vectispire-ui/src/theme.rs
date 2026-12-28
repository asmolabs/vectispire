//! The colour theme and the accent: the system's theme or one the reader pinned, and one accent from a closed
//! list — both remembered by this browser.
//!
//! **Pure preferences, and the only things this interface keeps in `localStorage`**: never a credential
//! (`session.rs`), never anything the server said. They are read and written through `web_sys` with every
//! failure ignored — storage refused by a privacy setting, a quota, a value some other page wrote — so the
//! worst a broken store can do is forget the choice. Each is applied as an attribute on `<html>` the
//! stylesheet reads (`data-theme`, `data-accent`); no style is written inline (the CSP's `style-src` is
//! `'self'`).
//!
//! **The accents are a closed list, not a colour picker**: each one's pairs are measured at WCAG AA in both
//! themes by `tests/contrast.rs` before it is offered, and a colour the reader typed could be neither measured
//! nor written into the page without an inline style.

/// What the reader chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    /// `prefers-color-scheme` decides.
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    /// The three, in the order the segmented control shows them.
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    /// The stored spelling — `None` for the system's, which is stored as nothing.
    #[must_use]
    pub const fn stored(self) -> Option<&'static str> {
        match self {
            Self::System => None,
            Self::Light => Some("light"),
            Self::Dark => Some("dark"),
        }
    }

    /// Anything not written by [`Self::stored`] is the system's.
    #[must_use]
    pub fn read(stored: Option<&str>) -> Self {
        match stored {
            Some("light") => Self::Light,
            Some("dark") => Self::Dark,
            _ => Self::System,
        }
    }
}

/// The colour of the actions and of the selection. It changes nothing else: a severity or a status keeps its
/// colour whatever the accent, so that the same red means the same thing on every reader's screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Accent {
    #[default]
    Indigo,
    /// A clear blue, azure.
    Azur,
    Teal,
    Violet,
    Graphite,
}

impl Accent {
    /// Every accent offered, in the picker's order — the list `tests/contrast.rs` measures.
    pub const ALL: [Self; 5] = [
        Self::Indigo,
        Self::Azur,
        Self::Teal,
        Self::Violet,
        Self::Graphite,
    ];

    /// The stored spelling, which is also the `data-accent` value — `None` for the default, stored as nothing so
    /// that the stylesheet's `:root` alone describes it.
    #[must_use]
    pub const fn stored(self) -> Option<&'static str> {
        match self {
            Self::Indigo => None,
            Self::Azur => Some("azur"),
            Self::Teal => Some("teal"),
            Self::Violet => Some("violet"),
            Self::Graphite => Some("graphite"),
        }
    }

    /// Anything not written by [`Self::stored`] is the default.
    #[must_use]
    pub fn read(stored: Option<&str>) -> Self {
        Self::ALL
            .into_iter()
            .find(|accent| accent.stored().is_some() && accent.stored() == stored)
            .unwrap_or_default()
    }
}

const THEME_KEY: &str = "vectispire.theme";
const ACCENT_KEY: &str = "vectispire.accent";
const MENU_KEY: &str = "vectispire.menu";
const PAGE_SIZE_KEY: &str = "vectispire.page-size";

/// The rows a list shows: the size this browser last picked in any pager, if this list offers it, else its
/// own `default`. One choice for every list — a reader who wants 100 rows wants them everywhere, and a list that
/// offers other sizes (the ASVS grid's 12) keeps its own until the reader picks one of them there.
#[must_use]
pub fn page_size(sizes: &[usize], default: usize) -> usize {
    stored(PAGE_SIZE_KEY)
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|size| sizes.contains(size))
        .unwrap_or(default)
}

/// Remembers the size just picked in a pager, for the next list and the next visit.
pub fn keep_page_size(size: usize) {
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(PAGE_SIZE_KEY, &size.to_string());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = size;
    }
}

const LANG_KEY: &str = "vectispire.lang";

/// The language this browser last chose, if it chose one — what the sign-in page opens in before the server
/// says the installation's default, and what a signed-in account that never chose keeps reading in. A word
/// this build cannot name is no choice.
#[must_use]
pub fn remembered_lang() -> Option<crate::i18n::Lang> {
    stored(LANG_KEY)
        .and_then(|word| vectispire_contracts::view::InterfaceLanguage::from_wire(&word))
        .map(crate::i18n::Lang::of)
}

/// Remembers the language just chosen, in this browser — the account keeps it too, when one is signed in.
pub fn keep_lang(lang: crate::i18n::Lang) {
    #[cfg(target_arch = "wasm32")]
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(LANG_KEY, lang.interface().wire_name());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = lang;
    }
}

/// Whether this browser keeps the menu folded to its icons — a layout preference, like the theme.
#[must_use]
pub fn menu_folded() -> bool {
    stored(MENU_KEY).as_deref() == Some("rail")
}

/// Folds or opens the menu: `data-menu="rail"` on `<html>`, which the style sheet reads, remembered here.
pub fn keep_menu_folded(folded: bool) {
    keep("data-menu", MENU_KEY, folded.then_some("rail"));
}

/// Whether the keyboard is in a field — where `[` is a character, not the menu's shortcut.
#[must_use]
pub fn typing() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element())
            .is_some_and(|e| {
                matches!(e.tag_name().as_str(), "INPUT" | "TEXTAREA" | "SELECT")
                    || e.get_attribute("contenteditable").is_some()
            })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// The value this browser keeps under `key`; nothing outside a browser or when nothing can be read.
fn stored(key: &str) -> Option<String> {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(key).ok().flatten())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = key;
        None
    }
}

/// Sets `attribute` on `<html>` and remembers it under `key` — or removes both for `None`; each step best effort.
fn keep(attribute: &str, key: &str, value: Option<&str>) {
    #[cfg(target_arch = "wasm32")]
    {
        let window = web_sys::window();
        if let Some(root) = window
            .as_ref()
            .and_then(web_sys::Window::document)
            .and_then(|d| d.document_element())
        {
            let _ = match value {
                Some(name) => root.set_attribute(attribute, name),
                None => root.remove_attribute(attribute),
            };
        }
        if let Some(storage) = window.and_then(|w| w.local_storage().ok().flatten()) {
            let _ = match value {
                Some(name) => storage.set_item(key, name),
                None => storage.remove_item(key),
            };
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (attribute, key, value);
    }
}

/// The theme this browser remembers; the system's outside a browser or when nothing can be read.
#[must_use]
pub fn remembered() -> Theme {
    Theme::read(stored(THEME_KEY).as_deref())
}

/// Applies the theme to the page and remembers it.
pub fn apply(theme: Theme) {
    keep("data-theme", THEME_KEY, theme.stored());
}

/// The accent this browser remembers; the default outside a browser or when nothing can be read.
#[must_use]
pub fn remembered_accent() -> Accent {
    Accent::read(stored(ACCENT_KEY).as_deref())
}

/// Applies the accent to the page and remembers it.
pub fn apply_accent(accent: Accent) {
    keep("data-accent", ACCENT_KEY, accent.stored());
}

#[cfg(test)]
mod tests {
    use super::{Accent, Theme};

    #[test]
    fn the_stored_spelling_reads_back_and_anything_else_is_the_system() {
        for theme in Theme::ALL {
            assert_eq!(Theme::read(theme.stored()), theme);
        }
        assert_eq!(Theme::read(Some("<script>")), Theme::System);
        assert_eq!(Theme::read(Some("DARK")), Theme::System);
    }

    #[test]
    fn the_stored_accent_reads_back_and_anything_else_is_the_default() {
        for accent in Accent::ALL {
            assert_eq!(Accent::read(accent.stored()), accent);
        }
        assert_eq!(Accent::read(None), Accent::Indigo);
        // A colour some other page wrote, or a spelling this list never stores, is not a way into the page.
        for foreign in ["#ff0000", "Teal", "indigo", "teal;", "\"><script>"] {
            assert_eq!(Accent::read(Some(foreign)), Accent::Indigo, "{foreign}");
        }
    }

    #[test]
    fn every_stored_accent_is_a_plain_lowercase_word() {
        // It becomes an attribute value the stylesheet matches: anything but `[a-z]` would need escaping there.
        for accent in Accent::ALL {
            if let Some(name) = accent.stored() {
                assert!(name.bytes().all(|b| b.is_ascii_lowercase()), "{name}");
            }
        }
    }
}
