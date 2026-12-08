//! The colour theme: the system's, or one the reader pinned — remembered by this browser.
//!
//! **A pure preference, and the only thing this interface keeps in `localStorage`**: never a credential
//! (`session.rs`), never anything the server said. It is read and written through `web_sys` with every
//! failure ignored — storage refused by a privacy setting, a quota, a value some other page wrote — so the
//! worst a broken store can do is forget the choice. The theme is applied as `data-theme` on `<html>`, an
//! attribute the stylesheet reads; no style is written inline (the CSP's `style-src` is `'self'`).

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

    /// The button's next choice: system, light, dark, and round again.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }

    /// The button's glyph — decorative; its label says the theme in words.
    #[must_use]
    pub const fn glyph(self) -> &'static str {
        match self {
            Self::System => "\u{25D0}",
            Self::Light => "\u{2600}\u{FE0E}",
            Self::Dark => "\u{263E}",
        }
    }
}

const KEY: &str = "vectispire.theme";

/// The theme this browser remembers; the system's outside a browser or when nothing can be read.
#[must_use]
pub fn remembered() -> Theme {
    #[cfg(target_arch = "wasm32")]
    {
        let stored = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(KEY).ok().flatten());
        Theme::read(stored.as_deref())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = KEY;
        Theme::System
    }
}

/// Applies the theme to the page and remembers it — each step best effort.
pub fn apply(theme: Theme) {
    #[cfg(target_arch = "wasm32")]
    {
        let window = web_sys::window();
        if let Some(root) = window
            .as_ref()
            .and_then(web_sys::Window::document)
            .and_then(|d| d.document_element())
        {
            let _ = match theme.stored() {
                Some(name) => root.set_attribute("data-theme", name),
                None => root.remove_attribute("data-theme"),
            };
        }
        if let Some(storage) = window.and_then(|w| w.local_storage().ok().flatten()) {
            let _ = match theme.stored() {
                Some(name) => storage.set_item(KEY, name),
                None => storage.remove_item(KEY),
            };
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = theme;
    }
}

#[cfg(test)]
mod tests {
    use super::Theme;

    #[test]
    fn the_stored_spelling_reads_back_and_anything_else_is_the_system() {
        for theme in [Theme::System, Theme::Light, Theme::Dark] {
            assert_eq!(Theme::read(theme.stored()), theme);
        }
        assert_eq!(Theme::read(Some("<script>")), Theme::System);
        assert_eq!(Theme::read(Some("DARK")), Theme::System);
    }

    #[test]
    fn the_button_goes_round_the_three() {
        let mut seen = vec![Theme::System];
        for _ in 0..3 {
            seen.push(seen.last().copied().unwrap_or_default().next());
        }
        assert_eq!(
            seen,
            [Theme::System, Theme::Light, Theme::Dark, Theme::System]
        );
    }
}
