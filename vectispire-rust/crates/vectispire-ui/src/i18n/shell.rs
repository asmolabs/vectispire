//! The shell's own words — the menu's groups, the theme, the phone's menu button, the skip link — in English
//! and in French. New with the Rust interface (Angular's shell had a flat menu and no theme): **each word is
//! written with both languages or not at all.**

use super::Lang;

macro_rules! words {
    ($( $variant:ident => $en:literal, $fr:literal; )+) => {
        /// A word of the application shell.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Words {
            $( $variant ),+
        }

        impl Words {
            #[must_use]
            pub const fn get(self, lang: Lang) -> &'static str {
                match (self, lang) {
                    $( (Self::$variant, Lang::En) => $en, (Self::$variant, Lang::Fr) => $fr, )+
                }
            }
        }
    };
}

words! {
    SkipToContent => "Skip to content", "Aller au contenu";
    MenuOpen => "Open the menu", "Ouvrir le menu";
    MenuClose => "Close the menu", "Fermer le menu";
    Menu => "Menu", "Menu";
    GroupOverview => "Overview", "Vue d'ensemble";
    GroupEstate => "Estate", "Parc";
    GroupFindings => "Findings", "Constats";
    GroupCompliance => "Compliance", "Conformité";
    GroupConfiguration => "Configuration", "Configuration";
    GroupAdministration => "Administration", "Administration";
    ThemeSystem => "Theme: as the system (change)", "Thème : celui du système (changer)";
    ThemeLight => "Theme: light (change)", "Thème : clair (changer)";
    ThemeDark => "Theme: dark (change)", "Thème : sombre (changer)";
}
