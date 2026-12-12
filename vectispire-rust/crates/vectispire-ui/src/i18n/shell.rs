//! The shell's own words — the menu's groups, the theme, the phone's menu button, the skip link — in English
//! and in French. New with the Rust interface (Angular's shell had a flat menu and no theme): **each word is
//! written with both languages or not at all.**

words! {
    /// A word of the application shell.
    pub enum Words {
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
        Loading => "Loading…", "Chargement…";
        Retry => "Try again", "Réessayer";
        FooterVersion => "Version", "Version";
        FooterCommit => "commit", "commit";
        FooterCommitTitle => "Built from commit", "Construit à partir du commit";
        SessionExpired => "Your session has expired. Sign in again to return to the page you were on.",
            "Votre session a expiré. Reconnectez-vous pour revenir à la page où vous étiez.";
    }
}
