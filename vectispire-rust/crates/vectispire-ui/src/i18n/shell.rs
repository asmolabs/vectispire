//! The shell's own words — the menu's groups and its search, the theme and the accent, the phone's menu button, the skip link — in English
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
        GroupHelp => "Help", "Aide";
        Theme => "Theme", "Thème";
        ThemeSystem => "System theme", "Thème du système";
        ThemeLight => "Light theme", "Thème clair";
        ThemeDark => "Dark theme", "Thème sombre";
        Accent => "Accent colour", "Couleur d'accent";
        AccentIndigo => "Indigo", "Indigo";
        AccentAzur => "Azure", "Azur";
        AccentTeal => "Teal", "Sarcelle";
        AccentViolet => "Violet", "Violet";
        AccentGraphite => "Graphite", "Graphite";
        MenuFilter => "Search or go to…", "Rechercher ou aller à…";
        MenuFilterLabel => "Search the menu", "Rechercher dans le menu";
        MenuNoMatch => "No screen matches.", "Aucun écran ne correspond.";
        MenuFold => "Fold the menu", "Replier le menu";
        View => "View", "Vue";
        ViewSimplified => "Simplified", "Simplifiée";
        ViewNormal => "Normal", "Normale";
        ViewSimplifiedHint => "The few screens of your own part. This choice is kept for your next sign-in.", "Les quelques écrans de votre part du travail. Ce choix est conservé pour votre prochaine connexion.";
        ViewNormalHint => "Every screen your role is offered. This choice is kept for your next sign-in.", "Tous les écrans proposés à votre rôle. Ce choix est conservé pour votre prochaine connexion.";
        ViewNotKept => "The view could not be saved: it will be as before at your next sign-in.", "La vue n'a pas pu être enregistrée : elle sera comme avant à votre prochaine connexion.";
        MenuShortened => "Simplified view: some screens are not listed.", "Vue simplifiée : certains écrans ne sont pas listés.";
        Loading => "Loading…", "Chargement…";
        Retry => "Try again", "Réessayer";
        FooterVersion => "Version", "Version";
        FooterCommit => "commit", "commit";
        FooterCommitTitle => "Built from commit", "Construit à partir du commit";
        SessionExpired => "Your session has expired. Sign in again to return to the page you were on.",
            "Votre session a expiré. Reconnectez-vous pour revenir à la page où vous étiez.";
    }
}
