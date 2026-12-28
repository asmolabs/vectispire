//! The scan coverage screen (lot I §2): is the perimeter complete — each scanner's last success per target, and
//! each imported forge's repositories that no target files.

words! {
    /// A word of the scan coverage screen.
    pub enum Words {
        Title => "Scan coverage", "Couverture des scans";
        Subtitle => "For every target you see, when each scanner last produced a result. A target whose verdict is green may hide a scanner that never ran or has failed for weeks: this screen shows it.",
            "Pour chaque cible que vous voyez, quand chaque scanner a produit un résultat pour la dernière fois. Une cible au verdict vert peut cacher un scanner qui n’a jamais tourné ou échoue depuis des semaines : cet écran le montre.";
        Filters => "Filters", "Filtres";
        TableRegion => "Coverage per target and scanner", "Couverture par cible et par scanner";
        Window => "Stale after (days)", "Périmé après (jours)";
        WindowHelp => "From 1 to 3650. A scanner without a success in this many days is flagged.",
            "De 1 à 3650. Un scanner sans succès depuis ce nombre de jours est signalé.";
        StateLabel => "State", "État";
        KindLabel => "Kind", "Type";
        Apply => "Apply", "Appliquer";
        AllStates => "Every target", "Toutes les cibles";
        AllKinds => "Repositories and images", "Dépôts et images";
        Repositories => "Repositories", "Dépôts";
        Images => "Images", "Images";
        Repository => "Repository", "Dépôt";
        Image => "Image", "Image";

        // The flags and the filters.
        FlagNeverScanned => "never scanned", "jamais scannée";
        FlagScannerNeverRun => "a scanner never ran", "un scanner n’a jamais tourné";
        FlagFailing => "failing", "en échec";
        FlagStale => "stale", "périmée";
        FlagCovered => "covered", "couverte";

        // The figures.
        Targets => "targets", "cibles";
        Covered => "covered", "couvertes";
        NeverScanned => "never scanned", "jamais scannées";
        ScannerNeverRun => "with a scanner never run", "avec un scanner jamais lancé";
        Failing => "failing", "en échec";
        Stale => "stale", "périmées";

        // The table.
        ColTarget => "Target", "Cible";
        ColLastScan => "Last scan", "Dernier scan";
        ColFlags => "Flags", "Signalements";
        Never => "never", "jamais";
        NotApplicable => "not applicable", "sans objet";
        StateCurrent => "current", "à jour";
        StateStale => "stale", "périmé";
        StateFailing => "failing", "en échec";
        StateNeverRun => "never ran", "jamais lancé";
        LastSuccess => "last success {{date}}", "dernier succès {{date}}";
        NoSuccess => "no success", "aucun succès";
        LatestFailed => "latest attempt failed {{date}}", "dernière tentative en échec {{date}}";
        Empty => "No target matches these filters.", "Aucune cible ne correspond à ces filtres.";
        Page => "Targets {{from}}–{{to}} of {{total}}", "Cibles {{from}} à {{to}} sur {{total}}";
        Previous => "Previous page", "Page précédente";
        Next => "Next page", "Page suivante";
        LoadFailed => "Could not load the scan coverage.", "La couverture des scans n’a pas pu être chargée.";
        ExportCsv => "Export the coverage (CSV)", "Exporter la couverture (CSV)";
        Footnote => "A scanner that ran and found nothing counts as a success. One whose step failed, or whose scan failed whole, is a failure and never a success — a failure is absent, not empty. One that never appears in a finished scan never ran: not asked, or nothing to read. The cataloguer (Syft) and the matcher (Grype) record a failure under one step; an image is examined by those two alone.",
            "Un scanner qui a tourné sans rien trouver compte comme un succès. Celui dont l’étape a échoué, ou dont le scan a échoué en entier, est un échec et jamais un succès — un échec est absent, pas vide. Celui qui n’apparaît dans aucun scan terminé n’a jamais tourné : pas demandé, ou rien à lire. Le catalogueur (Syft) et l’apparieur (Grype) enregistrent un échec sous une même étape ; une image n’est examinée que par ces deux-là.";

        // The forges' inventory.
        ForgesTitle => "Forges: repositories never imported", "Forges : dépôts jamais importés";
        ForgesHint => "Each imported forge’s latest listing compared with the targets: a repository of the forge that no target files is named here. The listing is the one the forge connection last made; request a new one from the forge connections screen.",
            "La dernière liste de chaque forge importée comparée aux cibles : un dépôt de la forge qu’aucune cible ne suit est nommé ici. La liste est celle que la connexion à la forge a faite en dernier ; demandez-en une nouvelle depuis l’écran des connexions aux forges.";
        ForgesNone => "No forge is connected.", "Aucune forge n’est connectée.";
        ForgesLoadFailed => "Could not load the forges’ inventory.", "L’inventaire des forges n’a pas pu être chargé.";
        ForgesCsv => "Export the inventory (CSV)", "Exporter l’inventaire (CSV)";
        InventoryComplete => "complete", "complète";
        InventoryIncomplete => "incomplete", "incomplète";
        InventoryUnknown => "unknown", "inconnue";
        ListedAt => "listed {{date}}", "listée le {{date}}";
        NeverListed => "never listed", "jamais listée";
        // The inventory's two sentences of its own, said in the reader's language (the server writes English).
        ReasonNoListing => "No listing of this forge has finished.", "Aucun inventaire de cette forge n'est terminé.";
        ReasonUnreadable => "{{count}} namespace(s) could not be read; their repositories are not listed.",
            "{{count}} espace(s) de noms illisible(s) : leurs dépôts ne sont pas listés.";
        ListingStale => "older than the window", "plus ancienne que la fenêtre";
        ListingRunning => "a listing is under way", "une liste est en cours";
        Listed => "{{count}} repositories listed", "{{count}} dépôts listés";
        MissingNone => "Every repository listed is filed by a target.", "Chaque dépôt listé est suivi par une cible.";
        MissingCount => "{{count}} repositories filed by no target:", "{{count}} dépôts suivis par aucune cible :";
        UnknownHelp => "The forge did not answer its latest listing, or was never listed: nothing is known of what is missing.",
            "La forge n’a pas répondu à sa dernière liste, ou n’a jamais été listée : on ne sait rien de ce qui manque.";
        IncompleteHelp => "This listing stopped short: what it names is missing, and there may be more.",
            "Cette liste s’est arrêtée en chemin : ce qu’elle nomme manque, et il peut en manquer d’autres.";
        Archived => "archived", "archivé";
        Fork => "fork", "fork";

        // The menu.
        Menu => "Scan coverage", "Couverture des scans";
    }
}
