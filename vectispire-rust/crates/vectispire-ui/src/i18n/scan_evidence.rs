//! A scan's provenance and its signed evidence bundle (decision 0049 §4), on the scan's page — Vectispire 2's
//! own words: the Angular interface had no such screen.

words! {
    /// A word of the scan's provenance card and its evidence download.
    pub enum Words {
        Title => "Provenance", "Provenance";
        Explain => "How this scan was made, as its executor recorded it: what was cloned or pulled, and each scanner that ran — its image, version, times and exit code. Values a tool or the runtime did not report are said to be missing, never guessed.",
            "Comment ce scan a été fait, tel que son exécutant l’a consigné : ce qui a été cloné ou tiré, et chaque scanner qui a tourné — son image, sa version, ses heures et son code de sortie. Une valeur que l’outil ou l’environnement d’exécution n’a pas rapportée est dite manquante, jamais devinée.";
        Commit => "Commit cloned", "Commit cloné";
        ImageDigest => "Image digest pulled", "Empreinte de l’image tirée";
        Missing => "not reported", "non rapporté";
        NotReported => "The executor that ran this scan reported no evidence — a scan from before Vectispire recorded it, or one run by an agent older than that. No scanner’s run is recorded, which says nothing of whether the scanners ran.",
            "L’exécutant de ce scan n’a rapporté aucune preuve — un scan antérieur à leur enregistrement, ou exécuté par un agent plus ancien. Aucune exécution de scanner n’est consignée, ce qui ne dit rien de savoir si les scanners ont tourné.";
        NoTool => "The executor reported its evidence and no scanner run: none of the scanners ran in this scan.",
            "L’exécutant a rapporté ses preuves et aucune exécution de scanner : aucun scanner n’a tourné dans ce scan.";
        ColTool => "Scanner", "Scanner";
        ColImage => "Image", "Image";
        ColDigest => "Image digest", "Empreinte de l’image";
        ColVersion => "Version", "Version";
        ColStarted => "Started", "Début";
        ColEnded => "Ended", "Fin";
        ColExit => "Exit code", "Code de sortie";
        ColRaw => "Raw output", "Sortie brute";
        Stopped => "stopped before it exited", "arrêté avant sa sortie";
        RawKept => "kept — {{bytes}} bytes", "gardée — {{bytes}} octets";
        RawKeptUnsized => "kept", "gardée";
        RawNotKept => "not kept — {{reason}}", "non gardée — {{reason}}";
        RawNotKeptNoReason => "not kept", "non gardée";
        DependsOn => "Read: {{what}}", "Lu : {{what}}";
        LoadFailed => "Could not load this scan’s provenance.", "Impossible de charger la provenance de ce scan.";
        Download => "Download evidence", "Télécharger les preuves";
        DownloadHint => "A zip signed by the platform’s key: this provenance, the scan’s SBOM and each scanner’s kept output, never a secret’s value. VERIFY.txt inside says how to check the signature.",
            "Un zip signé par la clé de la plateforme : cette provenance, le SBOM du scan et la sortie gardée de chaque scanner, jamais la valeur d’un secret. Le VERIFY.txt qu’il contient dit comment vérifier la signature.";
        DownloadFailed => "The download failed:", "Le téléchargement a échoué :";
    }
}
