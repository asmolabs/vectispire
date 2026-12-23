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
        ColVersion => "Version", "Version";
        ColExit => "Exit code", "Code de sortie";
        ColRaw => "Raw output", "Sortie brute";
        ColImage => "Image", "Image";
        ColDigest => "Image digest", "Empreinte de l’image";
        Stopped => "stopped before it exited", "arrêté avant sa sortie";
        RawKept => "output kept, {{size}}", "sortie gardée, {{size}}";
        RawIsSbom => "output kept as the scan’s SBOM", "sortie gardée comme SBOM du scan";
        RunDetails => "Details", "Détails";
        VersionMissing => "version {{missing}}", "version : {{missing}}";
        DigestMissing => "image digest {{missing}}", "empreinte de l’image : {{missing}}";
        ReadDatabaseOf => "Vulnerability database of {{date}}", "Base de vulnérabilités du {{date}}";
        RawSum => "SHA-256 of the output", "SHA-256 de la sortie";
        ReadDatabase => "Vulnerability database", "Base de vulnérabilités";
        ReadGeneration => "Database generation", "Génération de la base";
        ReadRules => "Rules hash", "Empreinte des règles";
        ReadRuleTree => "Rule files’ SHA-256", "SHA-256 des fichiers de règles";
        ReadRuleFiles => "Rule files", "Fichiers de règles";
        ReadConfig => "Configuration’s SHA-256", "SHA-256 de la configuration";
        ReadRedacted => "Fields redacted", "Champs caviardés";
        RawKeptUnsized => "output kept", "sortie gardée";
        RawNotKept => "output not kept: {{reason}}", "sortie non gardée : {{reason}}";
        RawNotKeptNoReason => "output not kept", "sortie non gardée";
        LoadFailed => "Could not load this scan’s provenance.", "Impossible de charger la provenance de ce scan.";
        Download => "Download evidence", "Télécharger les preuves";
        DownloadHint => "A zip signed by the platform’s key: the scan’s provenance, its SBOM and each scanner’s kept output, never a secret’s value. VERIFY.txt inside says how to check the signature.",
            "Un zip signé par la clé de la plateforme : la provenance du scan, son SBOM et la sortie gardée de chaque scanner, jamais la valeur d’un secret. Le VERIFY.txt qu’il contient dit comment vérifier la signature.";
        Timeline => "Each scanner's run, from the scan's first start", "L’exécution de chaque scanner, depuis le premier départ du scan";
        TimelineLabel => "{{count}} scanner run(s) over {{total}}: {{runs}}", "{{count}} exécution(s) de scanner en {{total}} : {{runs}}";
        TimelineRun => "{{tool}} {{duration}}, {{exit}}", "{{tool}} {{duration}}, {{exit}}";
        TimelineHint => "A bar's colour follows its exit code: zero, another code, or stopped before it exited. Another code is not a failure by itself — a scanner may exit with 1 when it finds something.", "La couleur d’une barre suit son code de sortie : zéro, un autre code, ou arrêté avant sa sortie. Un autre code n’est pas un échec en soi — un scanner peut sortir avec 1 quand il trouve quelque chose.";
        Exit => "exit {{code}}", "sortie {{code}}";
        EvidenceTitle => "Evidence", "Preuves";
        DownloadFailed => "The download failed:", "Le téléchargement a échoué :";
        IssueRawTitle => "Raw scanner output", "Sortie brute du scanner";
        IssueRawExplain => "From the most recent scan that saw this issue (#{{scan}}), recorded by {{tool}}.", "Issu du dernier scan qui a observé cette issue (n° {{scan}}), consigné par {{tool}}.";
        IssueRawScanLink => "Open scan #{{scan}}", "Ouvrir le scan n° {{scan}}";
        IssueRawNoScan => "This issue is not attached to a scan, so there is no scanner output to show.", "Cette issue n’est rattachée à aucun scan : aucune sortie de scanner n’est disponible.";
        IssueRawStepAbsent => "Scan #{{scan}} recorded no run of {{tool}}: that step did not run or left no record.", "Le scan n° {{scan}} n’a consigné aucune exécution de {{tool}} : cette étape n’a pas tourné ou n’a laissé aucun enregistrement.";
        IssueRawNotKept => "The raw output of {{tool}} was not kept for scan #{{scan}}: {{reason}}", "La sortie brute de {{tool}} n’a pas été gardée pour le scan n° {{scan}} : {{reason}}";
        IssueRawNotKeptNoReason => "The raw output of {{tool}} was not kept for scan #{{scan}}.", "La sortie brute de {{tool}} n’a pas été gardée pour le scan n° {{scan}}.";
        IssueRawReserved => "Raw scanner outputs are reserved for write accounts and auditors; the platform governor reads the provenance only.", "Les sorties brutes des scanners sont réservées aux comptes en écriture et aux auditeurs ; le gouverneur de plateforme ne lit que la provenance.";
        IssueRawView => "View raw output", "Afficher la sortie brute";
        IssueRawHide => "Hide raw output", "Masquer la sortie brute";
        IssueRawDownload => "Download raw output", "Télécharger la sortie brute";
        IssueRawLoading => "Reading the scanner output…", "Lecture de la sortie du scanner…";
        IssueRawLoadFailed => "Could not load the scanner output:", "Impossible de charger la sortie du scanner :";
        IssueRawTooLargeInline => "This output is {{bytes}} bytes — too large to display in the page. Save it with the link above.", "Cette sortie fait {{bytes}} octets — trop volumineuse pour l’afficher dans la page. Enregistrez-la avec le lien ci-dessus.";
        IssueRawInvalidUtf8 => "This output is not UTF-8 text. Save it with the link above.", "Cette sortie n’est pas du texte UTF-8. Enregistrez-la avec le lien ci-dessus.";
        IssueRawSbomHint => "This finding comes from the scan’s software inventory (Syft SBOM).", "Ce constat provient de l’inventaire logiciel du scan (SBOM Syft).";
    }
}
