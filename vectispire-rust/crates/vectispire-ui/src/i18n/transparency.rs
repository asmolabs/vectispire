//! The transparency screen: what an installation runs, with what, isolated how, and how to check it — said for an
//! auditor who has an account and no shell on the host.

words! {
    /// A word of the transparency screen.
    pub enum Words {
        Menu => "Transparency", "Transparence";
        Subtitle => "What this installation runs, with what, how its scanners are isolated, and how to check what it signs.",
            "Ce que cette installation exécute, avec quoi, comment ses scanners sont isolés, et comment vérifier ce qu'elle signe.";
        LoadFailed => "Could not load what this installation runs.", "Impossible de charger ce que cette installation exécute.";

        InstallationTitle => "This installation", "Cette installation";
        Version => "Version", "Version";
        Commit => "Commit", "Commit";
        Schema => "Schema", "Schéma";
        Database => "Database", "Base de données";
        AgentProtocol => "Agent protocol", "Protocole agent";
        Unknown => "unknown", "inconnu";

        FlowTitle => "How a scan runs", "Déroulement d'une analyse";
        FlowNote => "Each step hands the next what it produced; the four analyses read the same inventory, offline.",
            "Chaque étape transmet à la suivante ce qu'elle a produit ; les quatre analyses lisent le même inventaire, hors ligne.";
        StepClone => "Clone", "Clonage";
        StepCloneDef => "The repository at its commit, or the image exported to a file.", "Le dépôt à son commit, ou l'image exportée en fichier.";
        StepSbom => "Inventory", "Inventaire";
        StepSbomDef => "Every component and its version (SBOM).", "Chaque composant et sa version (SBOM).";
        StepAnalyses => "Analyses", "Analyses";
        StepFingerprint => "Fingerprint", "Empreinte";
        StepFingerprintDef => "Each finding named the same way scan after scan, so a decision stays on it.",
            "Chaque constat nommé de la même façon d'une analyse à l'autre, pour qu'une décision y reste attachée.";
        StepTriage => "Triage", "Triage";
        StepTriageDef => "Standing rules and decisions already taken apply.", "Les règles permanentes et les décisions déjà prises s'appliquent.";
        StepGate => "Gate verdict", "Verdict de gate";
        StepGateDef => "Whether the release passes, and why.", "Si la livraison passe, et pourquoi.";
        StepEvidence => "Signed evidence", "Preuve signée";
        StepEvidenceDef => "The raw outputs and the verdict, signed, checkable offline.", "Les sorties brutes et le verdict, signés, vérifiables hors ligne.";

        ScannersTitle => "Scanners", "Scanners";
        ColTool => "Tool", "Outil";
        ColRole => "Role", "Rôle";
        ColImage => "Image", "Image";
        ColNetwork => "Network", "Réseau";
        RoleSyft => "Lists the components (SBOM)", "Liste les composants (SBOM)";
        RoleGrype => "Matches them with known flaws", "Les confronte aux failles connues";
        RoleGitleaks => "Finds secrets left in the code", "Trouve les secrets laissés dans le code";
        RoleSemgrep => "Finds risky code", "Trouve le code risqué";
        RoleCheckov => "Checks infrastructure as code", "Contrôle l'infrastructure as code";
        Pinned => "pinned digest", "digest épinglé";
        Mirrored => "replaced by this installation", "remplacée par cette installation";
        Offline => "None", "Aucun";
        DownloadsApart => "None during the scan; downloads its database in a run of its own",
            "Aucun pendant l'analyse ; télécharge sa base dans une exécution à part";
        ImagesNote => "The images this control plane's own worker runs. An agent runs the images its own host is set with.",
            "Les images que lance le worker intégré à ce serveur. Un agent lance celles que son propre hôte définit.";

        DatabaseTitle => "Vulnerability database", "Base de vulnérabilités";
        DatabaseBuilt => "Built on {{day}}", "Construite le {{day}}";
        DatabaseAge => "{{count}} days old", "il y a {{count}} jours";
        DatabaseToday => "less than a day old", "il y a moins d'un jour";
        DatabaseUndated => "Its date was not in the matcher's report", "Sa date ne figurait pas dans le rapport du scanner";
        DatabaseUsed => "read by the newest scan, on {{day}} (Grype {{version}})", "lue par la dernière analyse, le {{day}} (Grype {{version}})";
        DatabaseNone => "No scan has reported which database it read yet.", "Aucune analyse n'a encore indiqué quelle base elle a lue.";
        DatabaseStale => "older than a week", "plus d'une semaine";
        IsolationTitle => "How every scanner runs", "Comment chaque scanner est lancé";
        IsolationNote => "These containers read hostile input by definition. Stated from the code that creates them; no environment value is shown.",
            "Ces conteneurs lisent par définition des données hostiles. Repris du code qui les crée ; aucune valeur d'environnement n'est affichée.";
        NoNetwork => "No network", "Aucun réseau";
        ReadOnlyRoot => "Read-only file system", "Système de fichiers en lecture seule";
        CapabilitiesDropped => "Capabilities dropped: {{caps}}", "Capacités retirées : {{caps}}";
        NoNewPrivileges => "No privilege escalation", "Aucune élévation de privilèges";
        NoDockerSocket => "No access to the Docker socket", "Aucun accès au socket Docker";
        Memory => "Memory", "Mémoire";
        Processes => "Processes", "Processus";
        Timeout => "Time limit", "Durée maximale";
        Scratch => "Scratch space (noexec)", "Espace de travail (noexec)";
        Minutes => "{{count}} min", "{{count}} min";
        Mebibytes => "{{count}} MiB", "{{count}} Mio";

        VerifyTitle => "How to check what it signs", "Comment vérifier ce qu'elle signe";
        VerifyText => "Evidence packages, exports and the compliance bundle are signed with this installation's key. The verifier checks them offline, with the public key alone:",
            "Les preuves d'analyse, les exports et le dossier de conformité sont signés avec la clé de cette installation. Le vérificateur les contrôle hors ligne, avec la seule clé publique :";
        PublicKey => "Download the public key", "Télécharger la clé publique";
        VerifyExit => "Exit code 0: valid · 1: invalid · 2: unreadable.", "Code de sortie 0 : valide · 1 : invalide · 2 : illisible.";

        GuaranteesTitle => "Guarantees", "Garanties";
        SecretsAtRest => "Secrets stored", "Secrets stockés";
        Passwords => "Passwords", "Mots de passe";
        Signing => "Signatures", "Signatures";
        Retention => "Evidence kept", "Preuves conservées";
        RetentionDays => "{{count}} days", "{{count}} jours";
        RetentionForever => "without limit", "sans limite";
        Asvs => "Security requirements", "Exigences de sécurité";
        AsvsLevel => "OWASP ASVS level 2", "OWASP ASVS niveau 2";
    }
}
