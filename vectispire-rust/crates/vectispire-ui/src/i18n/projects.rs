//! The words of a project's reports and plugins, a repository's imports, badge and CI/CD snippets, the scoped
//! remediation, the OWASP weekly view and PDF, and the filters of the attack surface and paths — in English and in
//! French, the French from Angular's `reports.*`, `solutions.plugin*`, `repositories.*`, `sarif_imports.*`,
//! `report_imports.*`, `remediation.*`, `owasp_weekly.*`, `attack_surface.*` and `attack_paths.*`. **Each word is
//! written with both languages or not at all.**
//!
//! The enum is named for its vocabulary, not `Words`: `tests/placeholders.rs` keys a template by its type's name
//! and its word, and a second `Words::Title` would be read against another vocabulary's placeholders.

words! {
    /// A word of the screens of projects, repositories, remediation, OWASP and exposure added with lot 4.
    pub enum ProjectWords {
        // ------------------------------------------------------------------ a project's reports
        ReportsTitle => "Reports", "Rapports";
        ReportsPartial => "Reports and the project export are built only for an account that sees the whole project, its images included. You see part of it.",
            "Les rapports et l'export du projet ne sont construits que pour un compte qui voit le projet entier, images comprises. Vous n'en voyez qu'une partie.";
        ExportTitle => "Project export", "Export du projet";
        ExportExplain => "The project's whole triaged state as one signed JSON document (export.json and export.json.sig) — what a report plugin renders. Each download is recorded and signalled to the SIEM.",
            "L'état trié entier du projet en un document JSON signé (export.json et export.json.sig) — ce que rend un plugin de rapport. Chaque téléchargement est journalisé et signalé au SIEM.";
        ExportBtn => "Download the export", "Télécharger l'export";
        CyclonedxBtn => "Download the CycloneDX-VEX", "Télécharger le CycloneDX-VEX";
        CyclonedxExplain => "The CycloneDX-VEX holds the components of every target of the project, merged, with the VEX statements of their triage.",
            "Le CycloneDX-VEX contient les composants de toutes les cibles du projet, fusionnés, avec les déclarations VEX de leur triage.";
        NotAllowed => "Reports and the export are taken by accounts that may act and by auditors. The platform governor acts on nothing a project holds.",
            "Les rapports et l'export sont pris par les comptes qui peuvent agir et par les auditeurs. Le gouverneur de la plateforme n'agit sur rien de ce que contient un projet.";
        Preparing => "Preparing {{file}}…", "Préparation de {{file}}…";
        SaveFile => "Save {{file}}", "Enregistrer {{file}}";
        PluginsTitle => "Report plugins switched on", "Plugins de rapport activés";
        NoActivations => "No report plugin is switched on for this project.", "Aucun plugin de rapport n'est activé pour ce projet.";
        ActivatedBy => "switched on by {{who}}", "activé par {{who}}";
        RequestBtn => "Request a report", "Demander un rapport";
        AriaRequest => "Request a report from {{name}}", "Demander un rapport à {{name}}";
        DeactivateBtn => "Switch off", "Désactiver";
        AriaDeactivate => "Switch off {{name}} for this project", "Désactiver {{name}} pour ce projet";
        OneAtATime => "One report of a plugin at a time: wait for the one under way.", "Un rapport d'un plugin à la fois : attendez celui en cours.";
        ActivateLabel => "Switch on", "Activer";
        ActivatePlaceholder => "An approved plugin", "Un plugin approuvé";
        ActivateNone => "No approved plugin left to switch on.", "Plus aucun plugin approuvé à activer.";
        ActivateBtn => "Switch on", "Activer";
        ActivatedNotice => "{{name}} is switched on for this project.", "{{name}} est activé pour ce projet.";
        DeactivatedNotice => "{{name}} is switched off for this project.", "{{name}} est désactivé pour ce projet.";
        RequestedNotice => "Report from {{name}} requested: it is waiting for the executor.", "Rapport de {{name}} demandé : il attend l'exécuteur.";
        RunsTitle => "Report runs", "Exécutions de rapport";
        RunsReload => "Read the runs again", "Relire les exécutions";
        RunsAutoRefresh => "Read again every 5 seconds while a run is queued or running, paused while this tab is hidden.", "Relues toutes les 5 secondes tant qu'une exécution est en attente ou en cours, en pause quand cet onglet est masqué.";
        RunChanged => "Report #{{id}} from {{name}}: {{state}}.", "Rapport n° {{id}} de {{name}} : {{state}}.";
        ColPlugin => "Plugin", "Plugin";
        ColState => "State", "État";
        ColRequested => "Requested", "Demandé";
        ColDocument => "Document", "Document";
        Provenance => "Provenance", "Provenance";
        FieldManifest => "Manifest", "Manifeste";
        FieldImage => "Image", "Image";
        FieldSigner => "Signer", "Signataire";
        FieldExport => "Export", "Export";
        FieldOutput => "Document", "Document";
        FieldPackage => "Package", "Paquet";
        FieldKey => "Signing key", "Clé de signature";
        DownloadBtn => "Download", "Télécharger";
        AriaDownload => "Download the package of run {{id}} from {{name}}", "Télécharger le paquet de l'exécution {{id}} de {{name}}";
        NoRuns => "No report requested yet.", "Aucun rapport demandé pour l'instant.";
        SizeBytes => "{{n}} B", "{{n}} o";
        SizeKib => "{{n}} KiB", "{{n}} Kio";
        SizeMib => "{{n}} MiB", "{{n}} Mio";
        PackageTitle => "What a package holds, and how to verify it", "Ce que contient un paquet, et comment le vérifier";
        PackageFile => "The document, as the plugin wrote it, once checked against the type its manifest declares.",
            "Le document, tel que le plugin l'a écrit, une fois vérifié par rapport au type que déclare son manifeste.";
        PackageSig => "<document>.sig — its detached signature by the platform's key.", "<document>.sig — sa signature détachée par la clé de la plateforme.";
        PackageProvenance => "provenance.json — a signed statement of which export of this project was given to which image, verified as built by which signer, at whose request, and the document's SHA-256.",
            "provenance.json — une déclaration signée de quel export de ce projet a été remis à quelle image, vérifiée comme construite par quel signataire, à la demande de qui, et le SHA-256 du document.";
        PackageClaim => "The signature states provenance, not that the document renders the export faithfully: the export is kept with the run, and the image is pinned, so anybody can render it again and compare.",
            "La signature atteste la provenance, pas que le document rend fidèlement l'export : l'export est conservé avec l'exécution et l'image est épinglée, chacun peut donc le rendre à nouveau et comparer.";
        VerifyLink => "The cosign commands that verify a package", "Les commandes cosign qui vérifient un paquet";
        ReportsErrorLoad => "The project's reports could not be read.", "Les rapports du projet n'ont pas pu être lus.";
        RegistryErrorLoad => "The approved report plugins could not be read.", "Les plugins de rapport approuvés n'ont pas pu être lus.";
        ReportsErrorNotFound => "This project is not visible to you as a whole, or does not exist any more.", "Ce projet ne vous est pas visible en entier, ou n'existe plus.";
        ErrorNotActivated => "{{name}} is no longer switched on for this project.", "{{name}} n'est plus activé pour ce projet.";
        ErrorActivate => "The plugin was not switched on.", "Le plugin n'a pas été activé.";
        ErrorDeactivate => "The plugin was not switched off.", "Le plugin n'a pas été désactivé.";
        ErrorRequest => "The report was not requested.", "Le rapport n'a pas été demandé.";
        ErrorDocumentGone => "This run's document is not available: it was not produced, or the evidence window has purged it.",
            "Le document de cette exécution n'est pas disponible : il n'a pas été produit, ou la fenêtre de conservation des preuves l'a purgé.";
        ErrorDownload => "The document could not be downloaded.", "Le document n'a pas pu être téléchargé.";
        ErrorExportTooLarge => "The project is too large to export: over 100,000 issues or components, or 64 MiB. The export is refused rather than cut short.",
            "Le projet est trop grand pour être exporté : plus de 100 000 problèmes ou composants, ou 64 Mio. L'export est refusé plutôt que tronqué.";
        ErrorExport => "The export could not be downloaded.", "L'export n'a pas pu être téléchargé.";
        ErrorCyclonedx => "The CycloneDX-VEX could not be downloaded.", "Le CycloneDX-VEX n'a pas pu être téléchargé.";
        StatePending => "Waiting", "En attente";
        StateRunning => "Running", "En cours";
        StateProduced => "Produced", "Produit";
        StateFailed => "Failed", "Échec";
        StateRefused => "Refused", "Refusé";
        ReasonUnsigned => "The image carries no signature: it was not started.", "L'image ne porte aucune signature : elle n'a pas été démarrée.";
        ReasonSignatureUnverified => "The image's signature is not the declared signer's: it was not started.",
            "La signature de l'image n'est pas celle du signataire déclaré : elle n'a pas été démarrée.";
        ReasonRegistryAuthentication => "The registry refused to let the image or its signature be read: the control plane needs read credentials for it.",
            "Le registre a refusé la lecture de l'image ou de sa signature : le plan de contrôle a besoin d'identifiants de lecture pour lui.";
        ReasonExportSchemaUnavailable => "The plugin reads an export major this installation no longer produces.",
            "Le plugin lit une version majeure d'export que cette installation ne produit plus.";
        ReasonOutputRefused => "The document is not what its manifest declares: it was discarded unsigned.",
            "Le document n'est pas ce que déclare son manifeste : il a été jeté sans signature.";
        ReasonExitCode => "The plugin ended with exit code {{code}}.", "Le plugin s'est terminé avec le code de sortie {{code}}.";
        ReasonTimeout => "The plugin ran past its timeout.", "Le plugin a dépassé son délai.";
        ReasonOutputFull => "The document outgrew its ceiling, or the output directory filled up.", "Le document a dépassé son plafond, ou le répertoire de sortie s'est rempli.";
        ReasonOutputMissing => "The plugin wrote no document.", "Le plugin n'a écrit aucun document.";
        ReasonOutputNotRegular => "The document is not a regular file.", "Le document n'est pas un fichier ordinaire.";
        ReasonExportTooLarge => "The project's export is too large to keep with the run.", "L'export du projet est trop grand pour être conservé avec l'exécution.";
        ReasonRequesterNotAllowed => "The requester may no longer ask for this report: deactivated, another role, or no longer seeing the whole project.",
            "Le demandeur ne peut plus demander ce rapport : désactivé, autre rôle, ou ne voyant plus le projet entier.";
        ReasonPluginUnavailable => "The plugin was switched off, disabled or left without an approved manifest before the run started.",
            "Le plugin a été désactivé pour le projet ou globalement, ou laissé sans manifeste approuvé, avant le démarrage de l'exécution.";
        ReasonExecutorLost => "The executor stopped while it ran the report. Ask again.", "L'exécuteur s'est arrêté pendant le rapport. Redemandez-le.";
        ReasonExecutorUnavailable => "No executor claimed the run: the built-in worker is switched off.", "Aucun exécuteur n'a pris l'exécution : le worker intégré est désactivé.";
        ReasonExecutorError => "The executor could not run the plugin.", "L'exécuteur n'a pas pu lancer le plugin.";
        ConflictNotApproved => "The plugin has no approved manifest: it awaits approval, or its digest was withdrawn.",
            "Le plugin n'a aucun manifeste approuvé : il attend une approbation, ou son empreinte a été retirée.";
        ConflictDisabled => "The platform governor has disabled this plugin: no report runs until it is enabled again.",
            "Le gouverneur de la plateforme a désactivé ce plugin : aucun rapport ne s'exécute avant sa réactivation.";
        ConflictExecutorUnavailable => "This installation cannot run report plugins: its built-in worker is switched off and this version does not run them on agents.",
            "Cette installation ne peut pas exécuter de plugins de rapport : son worker intégré est désactivé et cette version ne les exécute pas sur les agents.";
        ConflictRunInProgress => "A report of this plugin for this project is already waiting or running: it is the one to wait for.",
            "Un rapport de ce plugin pour ce projet est déjà en attente ou en cours : c'est celui-là qu'il faut attendre.";
        WithdrawnTag => "Withdrawn", "Retiré";
        WithdrawnSince => "Its manifest was withdrawn on {{date}} by {{who}}: the installation no longer stands by this document.",
            "Son manifeste a été retiré le {{date}} par {{who}} : l'installation ne se porte plus garante de ce document.";
        WithdrawnDownload => "This document was withdrawn: its signature still verifies, but the installation no longer stands by it.",
            "Ce document a été retiré : sa signature se vérifie toujours, mais l'installation ne s'en porte plus garante.";
        WithdrawnDownloadSince => "This document was withdrawn on {{date}}: its signature still verifies, but the installation no longer stands by it. Reason: {{reason}}",
            "Ce document a été retiré le {{date}} : sa signature se vérifie toujours, mais l'installation ne s'en porte plus garante. Raison : {{reason}}";

        // ------------------------------------------------------------------ a project's scan plugins
        ScanPluginsTitle => "Scan plugins", "Plugins de scan";
        ScanPluginsExplain => "A plugin runs on this project's repositories from the next scan, where one of its languages is present. Switching it off leaves its open issues as they are. A repository filed in no project runs no plugin.",
            "Un plugin s'exécute sur les dépôts de ce projet dès le prochain scan, là où l'un de ses langages est présent. Le désactiver laisse ses issues ouvertes en l'état. Un dépôt rangé dans aucun projet n'exécute aucun plugin.";
        ScanPluginsReadOnly => "Only an administrator, the CISO or the platform governor can switch a plugin on or off.",
            "Seuls un administrateur, le RSSI ou le gouverneur de la plateforme peuvent activer ou désactiver un plugin.";
        ProjectLanguages => "Languages detected in this project:", "Langages détectés dans ce projet :";
        LanguagesNotKnown => "not known yet", "pas encore connus";
        LanguagesNone => "none", "aucun";
        LanguagesUnknown => "Repositories not yet scanned for languages ({{count}}): {{names}}. What follows speaks only for the others.",
            "Dépôts pas encore analysés pour leurs langages ({{count}}) : {{names}}. Ce qui suit ne vaut que pour les autres.";
        LanguagesPresent => "Present in this project: {{languages}}.", "Présents dans ce projet : {{languages}}.";
        LanguagesAbsent => "No language of this project: it would report not applicable, not start, and leave its issues as they are.",
            "Aucun langage de ce projet : il serait non applicable, ne serait pas lancé, et laisserait ses issues en l'état.";
        LanguagesAbsentSoFar => "None of its languages among the repositories counted so far; those not yet scanned may hold one.",
            "Aucun de ses langages parmi les dépôts déjà comptés ; ceux qui n'ont pas encore été analysés peuvent en contenir un.";
        ScanPluginsNone => "No plugin is registered yet.", "Aucun plugin n'est encore enregistré.";
        PluginDisabled => "Disabled on the platform: it runs nowhere, and this activation is kept for when it is enabled again.",
            "Désactivé sur la plateforme : il ne s'exécute nulle part, et cette activation est conservée pour le jour où il sera réactivé.";
        AriaPluginToggle => "Run {{id}} on this project", "Exécuter {{id}} sur ce projet";
        ScanPluginsErrorLoad => "Could not load this project's plugins.", "Impossible de charger les plugins de ce projet.";
        ScanPluginsErrorChange => "The plugin could not be switched.", "Le plugin n'a pas pu être basculé.";
        // ------------------------------------------------------------------ the attack surface's filters
        SurfaceSearchLabel => "Filter the routes", "Filtrer les routes";
        SurfaceSearchPlaceholder => "Filter by path, summary, or file...", "Filtrer par chemin, description ou fichier...";
        SurfaceMethod => "Method", "Méthode";
        SurfaceMethodsAll => "All methods", "Toutes les méthodes";
        SurfaceVisibility => "Visibility", "Visibilité";
        SurfaceVisibilityAll => "All visibilities", "Toutes visibilités";
        SurfaceVisibilityPublic => "Public (exposed)", "Public (exposé)";
        SurfaceVisibilityInternal => "Internal", "Interne";
        SurfaceVisibilityUnknown => "Unknown", "Inconnu";
        SurfaceAuth => "Authentication", "Authentification";
        SurfaceAuthAll => "All auth statuses", "Tous statuts d'authentification";
        SurfaceAuthRequired => "Authentication required", "Authentification requise";
        SurfaceAuthNone => "Unauthenticated (public)", "Non authentifié (public)";
        SurfaceShown => "{{shown}} of {{total}} routes shown", "{{shown}} routes affichées sur {{total}}";
        SurfaceNoMatch => "No route matches these filters.", "Aucune route ne correspond à ces filtres.";
        SurfaceAllTitle => "Every route", "Toutes les routes";
        // ------------------------------------------------------------------ attack paths: focus and detail
        CriticalOnly => "Show only exploitable critical paths", "Afficher uniquement les chemins critiques exploitables";
        Focus => "Focus on the graph", "Focaliser sur le graphe";
        Unfocus => "Clear the focus", "Désactiver le focus";
        AriaFocus => "Highlight the nodes of this path", "Mettre en évidence les nœuds de ce chemin";
        OnPath => "on the highlighted path", "sur le chemin mis en évidence";
        Inspect => "Inspect", "Inspecter";
        AriaInspect => "Inspect {{label}}", "Inspecter {{label}}";
        NodeDetails => "Attack node details", "Détails du nœud d'attaque";
        NodeKind => "Kind", "Nature";
        NodeSeverity => "Severity", "Sévérité";
        Classification => "Classification", "Classification";
        DirectlyExploitable => "Directly exploitable", "Directement exploitable";
        Metadata => "Technical metadata:", "Métadonnées Techniques :";
        NoMetadata => "No technical metadata.", "Aucune métadonnée technique.";
        KindIngress => "Internet ingress", "Entrée Internet";
        KindEndpoint => "API endpoint", "Endpoint API";
        KindComponent => "Vulnerable component", "Composant vulnérable";
        KindSecret => "Secret", "Secret";
        KindDatabase => "Database", "Base de données";
        // ------------------------------------------------------------------ a repository's CI/CD snippets
        TabGitlab => "GitLab CI", "GitLab CI";
        TabGithub => "GitHub Actions", "GitHub Actions";
        TabBitbucket => "Bitbucket", "Bitbucket";
        TabJenkins => "Jenkinsfile", "Jenkinsfile";
        TabCli => "Direct CLI (shell)", "CLI direct (shell)";
        CicdTabs => "CI/CD platform", "Plateforme CI/CD";
        HeaderCicd => "CI/CD integration and pipeline gate — {{name}}", "Intégration CI/CD et barrière de pipeline — {{name}}";
        PipelineHelp => "Drop these ready-made snippets into your pipeline to refuse a non-compliant build and to check the code on every commit.",
            "Copiez et intégrez ces configurations prêtes à l'emploi dans votre pipeline pour bloquer automatiquement les builds non conformes et auditer votre code à chaque commit.";
        Copy => "Copy", "Copier";
        Copied => "Copied", "Copié";
        CopyRefused => "The browser refused the copy: select the snippet and copy it.", "Le navigateur a refusé la copie : sélectionnez l'extrait et copiez-le.";
        Close => "Close", "Fermer";
        ConfigRequired => "Required configuration:", "Configuration requise :";
        CreateMaskedVariable => "Create a masked pipeline variable named", "Créez une variable de pipeline masquée nommée";
        PipelineVariableHelp => "in your CI/CD settings. A dedicated API key can be issued from", "dans les paramètres de votre dépôt CI/CD. Vous pouvez générer une clé API dédiée dans la section";
        ApiKeys => "API keys", "Clés API";
        OfVectispire => " of Vectispire.", " de Vectispire.";
        // ------------------------------------------------------------------ a repository's imports
        ImportsBtn => "Imports", "Imports";
        AriaImports => "Imports of {{name}}", "Imports de {{name}}";
        AriaCicd => "CI/CD integration of {{name}}", "Intégration CI/CD de {{name}}";
        BadgeBtn => "Badge", "Badge";
        AriaBadge => "Security badge of {{name}}", "Badge de sécurité de {{name}}";
        ScanAllBtn => "Scan every repository", "Analyser tous les dépôts";
        ScanAllRunning => "Queuing the scans…", "Planification des analyses…";
        ScanAllError => "Could not queue a scan of every repository.", "Impossible de lancer l'analyse de tous les dépôts.";
        CicdTitle => "CI/CD integration and pipeline gate", "Intégration CI/CD et barrière de pipeline";
        KpiCoverage => "Line coverage", "Couverture des lignes";
        KpiTestsNote => "{{failures}} failed, {{errors}} in error", "{{failures}} en échec, {{errors}} en erreur";
        HeaderImports => "Imports — {{name}}", "Imports — {{name}}";
        ReportImportsExplain => "Deposited by a declared internal source with its integration key, from CI; nothing is uploaded from here. These are figures a checklist reads: they open no issue and reach no gate.",
            "Déposés par une source interne déclarée avec sa clé d'intégration, depuis la CI ; rien n'est déposé d'ici. Ce sont des chiffres qu'une checklist lit : ils n'ouvrent aucun constat et n'atteignent aucune barrière.";
        CoverageTitle => "Latest coverage", "Dernière couverture";
        NoCoverage => "No coverage report was imported for this repository.", "Aucun rapport de couverture n'a été importé pour ce dépôt.";
        Lines => "Lines", "Lignes";
        Branches => "Branches", "Branches";
        Ratio => "{{percent}} ({{covered}} / {{total}})", "{{percent}} ({{covered}} / {{total}})";
        NoBranches => "Not counted by the report", "Non comptées par le rapport";
        Format => "Format", "Format";
        Commit => "Commit", "Commit";
        Branch => "Branch", "Branche";
        ImportedAt => "Imported", "Importé le";
        Source => "Source", "Source";
        Stated => "Commit and branch are what the pipeline stated; nothing verifies them.", "Le commit et la branche sont ceux que le pipeline a déclarés ; rien ne les vérifie.";
        TestsTitle => "Latest test report", "Dernier rapport de tests";
        NoTests => "No test report was imported for this repository.", "Aucun rapport de tests n'a été importé pour ce dépôt.";
        Tests => "Tests", "Tests";
        Failures => "Failures", "Échecs";
        Errors => "Errors", "Erreurs";
        Skipped => "Skipped", "Ignorés";
        Packages => "Packages", "Paquets";
        PackagesUnrecorded => "Not recorded: imported before packages were kept. Import the report again for a rule scoped to packages.",
            "Non enregistrés : importé avant la conservation des paquets. Importez à nouveau le rapport pour une règle limitée à des paquets.";
        PackagesKept => "Kept per package", "Conservés par paquet";
        PackagesTooMany => "Not kept: more than 10,000 packages", "Non conservés : plus de 10 000 paquets";
        PackagesPathRefused => "Not kept: a package path was too long or held a control character", "Non conservés : un chemin de paquet était trop long ou contenait un caractère de contrôle";
        PackagesInconsistent => "Not kept: the packages did not add up to the report's totals", "Non conservés : les paquets ne s'additionnaient pas aux totaux du rapport";
        ImportsErrorLoad => "Could not load the reports.", "Impossible de charger les rapports.";
        SarifImportsTitle => "SARIF imports", "Imports SARIF";
        SarifExplain => "Reports deposited by a declared internal source, with its integration key. Uploads come from CI; nothing is uploaded from here. Each row is the dated evidence of the imported issues it opened.",
            "Rapports déposés par une source interne déclarée, avec sa clé d'intégration. Les envois viennent de la CI ; rien n'est envoyé d'ici. Chaque ligne est la preuve datée des issues importées qu'elle a ouvertes.";
        SarifNone => "No SARIF report was imported into this repository.", "Aucun rapport SARIF n'a été importé dans ce dépôt.";
        SarifErrorLoad => "Could not load the SARIF imports.", "Impossible de charger les imports SARIF.";
        NotVisible => "This repository does not exist or is not visible to you.", "Ce dépôt n'existe pas ou ne vous est pas visible.";
        ColWhen => "Imported", "Importé";
        ColSource => "Source", "Source";
        ColTools => "Tools", "Outils";
        ColResults => "Results", "Résultats";
        ColCreated => "Opened", "Ouvertes";
        ColResolved => "Resolved", "Résolues";
        ColReopened => "Reopened", "Rouvertes";
        ColDocumentSha => "Document SHA-256", "SHA-256 du document";
        // ------------------------------------------------------------------ a repository's badge, scanning them all
        BadgeTitleOf => "README.md security badge — {{name}}", "Badge de sécurité pour le README.md — {{name}}";
        BadgeAlt => "Vectispire security badge", "Badge de sécurité Vectispire";
        BadgeCopy => "Copy Markdown snippet", "Copier l'extrait Markdown";
        BadgeCopied => "Copied to clipboard!", "Copié dans le presse-papiers !";
        BadgeCopyRefused => "The browser refused the copy: select the address and copy it.", "Le navigateur a refusé la copie : sélectionnez l'adresse et copiez-la.";
        BadgeRevoke => "Revoke", "Révoquer";
        BadgeNotPublished => "Not published. Publishing makes this repository's grade readable by anyone holding the badge URL.",
            "Non publié. Publier rend la note de ce dépôt lisible par quiconque détient l'URL du badge.";
        BadgePublish => "Publish badge", "Publier le badge";
        BadgePublishFailed => "The badge could not be published.", "Le badge n'a pas pu être publié.";
        BadgeRevokeFailed => "The badge could not be revoked.", "Le badge n'a pas pu être révoqué.";
        ScanAllQueuedOne => "Scan queued for {{count}} repository. The workers will start the scan.", "Analyse planifiée pour {{count}} dépôt. Les workers vont démarrer l'analyse.";
        ScanAllQueuedOther => "Scan queued for {{count}} repositories. The workers will start the scans.", "Analyse planifiée pour {{count}} dépôts. Les workers vont démarrer les analyses.";
        ScanAllRefused => "{{count}} repository(ies) refused, detailed below.", "{{count}} dépôt(s) refusé(s), détaillé(s) ci-dessous.";
        // ------------------------------------------------------------------ the scoped remediation plan
        RemediationScope => "Scope", "Portée";
        WholeEstate => "Whole estate", "Tout le parc";
        ShowMore => "Show more", "Voir la suite";
        CeilingReached => "Fifty rows shown — beyond that it stops being a work order.", "Cinquante lignes affichées : au-delà, ce n'est plus un ordre de travail.";
        PlanTotal => "Plan total:", "Total du plan :";
        ClosedByPlan => "findings closed by this plan", "constats fermés par ce plan";
        PlanHours => "about {{hours}} h of work", "environ {{hours}} h de travail";
        PlanFailed => "The remediation plan could not be computed.", "Le plan de remédiation n’a pas pu être calculé.";
        TargetsFailed => "Could not load the targets to choose from; the plan covers the whole estate.", "Impossible de charger les cibles à choisir ; le plan couvre tout le parc.";
        DebtFailed => "Could not load the security debt for this scope.", "Impossible de charger la dette de sécurité pour ce périmètre.";
        CoverageFailed => "Could not load what this plan leaves out.", "Impossible de charger ce que ce plan ne referme pas.";
        // ------------------------------------------------------------------ OWASP: the review PDF and the weekly view
        OwaspPdf => "Export PDF", "Exporter en PDF";
        DeclarationScope => "Applicable or excluded", "Applicable ou exclue";
        AriaSnippet => "The {{platform}} snippet", "L'extrait {{platform}}";
        OwaspPdfFailed => "The review PDF could not be produced.", "Le PDF de la revue n'a pas pu être produit.";
        Window => "Window", "Fenêtre";
        WindowLast => "Last {{weeks}} weeks", "{{weeks}} dernières semaines";
        WindowRange => "From – to", "Du – au";
        From => "From", "Du";
        To => "To", "Au";
        Apply => "Apply", "Appliquer";
        WindowText => "Weeks from {{from}} to {{to}}", "Semaines du {{from}} au {{to}}";
        WeeklyScopePartial => "you see {{count}} of its targets; every figure covers those", "vous voyez {{count}} de ses cibles ; chaque chiffre porte sur celles-là";
        HeatmapRegion => "Open findings per category and week", "Constats ouverts par catégorie et par semaine";
        WeekPicker => "Weeks of the window", "Semaines de la fenêtre";
        SelectWeek => "Show the week of {{week}}", "Afficher la semaine du {{week}}";
        WeeklyIndicators => "The selected week's figures", "Les chiffres de la semaine sélectionnée";
        WeekOf => "Week of {{from}} to {{to}}", "Semaine du {{from}} au {{to}}";
        WeekReconstructedLong => "Reconstructed from the issues' dates: no state, and open counts every issue open at the week's end, settled or not.",
            "Reconstituée à partir des dates des issues : pas d'état, et « ouverts » compte toutes les issues ouvertes à la fin de la semaine, réglées ou non.";
        WeekRecorded => "Recorded by the weekly capture — last captured", "Relevée par la capture hebdomadaire — dernière capture le";
        FigureMeasured => "categories measured", "catégories mesurées";
        FigureOpen => "open", "ouverts";
        FigureSettled => "settled apart", "réglés, à part";
        FigureOpened => "opened", "apparus";
        FigureResolved => "resolved", "résolus";
        FigureReopened => "reopened", "rouverts";
        ReopenedUnknownShort => "—", "—";
        DeltaNotComparable => "No change shown for open, settled and measured against the previous week: one of the two is reconstructed and counts open differently.",
            "Pas d'évolution affichée pour les ouverts, les réglés et les catégories mesurées par rapport à la semaine précédente : l'une des deux est reconstituée et ne compte pas les ouverts de la même façon.";
        Total => "Total", "Total";
        CurvesTitle => "Open findings per category", "Constats ouverts par catégorie";
        CurvesPick => "Categories shown", "Catégories affichées";
        CurvesAria => "Line chart of open findings per week, per selected category and in total; dashed over reconstructed weeks. The table below gives the figures.",
            "Courbes des constats ouverts par semaine, par catégorie choisie et au total ; en pointillé sur les semaines reconstituées. Le tableau ci-dessous donne les chiffres.";
        FlowsTitle => "Opened, reopened and resolved per week", "Apparues, rouvertes et résolues par semaine";
        FlowsPick => "Category", "Catégorie";
        FlowsAria => "Bar chart of issues opened and reopened (up) and resolved (down) per week. The table below gives the figures.",
            "Histogramme des issues apparues et rouvertes (vers le haut) et résolues (vers le bas) par semaine. Le tableau ci-dessous donne les chiffres.";
        Opened => "Opened", "Apparues";
        Reopened => "Reopened", "Rouvertes";
        Resolved => "Resolved", "Résolues";
        AsTable => "The figures as a table", "Les chiffres sous forme de tableau";
        Week => "Week", "Semaine";
        SourceRecorded => "recorded", "relevée";
        SourceReconstructed => "reconstructed", "reconstituée";
        ReconstructedNote => "A reconstructed week is read from the issues' dates: the record did not exist yet. Whether a category was measured then was not kept, so it has no state, and the triage of that date is not known, so its open count includes accepted risks rather than setting them apart. Compare it with a recorded week with that in mind.",
            "Une semaine reconstituée se lit dans les dates des issues : le relevé n'existait pas encore. On n'a pas gardé si une catégorie était mesurée alors, d'où l'absence d'état, et le triage à cette date n'est pas connu, d'où des ouverts qui incluent les risques acceptés au lieu de les tenir à part. Comparez-la à une semaine relevée en gardant cela en tête.";
        ReopenedNote => "Reopenings are recorded from the week of {{date}}: an earlier week shows — rather than a figure, because a reopening then left no trace and zero would claim that none happened.",
            "Les réouvertures sont enregistrées à partir de la semaine du {{date}} : une semaine antérieure affiche — plutôt qu'un nombre, car une réouverture n'y laissait aucune trace et zéro affirmerait qu'il n'y en a pas eu.";
        ReopenedNoteNone => "Reopenings are not recorded for any week of this window: they show — rather than a figure, because zero would claim that none happened.",
            "Les réouvertures ne sont enregistrées pour aucune semaine de cette fenêtre : elles affichent — plutôt qu'un nombre, car zéro affirmerait qu'il n'y en a pas eu.";
    }
}
