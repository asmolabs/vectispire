//! The exploration and threat screens' words — the component inventory, the SBOM comparison, the blast
//! radius, the attack surface and paths, the triage history, the exceptions register, the threat feeds, the
//! EPSS ranking, the VEX import, the notification centre, the queue's activity and the advisor — in English
//! and in French (the French from Angular's `inventory.*`, `sbom_diff.*`, `blast_radius.*`, `attack_*`,
//! `history.*`, `exceptions.*`, `threat_intel.*`, `epss.*`, `notifications.*`, `agents.activity.*` and
//! `ai_advisor.*`). **Each word is written with both languages or not at all.**

use vectispire_contracts::attack_paths::{NodeNote, Scenario};
use vectispire_contracts::threat_intel::{FeedState, KevListing, PriorityTier, RecommendedAction};

words! {
    /// A word of the exploration and threat screens.
    pub enum Words {
        MenuInventory => "Inventory", "Inventaire";
        MenuBlastRadius => "Blast radius", "Rayon d'impact";
        MenuAttackSurface => "Attack surface", "Surface d'attaque";
        MenuAttackPaths => "Attack paths", "Chemins d'attaque";
        MenuHistory => "Triage history", "Historique de tri";
        MenuExceptions => "Exceptions", "Exceptions";
        MenuThreatIntel => "Threat intelligence", "Renseignement sur les menaces";
        MenuNotifications => "Notifications", "Notifications";
        MenuQueue => "Scan queue", "File d'analyses";

        Loading => "Loading…", "Chargement…";
        LoadFailed => "Could not load this view.", "Impossible de charger cette vue.";
        Nothing => "Nothing to show.", "Rien à afficher.";
        Search => "Search", "Rechercher";
        Previous => "Previous", "Précédent";
        Next => "Next", "Suivant";
        Unknown => "unknown", "inconnu";
        Yes => "Yes", "Oui";
        No => "No", "Non";

        InventoryTitle => "Component inventory", "Inventaire des composants";
        InventoryKpiComponents => "Distinct components", "Composants distincts";
        InventoryKpiTargets => "Targets with an inventory", "Cibles avec un inventaire";
        InventoryKpiVulnerable => "With an open vulnerability", "Avec une vulnérabilité ouverte";
        InventoryKpiSeveralVersions => "In several versions", "En plusieurs versions";
        InventoryWidestTitle => "The most widespread", "Les plus répandus";
        InventoryWidestNone => "No completed scan has listed a component yet.", "Aucun scan terminé n'a encore listé de composant.";
        InventoryColComponent => "Component", "Composant";
        InventoryColVersions => "Versions", "Versions";
        InventoryColTargets => "Targets", "Cibles";
        InventoryColVulnerable => "Vulnerable versions", "Versions vulnérables";
        InventoryVulnerableVersions => "{{count}} vulnerable", "{{count}} vulnérable(s)";
        InventorySubtitle => "Do we ship this library, and in which release? Every component the scans listed, flagged or not, within the targets you see.", "Livrons-nous cette bibliothèque, et dans quelle version ? Chaque composant listé par les analyses, signalé ou non, dans les cibles que vous voyez.";
        InventoryName => "Component name or package URL", "Nom du composant ou package URL";
        InventoryVersion => "Exact version (optional)", "Version exacte (facultatif)";
        InventoryTruncated => "Only the first {{count}} occurrences are shown: narrow the search to see the rest.", "Seules les {{count}} premières occurrences sont affichées : affinez la recherche pour voir le reste.";
        InventoryCount => "{{count}} occurrence(s).", "{{count}} occurrence(s).";
        ColComponent => "Component", "Composant";
        ColComponentVersion => "Component version", "Version du composant";
        ColProjectVersion => "Project version", "Version du projet";
        ColTarget => "Target", "Cible";
        ColBranch => "Branch", "Branche";
        ColScan => "Scan", "Analyse";
        ColSource => "Listed by", "Listé par";
        ColDirect => "Direct", "Direct";
        SourceScanner => "scanner", "scanner";
        SourceBuild => "build SBOM", "SBOM de build";
        SourceBoth => "both", "les deux";
        ScannerSaid => "scanner said {{version}}", "le scanner indiquait {{version}}";

        QueueKpiAgents => "Agents online", "Agents en ligne";
        QueueKpiBusy => "{{busy}} busy", "{{busy}} occupé(s)";
        QueueKpiRunning => "Running", "En cours";
        QueueKpiWaiting => "Waiting", "En attente";
        QueueKpiDone => "Completed in 24 h", "Terminés en 24 h";
        QueueKpiAverage => "{{average}} on average", "{{average}} en moyenne";
        DiffOrByNumber => "or by scan number", "ou par numéro d'analyse";
        DiffTitle => "Compare two scans", "Comparer deux analyses";
        DiffHint => "A repository's two newest scans, or two scans by number. One scan compared with itself says nothing changed.", "Les deux analyses les plus récentes d'un dépôt, ou deux analyses par numéro. Une analyse comparée à elle-même dit que rien n'a changé.";
        DiffRepository => "Repository", "Dépôt";
        DiffFrom => "From scan", "Depuis l'analyse";
        DiffTo => "To scan", "Jusqu'à l'analyse";
        DiffLatest => "Compare the newest two", "Comparer les deux dernières";
        DiffCompare => "Compare", "Comparer";
        DiffFigures => "{{from}} → {{to}}: {{added}} added, {{removed}} removed, {{version}} version change(s), {{licence}} licence change(s); {{introduced}} vulnerability(ies) introduced, {{resolved}} resolved.", "{{from}} → {{to}} : {{added}} ajouté(s), {{removed}} retiré(s), {{version}} changement(s) de version, {{licence}} changement(s) de licence ; {{introduced}} vulnérabilité(s) introduite(s), {{resolved}} résolue(s).";
        DiffUnreadable => "The SBOM of one of the scans cannot be read, so they are not compared: a comparison without it would read as components removed or as no change.", "Le SBOM de l'une des analyses est illisible : elles ne sont pas comparées, une comparaison sans lui se lirait comme des composants retirés ou comme aucun changement.";
        ColChange => "Change", "Changement";
        ColOld => "Before", "Avant";
        ColNew => "After", "Après";
        ColLicence => "Licence", "Licence";
        ColStatus => "Status", "Statut";
        ColIdentifier => "Identifier", "Identifiant";
        ColSeverity => "Severity", "Sévérité";
        ColPackage => "Package", "Paquet";

        BlastTitle => "Blast radius", "Rayon d'impact";
        BlastSubtitle => "What a CVE or a package reaches across the targets you see.", "Ce qu'une CVE ou un paquet atteint parmi les cibles que vous voyez.";
        BlastQuery => "A CVE identifier, or part of a package name or purl", "Un identifiant CVE, ou une partie d'un nom de paquet ou d'un purl";
        BlastFigures => "Score {{score}}/100 — {{targets}} target(s), {{direct}} direct and {{transitive}} transitive use(s), {{cves}} CVE(s).", "Score {{score}}/100 — {{targets}} cible(s), {{direct}} usage(s) direct(s) et {{transitive}} transitif(s), {{cves}} CVE.";
        BlastTruncated => "More findings matched than one picture holds: the figures cover the first {{count}}.", "Plus de constats correspondent que ce qu'une image contient : les chiffres couvrent les {{count}} premiers.";
        BlastPlaceholder => "CVE, package name or purl", "CVE, nom de paquet ou purl";
        BlastExplore => "Explore", "Explorer";
        BlastExamples => "Examples:", "Exemples :";
        BlastExploreThis => "Click a package to explore what it reaches.", "Un clic sur un paquet explore ce qu'il atteint.";
        BlastKindCve => "CVE", "CVE";
        BlastKindPackage => "Package", "Paquet";
        BlastScoreOf => "reach score {{score}} of 100", "score d'étendue {{score}} sur 100";
        BlastClear => "Clear", "Effacer";
        BlastKpiTargets => "Targets reached", "Cibles atteintes";
        BlastKpiUses => "Direct · transitive uses", "Usages directs · transitifs";
        BlastKpiCves => "Associated CVEs", "CVE associées";
        BlastKpiScore => "Reach score", "Score d'étendue";
        BlastRepository => "repository", "dépôt";
        BlastImage => "image", "image";
        BlastTransitive => "Transitive", "Transitif";
        ColPackageVersion => "Package · version", "Paquet · version";
        ColUse => "Use", "Usage";
        TopImpactTitle => "Packages reaching the most", "Paquets à la plus grande portée";
        ColTargets => "Targets", "Cibles";
        ColCves => "CVEs", "CVE";
        ColMaxCvss => "Max CVSS", "CVSS max";
        ColScore => "Score", "Score";
        ColEcosystem => "Ecosystem", "Écosystème";
        ColContext => "Branch or tag", "Branche ou tag";
        ColSourceFile => "Where", "Où";

        SurfaceTitle => "Attack surface", "Surface d'attaque";
        SurfaceSubtitle => "The API endpoints discovered in the repositories you see, and those exposed without authentication.", "Les points d'API découverts dans les dépôts que vous voyez, et ceux exposés sans authentification.";
        SurfaceKpiTotal => "Endpoints", "Points d'entrée";
        SurfaceKpiPublic => "Public", "Publics";
        SurfaceKpiInternal => "Internal", "Internes";
        SurfaceKpiUnauthenticated => "Without authentication", "Sans authentification";
        SurfaceKpiSensitive => "Sensitive, unprotected", "Sensibles non protégés";
        SurfaceFrameworksLabel => "Frameworks:", "Frameworks :";
        SurfaceFigures => "{{total}} endpoint(s): {{public}} public, {{internal}} internal, {{unauthenticated}} without authentication, {{sensitive}} sensitive and unprotected.", "{{total}} point(s) d'API : {{public}} publics, {{internal}} internes, {{unauthenticated}} sans authentification, {{sensitive}} sensibles et non protégés.";
        SurfaceHighRisk => "Exposed without authentication on a sensitive or public path", "Exposés sans authentification sur un chemin sensible ou public";
        SurfacePurge => "Purge the platform's attack surface", "Purger la surface d'attaque de la plateforme";
        SurfacePurgeConfirm => "Every discovered endpoint and contract of every repository is deleted. The next scan whose discovery runs writes them again. Continue?", "Tous les points d'API et contrats découverts de tous les dépôts sont supprimés. La prochaine analyse dont la découverte s'exécute les réécrit. Continuer ?";
        SurfacePurged => "The attack surface was purged.", "La surface d'attaque a été purgée.";
        ColMethod => "Method", "Méthode";
        ColPath => "Path", "Chemin";
        ColAuth => "Authentication", "Authentification";
        ColVisibility => "Visibility", "Visibilité";
        ColRepository => "Repository", "Dépôt";

        PathsTitle => "Attack paths", "Chemins d'attaque";
        PathsSubtitle => "Ingress, exposed endpoint, vulnerable component, secret, data store — per repository you see. No hop is drawn on reachability: nothing computes it.", "Entrée, point d'API exposé, composant vulnérable, secret, stockage de données — par dépôt que vous voyez. Aucun saut n'est tracé sur l'atteignabilité : rien ne la calcule.";
        PathsRisk => "Risk {{score}}", "Risque {{score}}";
        PathsCriticalOf => "{{critical}} critical path(s) of {{total}}", "{{critical}} chemin(s) critique(s) sur {{total}}";
        PathsFigures => "Risk {{score}}/100 — {{critical}} critical path(s) of {{total}}.", "Risque {{score}}/100 — {{critical}} chemin(s) critique(s) sur {{total}}.";
        PathsNodes => "{{count}} node(s) drawn (at most ten vulnerabilities and ten secrets; the score counts all).", "{{count}} nœud(s) dessiné(s) (au plus dix vulnérabilités et dix secrets ; le score les compte tous).";
        ScenarioUnauthRce => "An unauthenticated endpoint ({{method}} {{path}}) reaches {{identifier}} in {{package}}, then the data store.", "Un point d'API sans authentification ({{method}} {{path}}) atteint {{identifier}} dans {{package}}, puis le stockage de données.";
        ScenarioSecret => "A secret in plain text ({{file}}) leads to the data store.", "Un secret en clair ({{file}}) mène au stockage de données.";
        ScenarioNone => "Nothing chains together.", "Rien ne s'enchaîne.";
        NotePublicIngress => "Public ingress", "Entrée publique";
        NoteUnauthenticated => "Unauthenticated route", "Route sans authentification";
        NoteAuthenticatedPublic => "Authenticated public route", "Route publique authentifiée";
        NoteRceExploited => "Potential remote code execution, actively exploited", "Exécution de code à distance potentielle, activement exploitée";
        NoteRce => "Potential remote code execution", "Exécution de code à distance potentielle";
        NoteExploited => "Actively exploited", "Activement exploitée";
        NoteExecutable => "Executable", "Exécutable";
        NoteDataStore => "Sensitive data store", "Stockage de données sensibles";
        NoteCredential => "Hard-coded credential", "Identifiant codé en dur";

        HistoryTitle => "Triage history", "Historique de tri";
        HistorySubtitle => "What each scan found, and everything decided about it since — the trail that shows a finding was taken into account.", "Ce que chaque analyse a trouvé, et tout ce qui a été décidé depuis — la trace qui montre qu'un constat a été pris en compte.";
        ColVersion => "Version", "Version";
        ColScans => "Scans", "Analyses";
        ColLastScan => "Last scan", "Dernière analyse";
        ColOpen => "Open", "Ouverts";
        ColDecisions => "Decisions", "Décisions";
        DossierTitle => "Trail of {{name}}", "Trace de {{name}}";
        DossierGenerated => "Generated {{at}}", "Généré le {{at}}";
        DossierCsv => "CSV", "CSV";
        VersionOf => "version {{version}}", "version {{version}}";
        ScansCount => "{{n}} scans", "{{n}} analyses";
        Decisions => "{{n}} decisions", "{{n}} décisions";
        OneDecision => "1 decision", "1 décision";
        NoDecision => "none", "aucune";
        SeenIn => "seen in {{n}} scans", "vue dans {{n}} analyses";
        TabByScan => "By scan", "Par analyse";
        TabByIssue => "By issue", "Par vulnérabilité";
        ScanCounts => "{{found}} findings · {{new}} new · {{resolved}} resolved", "{{found}} constats · {{new}} nouveaux · {{resolved}} résolus";
        ColIssue => "Issue", "Vulnérabilité";
        ColState => "State", "État";
        ColTriage => "Triage", "Triage";
        OriginManual => "by hand", "à la main";
        OriginExpiry => "expiry", "expiration";
        OriginRule => "standing rule", "règle permanente";
        OriginBulk => "in bulk", "en lot";
        OriginApproval => "approval", "approbation";
        DossierScan => "Scan {{id}} — {{status}}, {{at}}", "Analyse {{id}} — {{status}}, {{at}}";
        DossierNoIssue => "No issue observed.", "Aucun problème observé.";
        DossierNoDecision => "Detected and never decided upon.", "Détecté et jamais tranché.";
        DossierDecision => "{{at}}: {{from}} → {{to}} by {{actor}} ({{origin}})", "{{at}} : {{from}} → {{to}} par {{actor}} ({{origin}})";
        DossierNobody => "nobody", "personne";
        DossierFailures => "{{n}} failures from {{from}} to {{to}}", "{{n}} échecs du {{from}} au {{to}}";
        DossierBack => "All repositories", "Tous les dépôts";

        ExceptionsTitle => "Exceptions register", "Registre des exceptions";
        ExceptionsSubtitle => "What somebody decided not to fix, and under what terms. Not the fixes.", "Ce que quelqu'un a décidé de ne pas corriger, et à quelles conditions. Pas les corrections.";
        ExceptionsGranted => "Granted", "Accordées";
        ExceptionsAwaiting => "Awaiting approval", "En attente d'approbation";
        ExceptionsLapsed => "Lapsed", "Échues";
        ExceptionsNever => "Never reviewed", "Jamais revues";
        ReviewTitle => "Review", "Revue";
        ExceptionsFigures => "{{granted}} granted, {{awaiting}} awaiting approval, {{lapsed}} lapsed, {{never}} never reviewed.", "{{granted}} accordée(s), {{awaiting}} en attente d'approbation, {{lapsed}} échue(s), {{never}} jamais revue(s).";
        ColDecision => "Decision", "Décision";
        ColJustification => "Justification", "Justification";
        ColDecidedBy => "Decided by", "Décidé par";
        ColExpires => "Expires", "Échéance";
        ColReviewed => "Last reviewed", "Dernière revue";
        Lapsed => "lapsed", "échue";
        NeverReviewed => "never", "jamais";
        ReviewConfirm => "Confirm", "Confirmer";
        ReviewExtend => "Extend", "Prolonger";
        ReviewRevoke => "Revoke", "Révoquer";
        ReviewMenuAria => "Other reviews of {{name}}", "Autres revues de {{name}}";
        ReviewComment => "Comment", "Commentaire";
        ReviewDate => "New date (YYYY-MM-DD)", "Nouvelle date (AAAA-MM-JJ)";
        ReviewDone => "The review was recorded.", "La revue a été enregistrée.";
        ReviewBadDate => "Write the date as YYYY-MM-DD.", "Écrivez la date au format AAAA-MM-JJ.";

        ThreatTitle => "Threat intelligence", "Renseignement sur les menaces";
        ThreatSubtitle => "CISA's catalogue of exploited vulnerabilities and FIRST's EPSS probabilities, as this installation last read them.", "Le catalogue CISA des vulnérabilités exploitées et les probabilités EPSS de FIRST, tels que cette installation les a lus en dernier.";
        KevTitle => "CISA KEV catalogue", "Catalogue CISA KEV";
        EpssTitle => "EPSS file", "Fichier EPSS";
        FeedSynced => "Synchronised", "Synchronisé";
        FeedFailed => "Failed", "En échec";
        FeedNever => "Never synchronised", "Jamais synchronisé";
        KevFigures => "Version {{version}}, released {{released}}: {{kev}} listed of {{total}} known; last read {{at}}.", "Version {{version}}, publiée le {{released}} : {{kev}} listées sur {{total}} connues ; dernière lecture le {{at}}.";
        EpssFigures => "Model {{model}}, scores of {{date}}: {{count}} CVE scored; last read {{at}}.", "Modèle {{model}}, scores du {{date}} : {{count}} CVE notées ; dernière lecture le {{at}}.";
        FeedError => "Last attempt {{at}}: {{error}}", "Dernière tentative le {{at}} : {{error}}";
        FeedInProgress => "A synchronisation is in progress.", "Une synchronisation est en cours.";
        FeedUpdated => "{{count}} open issue(s) updated.", "{{count}} problème(s) ouvert(s) mis à jour.";
        SyncButton => "Synchronise the feeds", "Synchroniser les flux";
        FeedKevLine => "version {{version}} · {{kev}} listed of {{total}} known", "version {{version}} · {{kev}} listées sur {{total}} connues";
        FeedEpssLine => "model {{model}} · scores of {{date}} · {{count}} CVE scored", "modèle {{model}} · scores du {{date}} · {{count}} CVE notées";
        FeedRead => "last read {{ago}}", "lu {{ago}}";
        FeedNeverRead => "never read", "jamais lu";
        KpiOpen => "Open vulnerabilities", "Vulnérabilités ouvertes";
        KpiKev => "Actively exploited (KEV)", "Activement exploitées (KEV)";
        KpiHighEpss => "EPSS of 20 % or more", "EPSS de 20 % ou plus";
        KpiMeanEpss => "Mean EPSS, of those measured", "EPSS moyen, des mesurés";
        NarrowAll => "All", "Toutes";
        NarrowNothing => "Nothing at this level.", "Rien à ce niveau.";
        SyncRunning => "Synchronising…", "Synchronisation…";
        LookupTitle => "Look a CVE up", "Rechercher une CVE";
        LookupNothing => "Neither feed records this identifier.", "Aucun des deux flux n'enregistre cet identifiant.";
        LookupFigures => "{{notes}} — EPSS {{score}} (percentile {{percentile}}).", "{{notes}} — EPSS {{score}} (percentile {{percentile}}).";
        ExplainButton => "Explain", "Expliquer";
        PrioritiesTitle => "Exploitation ranking", "Classement par exploitabilité";
        PrioritiesFigures => "{{total}} open vulnerability(ies), {{kev}} actively exploited, {{high}} with an EPSS of 20 % or more; mean EPSS {{mean}}.", "{{total}} vulnérabilité(s) ouverte(s), {{kev}} activement exploitée(s), {{high}} avec un EPSS de 20 % ou plus ; EPSS moyen {{mean}}.";
        ColPriority => "Priority", "Priorité";
        ColTier => "Tier", "Palier";
        ColAction => "Action", "Action";
        ColEpss => "EPSS", "EPSS";
        ColCvss => "CVSS", "CVSS";
        TierCritical => "Armed", "Armée";
        TierHigh => "Probable", "Probable";
        TierMedium => "Theoretical", "Théorique";
        TierLow => "Unlikely", "Peu probable";
        ActionKev24h => "Within 24 h (KEV)", "Sous 24 h (KEV)";
        Action48h => "Within 48 h", "Sous 48 h";
        Action7d => "Within 7 days", "Sous 7 jours";
        Action30d => "Within 30 days", "Sous 30 jours";
        ActionRoutine => "Routine", "Routine";

        VexTitle => "Import a VEX document", "Importer un document VEX";
        VexHint => "OpenVEX or CycloneDX; its not_affected statements are decided in your name on the issues you see, through the same triage rules as a decision taken by hand.", "OpenVEX ou CycloneDX ; ses déclarations not_affected sont tranchées en votre nom sur les problèmes que vous voyez, selon les mêmes règles de tri qu'une décision prise à la main.";
        VexPaste => "The document (JSON)", "Le document (JSON)";
        VexImport => "Import", "Importer";
        VexNotJson => "This is not a JSON document.", "Ce n'est pas un document JSON.";
        VexDone => "{{statements}} statement(s) read: {{matched}} issue(s) matched, {{triaged}} triaged not affected.", "{{statements}} déclaration(s) lue(s) : {{matched}} problème(s) concerné(s), {{triaged}} trié(s) non affecté(s).";
        VexPending => "The decisions wait for a second person's approval.", "Les décisions attendent l'approbation d'une seconde personne.";

        AdviceTitle => "Explanation of {{identifier}}", "Explication de {{identifier}}";
        AdviceWrittenHere => "Written by Vectispire from what it holds; no model was asked.", "Rédigée par Vectispire à partir de ce qu'il détient ; aucun modèle n'a été interrogé.";
        AdviceWrittenByModel => "Written by a model from six facts about this issue; it may be wrong, and it exempts nothing.", "Rédigée par un modèle à partir de six faits sur cette issue ; elle peut se tromper, et n'exempte de rien.";
        AdviceComponent => "Component: {{package}}, version {{version}}.", "Composant : {{package}}, version {{version}}.";
        AdviceNoComponent => "The affected component is unknown.", "Le composant concerné est inconnu.";
        AdviceKevListed => "Listed in the CISA KEV catalogue: exploitation in the wild has been reported.", "Inscrite au catalogue CISA KEV : une exploitation active a été signalée.";
        AdviceKevNotListed => "Not listed in the CISA KEV catalogue in use.", "Absente du catalogue CISA KEV en vigueur.";
        AdviceKevUnknown => "Exploitation in the wild is unknown: no synchronised catalogue answers for this identifier.", "L'exploitation active est inconnue : aucun catalogue synchronisé ne répond pour cet identifiant.";
        AdviceEpss => "EPSS probability: {{percent}} %.", "Probabilité EPSS : {{percent}} %.";
        AdviceEpssUnknown => "EPSS probability: unknown.", "Probabilité EPSS : inconnue.";
        AdviceExposure => "Exposure not assessed: Vectispire does not analyse whether your code calls this component.", "Exposition non évaluée : Vectispire n'analyse pas si votre code appelle ce composant.";
        AdviceFix => "Fix: upgrade to {{version}}.", "Correction : passer à {{version}}.";
        AdviceNoFix => "No fixed version is recorded.", "Aucune version corrigée n'est enregistrée.";
        AdviceCommand => "Command", "Commande";
        AdviceSuggestion => "Suggested VEX status: {{status}} — an exemption stays a person's decision.", "Statut VEX suggéré : {{status}} — une exemption reste la décision d'une personne.";

        ChannelsTitle => "Notification channels", "Canaux de notification";
        ChannelsSubtitle => "The channels switched on for this installation, and a test message for each.", "Les canaux activés sur cette installation, et un message de test pour chacun.";
        ColChannel => "Channel", "Canal";
        ColDestination => "Destination", "Destination";
        ColConfigured => "Configured", "Configuré";
        TestButton => "Send a test", "Envoyer un test";
        TestDelivered => "Delivered.", "Distribué.";
        TestNotDelivered => "Not delivered: the destination is refused by the outbound policy, could not be reached, or did not accept it. The cause is in the server log.", "Non distribué : la destination est refusée par la politique sortante, injoignable, ou ne l'a pas accepté. La cause est dans le journal du serveur.";
        TestNotConfigured => "This channel has no destination yet.", "Ce canal n'a pas encore de destination.";

        QueueTitle => "Scan queue", "File d'analyses";
        QueueSubtitle => "What runs, what waits, and why a scan waits.", "Ce qui tourne, ce qui attend, et pourquoi une analyse attend.";
        QueueFigures => "{{online}} of {{total}} agent(s) online, {{busy}} busy; {{running}} running, {{pending}} waiting; {{completed}} completed in 24 h, {{average}} s on average.", "{{online}} agent(s) en ligne sur {{total}}, {{busy}} occupé(s) ; {{running}} en cours, {{pending}} en attente ; {{completed}} terminée(s) en 24 h, {{average}} s en moyenne.";
        QueueRunning => "Running", "En cours";
        QueuePending => "Waiting", "En attente";
        ColAgent => "Agent", "Agent";
        ColWaited => "Waited", "Attente";
        ColLabel => "Label", "Étiquette";
        ColWhy => "Why it waits", "Pourquoi elle attend";
        WaitNoRoute => "No enabled agent carries its label.", "Aucun agent activé ne porte son étiquette.";
        WaitNoExecutor => "No online worker can run this kind of target now.", "Aucun exécutant en ligne ne peut traiter ce type de cible maintenant.";
        WaitTurn => "Its turn ({{position}}).", "Son tour ({{position}}).";
        UnroutableTitle => "Labels nobody serves", "Étiquettes que personne ne sert";
        UnservedTitle => "Credentialed scans no capable executor takes", "Analyses avec identifiants qu'aucun exécutant capable ne prend";
        UnservedFigures => "{{scans}} scan(s) waiting, labels {{labels}}; agents a pinned signing key and an updated agent would bring back: {{agents}}.", "{{scans}} analyse(s) en attente, étiquettes {{labels}} ; agents qu'une clé de signature épinglée et un agent à jour remettraient en service : {{agents}}.";
        NoLabel => "(none)", "(aucune)";
        BuiltInAbsent => "This control plane runs no built-in worker: every scan is an agent's.", "Ce plan de contrôle n'exécute aucun worker intégré : chaque analyse revient à un agent.";
    }
}

/// A feed's state, in words.
#[must_use]
pub const fn feed_state(state: FeedState) -> Words {
    match state {
        FeedState::Synced => Words::FeedSynced,
        FeedState::Failed => Words::FeedFailed,
        FeedState::NeverSynced => Words::FeedNever,
    }
}

/// A node's note, in words.
#[must_use]
pub const fn note(note: NodeNote) -> Words {
    match note {
        NodeNote::PublicIngress => Words::NotePublicIngress,
        NodeNote::UnauthenticatedRoute => Words::NoteUnauthenticated,
        NodeNote::AuthenticatedPublicRoute => Words::NoteAuthenticatedPublic,
        NodeNote::RceActivelyExploited => Words::NoteRceExploited,
        NodeNote::RceExecutable => Words::NoteRce,
        NodeNote::ActivelyExploited => Words::NoteExploited,
        NodeNote::Executable => Words::NoteExecutable,
        NodeNote::SensitiveDataStore => Words::NoteDataStore,
        NodeNote::HardcodedCredential => Words::NoteCredential,
    }
}

/// A scenario's template, its parameters filled by the caller.
#[must_use]
pub const fn scenario(scenario: Scenario) -> Words {
    match scenario {
        Scenario::UnauthRceChain => Words::ScenarioUnauthRce,
        Scenario::PlaintextSecret => Words::ScenarioSecret,
        Scenario::NoCriticalPath => Words::ScenarioNone,
    }
}

#[must_use]
pub const fn tier(tier: PriorityTier) -> Words {
    match tier {
        PriorityTier::CriticalArmed => Words::TierCritical,
        PriorityTier::HighProbable => Words::TierHigh,
        PriorityTier::MediumTheoretical => Words::TierMedium,
        PriorityTier::LowProbability => Words::TierLow,
    }
}

#[must_use]
pub const fn action(action: RecommendedAction) -> Words {
    match action {
        RecommendedAction::P0Kev24h => Words::ActionKev24h,
        RecommendedAction::P048h => Words::Action48h,
        RecommendedAction::P17d => Words::Action7d,
        RecommendedAction::P230d => Words::Action30d,
        RecommendedAction::P3Routine => Words::ActionRoutine,
    }
}

#[must_use]
pub const fn kev(listing: KevListing) -> Words {
    match listing {
        KevListing::Listed => Words::AdviceKevListed,
        KevListing::NotListed => Words::AdviceKevNotListed,
        KevListing::Unknown => Words::AdviceKevUnknown,
    }
}
