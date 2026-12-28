//! The governance and administration screens' words — the gate's policies written, the audit log's filters,
//! the SIEM export, the ticket tracker's inbound webhooks and CA, an agent's concurrency, the licence
//! conflicts' release and the export schema — in English and in French, taken from the Angular interface's
//! dictionaries where it had the sentence. **Each word is written with both languages or not at all.**

words! {
    /// A word of the governance and administration screens.
    pub enum Words {
        // ------------------------------------------------------------------ the gate's policies
        GateAddOverride => "Add an override", "Ajouter une dérogation";
        GateEditGlobal => "Edit the global policy", "Modifier la politique globale";
        GateNotSet => "not set", "non posée";
        GateBuiltinExplain => "What applies where nothing is stored — the code's own choice, kept visible so a stored policy is read as a departure from something rather than as the only rule there is.", "Ce qui s'applique là où rien n'est stocké — le choix propre du code, gardé visible pour qu'une politique stockée se lise comme un écart par rapport à quelque chose plutôt que comme la seule règle existante.";
        GateBuiltinTriagedNote => "not counted — an argued exemption is the point of triage", "non comptés — une exemption argumentée est la raison d'être du triage";
        GateBuiltinModelNote => "not counted — a hostile repository can steer a local model", "non comptée — un dépôt hostile peut orienter un modèle local";
        GateBuiltinPluginsNote => "not counted — a third-party tool's “critical” must not fail a build nobody warned", "non comptés — la « critique » d'un outil tiers ne doit pas faire échouer une construction sans prévenir";
        GateNothingStored => "Nothing is stored, so the built-in policy applies to every target: fail at {{threshold}}, and on anything actively exploited. Triaged findings and model review are excluded.", "Rien n'est stocké, donc la politique intégrée s'applique à toute cible : échec à partir de {{threshold}}, et sur tout ce qui est activement exploité. Les constats triés et la revue du modèle sont exclus.";
        GateOverridesExplain => "A target listed here is judged by its own rules. Removing an override does not relax anything by itself — the target goes back to following the global policy.", "Une cible listée ici est jugée selon ses propres règles. Retirer une dérogation ne relâche rien en soi — la cible revient simplement à suivre la politique globale.";
        GateThreshold => "Threshold:", "Seuil :";
        GateExploited => "Actively exploited:", "Activement exploité :";
        GateFixableOnly => "Fixable only:", "Corrigeables seulement :";
        GateTriaged => "Triaged findings:", "Constats triés :";
        GateModelReview => "Model review:", "Revue du modèle :";
        GatePlugins => "Plugins and imports:", "Plugins et imports :";
        GateUnexamined => "Unexamined targets:", "Cibles non examinées :";
        GateFailsBuild => "fails the build", "fait échouer la construction";
        GateFailBuild => "fail the build", "font échouer la construction";
        GatePass => "pass", "passent";
        GateYes => "yes", "oui";
        GateNo => "no", "non";
        GateVersionColumn => "Version", "Version";
        GateDialogTitle => "Policy for {{scope}}", "Politique pour {{scope}}";
        GateScopeGlobal => "the global policy", "la politique globale";
        GateScopeNew => "a new override", "une nouvelle dérogation";
        GateChooseTarget => "Choose a repository or container", "Choisissez un dépôt ou un conteneur";
        GateNoCandidate => "Every target you can see already has an override, or none could be read.", "Chaque cible visible a déjà une dérogation, ou aucune n'a pu être lue.";
        GateFailAt => "Fail the build at", "Faire échouer la construction à partir de";
        GateThresholdHint => "“No severity rule” is not the same as a low threshold: nothing fails on severity, and only the switches below can fail a build.", "« Aucune règle de sévérité » n'est pas un seuil bas : rien n'échoue sur la sévérité, et seuls les interrupteurs ci-dessous peuvent faire échouer une construction.";
        GateFailKev => "Fail on actively exploited findings", "Échouer sur les constats activement exploités";
        GateFailKevHint => "A medium exploited in the wild outranks a critical that never has been.", "Une moyenne exploitée dans la nature prime sur une critique qui ne l'a jamais été.";
        GateFixableToggle => "Only count findings that have a fix", "Ne compter que les constats ayant un correctif";
        GateFixableHint => "Reasonable as a choice, dangerous as a default: it tolerates an exploited vulnerability with no fix.", "Raisonnable comme choix, dangereux comme défaut : cela tolère une vulnérabilité exploitée sans correctif.";
        GateTriagedToggle => "Count findings that were triaged", "Compter les constats qui ont été triés";
        GateTriagedHint => "Off by default — an argued exemption is what triage is for.", "Désactivé par défaut — une exemption argumentée est ce à quoi sert le triage.";
        GateAiToggle => "Count the local model's review", "Compter la revue du modèle local";
        GateAiHint => "Off by default: the model reads the repository's own source, and an invented “critical” would fail somebody's build.", "Désactivé par défaut : le modèle lit le code source du dépôt lui-même, et une « critique » inventée ferait échouer la construction de quelqu'un.";
        GatePluginsToggle => "Count plugin and imported findings", "Compter les constats des plugins et des imports";
        GatePluginsHint => "Off by default: findings from a plugin or a SARIF import come from a tool you registered or a source you declared, and the severities are that tool's own. Turn it on for a policy that should fail on them.", "Désactivé par défaut : les constats d'un plugin ou d'un import SARIF viennent d'un outil que vous avez enregistré ou d'une source que vous avez déclarée, et leurs sévérités sont celles de cet outil. Activez-le pour une politique qui doit échouer sur eux.";
        GateCoverageToggle => "Fail when no rule covers the target", "Échouer quand aucune règle ne couvre la cible";
        GateCoverageHint => "Off by default. A target whose ecosystems no installed rule reaches reports no code finding, and an empty result passes every policy — this makes “not examined” block instead of inform.", "Désactivé par défaut. Une cible dont aucun jeu de règles installé n'atteint les écosystèmes ne remonte aucun constat de code, et un résultat vide satisfait toute politique — ceci fait bloquer « non examiné » au lieu de l'informer.";
        GateNoteLabel => "Why (kept with the version)", "Pourquoi (conservé avec la version)";
        GateErrorNoTarget => "Choose the repository or container this policy is for.", "Choisissez le dépôt ou le conteneur auquel cette politique s'applique.";
        GateErrorThreshold => "Choose a threshold, or “no severity rule”.", "Choisissez un seuil, ou « aucune règle de sévérité ».";
        GateErrorNoteTooLong => "The note is longer than {{max}} characters.", "La note dépasse {{max}} caractères.";
        GateErrorRefused => "The policy was refused.", "La politique a été refusée.";
        GateErrorRemove => "Could not remove the override.", "Impossible de retirer la dérogation.";
        GateErrorTargets => "The repositories and containers could not be read:", "Les dépôts et conteneurs n'ont pas pu être lus :";
        GateAriaEdit => "Edit the override for {{name}}", "Modifier la dérogation de {{name}}";
        GateAriaRemove => "Remove the override for {{name}}", "Retirer la dérogation de {{name}}";
        GateRemoveQuestion => "Remove the override for {{name}}?", "Retirer la dérogation de {{name}} ?";
        GateRemoveConsequence => "The target goes back to following the global policy. The versions it had stay readable, so a verdict that named one can still be explained.", "La cible revient à la politique globale. Ses versions restent lisibles : un verdict qui en nommait une s'explique encore.";
        GateRemoveAction => "Remove the override", "Retirer la dérogation";
        GateSaved => "Saved: {{scope}}, version {{n}}.", "Enregistrée : {{scope}}, version {{n}}.";
        GateRemoved => "Override removed: {{name}} follows the global policy again.", "Dérogation retirée : {{name}} suit de nouveau la politique globale.";
        GateUnnamedTarget => "{{kind}} #{{id}}", "{{kind}} n° {{id}}";
        GateKindRepository => "repository", "dépôt";
        GateKindContainer => "container", "conteneur";
        GateReadOnly => "Read only: a security lead changes the policies.", "Lecture seule : un responsable sécurité modifie les politiques.";

        // ------------------------------------------------------------------ the audit log's filters
        AuditFilters => "Filter the audit log", "Filtrer le journal d'audit";
        AuditAllOperations => "All operations", "Toutes les opérations";
        AuditUserLabel => "User", "Utilisateur";
        AuditUserPlaceholder => "exact user name", "nom d'utilisateur exact";
        AuditSearchLabel => "Search", "Recherche";
        AuditSearchPlaceholder => "in the descriptions and resources", "dans les descriptions et ressources";
        AuditApply => "Filter", "Filtrer";
        AuditClear => "Clear the filters", "Effacer les filtres";
        AuditNoMatch => "No entry matches these filters.", "Aucune entrée ne correspond à ces filtres.";
        AuditOperationsUnread => "The list of operations could not be read; the user and the search still filter.", "La liste des opérations n'a pas pu être lue ; l'utilisateur et la recherche filtrent toujours.";
        AuditSearchTooLong => "The search is at most {{max}} characters.", "La recherche compte au plus {{max}} caractères.";
        AuditFiltered => "Filtered: {{total}} entries match.", "Filtré : {{total}} entrées correspondent.";

        // ------------------------------------------------------------------ the SIEM export
        MenuSiem => "SIEM export", "Export SIEM";
        SiemTitle => "SIEM & SOC real-time event streaming (CEF)", "Diffusion en temps réel SIEM & SOC (format CEF)";
        SiemSubtitle => "Forward security events in ArcSight CEF — actively exploited vulnerabilities, gate refusals, sign-in and MFA ceilings, privilege, key and triage decisions, audit-log integrity. Each is sent after the change that caused it commits, and retried if the collector is down.", "Transmettre les événements de sécurité au format ArcSight CEF — vulnérabilités activement exploitées, refus de gate, plafonds de connexion et de MFA, décisions de privilèges, de clés et de triage, intégrité du journal d'audit. Chacun part après la validation du changement qui l'a causé, et est retenté si le collecteur est indisponible.";
        SiemStateTitle => "Current state", "État actuel";
        SiemOn => "Streaming is on", "La diffusion est active";
        SiemOff => "Streaming is off", "La diffusion est désactivée";
        SiemNeverSaved => "Never saved: the defaults apply — off, the webhook, high and above.", "Jamais enregistrée : les valeurs par défaut s'appliquent — désactivée, webhook, élevée et au-delà.";
        SiemSavedOn => "Last saved on {{when}}", "Dernier enregistrement le {{when}}";
        SiemCollector => "Collector:", "Collecteur :";
        SiemNoCollector => "none", "aucun";
        SiemHeaderSaved => "An authorization header is saved.", "Un en-tête d'autorisation est enregistré.";
        SiemNoHeader => "No authorization header.", "Aucun en-tête d'autorisation.";
        SiemCaPinned => "Collector CA pinned: {{subject}}, valid until {{date}}", "CA du collecteur épinglée : {{subject}}, valide jusqu'au {{date}}";
        SiemCaUnreadable => "The stored collector CA no longer reads as a CA certificate: replace it.", "La CA du collecteur enregistrée ne se lit plus comme un certificat d'autorité : remplacez-la.";
        SiemEnable => "Enable event streaming", "Activer la diffusion d'événements";
        SiemProtocol => "Protocol / target type", "Protocole / type de collecteur";
        SiemProtocolWebhook => "HTTPS webhook / Splunk HEC / Sentinel collector", "Webhook HTTPS / Splunk HEC / collecteur Sentinel";
        SiemProtocolUdp => "Syslog (UDP)", "Syslog (UDP)";
        SiemProtocolTcp => "Syslog (TCP)", "Syslog (TCP)";
        SiemProtocolTls => "Syslog (TLS encrypted)", "Syslog (chiffré TLS)";
        SiemMinSeverity => "Minimum forwarded severity", "Sévérité minimale transmise";
        SiemSevCritical => "Critical only (KEV, audit-log integrity)", "Critique uniquement (KEV, intégrité du journal d'audit)";
        SiemSevHigh => "High and above (default)", "Élevée et au-delà (par défaut)";
        SiemSevMedium => "Medium and above", "Moyenne et au-delà";
        SiemSevAll => "All security events", "Tous les événements de sécurité";
        SiemMinSeverityHint => "CEF bands: critical 9–10, high 7–8, medium 4–6. The connection test always goes through.", "Bandes CEF : critique 9–10, élevée 7–8, moyenne 4–6. Le test de connexion passe toujours.";
        SiemEndpoint => "Collector endpoint", "Point d'arrivée du collecteur";
        SiemEndpointHintWebhook => "An http(s) URL, sent a JSON POST {\"cef\": \"…\"}, redirects refused. A private address needs an administrator to enable “Allow a private SIEM destination”.", "Une URL http(s), qui reçoit un POST JSON {\"cef\": \"…\"}, redirections refusées. Une adresse privée demande qu'un administrateur active « Autoriser une destination SIEM privée ».";
        SiemEndpointHintSyslog => "host:port — [address]:port for IPv6 — with no scheme: the protocol decides the transport. RFC 5424, octet-counted over TCP and TLS; TLS verifies the collector's name against the server's trust store, or against the collector CA pinned below. A private address needs an administrator to enable “Allow a private SIEM destination”.", "hôte:port — [adresse]:port en IPv6 — sans schéma : le protocole choisit le transport. RFC 5424, préfixé de sa longueur en TCP et TLS ; TLS vérifie le nom du collecteur contre le magasin de confiance du serveur, ou contre la CA du collecteur épinglée ci-dessous. Une adresse privée demande qu'un administrateur active « Autoriser une destination SIEM privée ».";
        SiemAuth => "Authorization header", "En-tête d'autorisation";
        SiemAuthPlaceholder => "Bearer <token> or Splunk <hec_token> (leave empty to keep current — a new endpoint needs it typed again)", "Bearer <token> ou Splunk <hec_token> (laisser vide pour conserver — un nouveau point d'arrivée demande de le ressaisir)";
        SiemAuthHint => "Sent with the webhook only: a syslog frame has nowhere to carry it.", "Envoyé avec le webhook seulement : une trame syslog n'a nulle part où le porter.";
        SiemCa => "Collector CA (PEM)", "CA du collecteur (PEM)";
        SiemCaHint => "The CA that issued the collector's certificate, in PEM (-----BEGIN CERTIFICATE-----). Used for this collector only, in place of the server's trust store; the collector's name is still verified. Leave empty to use the server's trust store.", "L'autorité qui a émis le certificat du collecteur, en PEM (-----BEGIN CERTIFICATE-----). Utilisée pour ce collecteur seulement, à la place du magasin de confiance du serveur ; le nom du collecteur reste vérifié. Laisser vide pour utiliser le magasin de confiance du serveur.";
        SiemSave => "Save the SIEM configuration", "Enregistrer la configuration SIEM";
        SiemTest => "Test the connection", "Tester la connexion";
        SiemTesting => "Testing…", "Test en cours…";
        SiemSaved => "SIEM configuration saved.", "Configuration SIEM enregistrée.";
        SiemErrorLoad => "Could not load the SIEM configuration.", "Impossible de charger la configuration SIEM.";
        SiemErrorSave => "Saving the SIEM configuration failed.", "L'enregistrement de la configuration SIEM a échoué.";
        SiemErrorTest => "The connection test could not be run.", "Le test de connexion n'a pas pu être exécuté.";
        SiemEndpointRequired => "Give the collector's endpoint first.", "Renseignez d'abord le point d'arrivée du collecteur.";
        SiemEnabledNeedsEndpoint => "An enabled export needs an endpoint: it would otherwise queue nothing and say so to nobody.", "Un export activé demande un point d'arrivée : sinon il ne mettrait rien en file et ne le dirait à personne.";
        SiemEndpointTooLong => "The endpoint is longer than {{max}} characters.", "Le point d'arrivée dépasse {{max}} caractères.";
        SiemTestDelivered => "Delivered:", "Livré :";
        SiemTestNotDelivered => "Not delivered:", "Non livré :";
        SiemReadOnly => "Read only: a security lead changes and tests the export.", "Lecture seule : un responsable sécurité modifie et teste l'export.";

        // ------------------------------------------------------------------ the ticket tracker's sync
        TicketSyncTitle => "Two-way synchronisation (inbound webhooks)", "Synchronisation bidirectionnelle (webhooks entrants)";
        TicketWebhookHelp => "Register these webhook URLs in your ticket tracker (Jira, GitLab, GitHub, ServiceNow). When somebody closes a ticket there as fixed, declined or a false positive, Vectispire applies the same triage decision and records it in the audit log.", "Configurez ces URL de webhook dans vos gestionnaires de tickets (Jira, GitLab, GitHub, ServiceNow). Lorsqu'un ticket y est fermé comme corrigé, refusé ou faux positif, Vectispire applique la même décision de triage et la consigne dans le journal d'audit.";
        WebhookJira => "Jira webhook", "Webhook Jira";
        WebhookGitlab => "GitLab webhook", "Webhook GitLab";
        WebhookGithub => "GitHub webhook", "Webhook GitHub";
        WebhookServicenow => "ServiceNow webhook", "Webhook ServiceNow";
        CopyUrl => "Copy the URL of the {{provider}}", "Copier l'URL du {{provider}}";
        CopyShort => "Copy", "Copier";
        Copied => "Copied to clipboard", "Copié dans le presse-papiers";
        CopyRefused => "The browser refused the copy: select the address and copy it.", "Le navigateur a refusé la copie : sélectionnez l'adresse et copiez-la.";
        TicketCaTitle => "Tracker CA", "CA du gestionnaire de tickets";
        TicketCaNone => "No CA pinned: the tracker's certificate is checked against the server's trust store.", "Aucune CA épinglée : le certificat du gestionnaire est vérifié contre le magasin de confiance du serveur.";
        TicketCaPinned => "Pinned: {{subject}}, valid until {{date}}", "Épinglée : {{subject}}, valide jusqu'au {{date}}";
        TicketCaUnreadable => "The stored CA no longer reads as a CA certificate: no ticket is opened or closed until it is replaced.", "La CA enregistrée ne se lit plus comme un certificat d'autorité : aucun ticket n'est ouvert ni fermé tant qu'elle n'est pas remplacée.";
        TicketCaWhere => "It is pasted in the settings, as “Tracker CA (PEM)”.", "Elle se colle dans les réglages, sous « CA du gestionnaire de tickets (PEM) ».";
        TicketCaErrorLoad => "The tracker CA's state could not be read.", "L'état de la CA du gestionnaire n'a pas pu être lu.";

        // ------------------------------------------------------------------ an agent's concurrency
        AgentsMenuAria => "Gestures for {{name}}", "Gestes pour {{name}}";
        AgentsMenuDisable => "Disable", "Désactiver";
        AgentsMenuEnable => "Re-enable", "Réactiver";
        AgentsMenuConcurrency => "Scans at once…", "Analyses en parallèle…";
        AgentsMenuRequireSigning => "Require signed results", "Exiger des résultats signés";
        AgentsMenuStopSigning => "Stop requiring signatures", "Ne plus exiger de signature";
        AgentsMenuResetSealing => "Forget the sealing key", "Oublier la clé de scellement";
        AgentsMenuDelete => "Delete", "Supprimer";
        AgentsAriaConcurrency => "Change how many scans {{name}} runs at once", "Modifier le nombre d'analyses que {{name}} mène en parallèle";
        AgentsConcurrentTitle => "Concurrent scans — {{name}}", "Analyses simultanées — {{name}}";
        AgentsConcurrentHint => "Between 1 and 16. Each scan runs its scanner containers on the agent's machine, one after the other: allow about one CPU core and 2 GB of memory per scan, and 3 GB of free disk. A lowered limit applies to the next claim — running scans finish.", "Entre 1 et 16. Chaque analyse lance ses conteneurs de scanners sur la machine de l'agent, l'un après l'autre : comptez environ un cœur CPU et 2 Go de mémoire par analyse, et 3 Go de disque libre. Une limite abaissée s'applique à la prochaine prise en charge — les analyses en cours se terminent.";
        AgentsMixedArchitectures => "These agents run on different architectures and no platform is set for image scans: each analyses its own variant of an image, and the findings on its system packages are kept once per architecture — a triage made on one does not follow to the other. Set VECTISPIRE_IMAGE_SCAN_PLATFORM on the control plane to the platform that runs in production (for example linux/amd64).", "Ces agents tournent sur des architectures différentes et aucune plateforme n'est fixée pour l'analyse des images : chacun analyse sa propre variante d'une image, et les constats sur ses paquets système sont gardés une fois par architecture — un triage fait sur l'une ne suit pas sur l'autre. Fixez VECTISPIRE_IMAGE_SCAN_PLATFORM sur le plan de contrôle à la plateforme qui tourne en production (par exemple linux/amd64).";
        AgentsErrorConcurrency => "Could not change the number of concurrent scans.", "Impossible de modifier le nombre d'analyses simultanées.";
        AgentsErrorConcurrencyRange => "Concurrent scans must be a whole number between {{min}} and {{max}}.", "Le nombre d'analyses simultanées doit être un entier entre {{min}} et {{max}}.";
        AgentsConcurrencyChanged => "{{name}} now runs up to {{max}} scans at once.", "{{name}} mène désormais jusqu'à {{max}} analyses à la fois.";

        // ------------------------------------------------------------------ the licence conflicts' release
        LicensesProprietary => "Proprietary or commercial product", "Produit propriétaire ou commercial";
        LicensesReleaseProprietary => "Proprietary or commercial product", "Produit propriétaire ou commercial";
        LicensesReleasePermissive => "Open source, permissive licence", "Open source, licence permissive";
        LicensesReleaseGpl => "Open source under the GPL", "Open source sous GPL";
        LicensesMatrixRelease => "Product released as", "Produit diffusé comme";
        LicensesMatrixHint => "Hover a cell for its reason.", "Survolez une case pour sa raison.";
        LicensesCompatible => "Compatible", "Compatible";
        LicensesConditional => "Under conditions", "Sous conditions";
        LicensesIncompatible => "Incompatible", "Incompatible";
        LicensesNotePermissive => "A permissive licence asks only for its notice to be kept.", "Une licence permissive demande seulement de garder sa mention.";
        LicensesNoteWeak => "A weak copyleft reaches the library itself: its changes are published, the product around it is not.", "Un copyleft faible touche la bibliothèque elle-même : ses modifications sont publiées, pas le produit autour.";
        LicensesNoteStrongProprietary => "A strong copyleft would put the whole product under its licence: no proprietary release with it.", "Un copyleft fort mettrait tout le produit sous sa licence : pas de diffusion propriétaire avec lui.";
        LicensesNoteStrongPermissive => "A strong copyleft turns the release into one under its own licence.", "Un copyleft fort fait passer la diffusion sous sa propre licence.";
        LicensesNoteStrongGpl => "A product already under the GPL takes a strong copyleft as it is.", "Un produit déjà sous GPL accepte un copyleft fort tel quel.";
        LicensesNoteForbidden => "Refused by the policy, whatever the release.", "Refusée par la politique, quelle que soit la diffusion.";
        LicensesVerdictForbidden => "Forbidden licence", "Licence interdite";
        LicensesVerdictStrongProprietary => "Strong copyleft in a proprietary product", "Copyleft fort dans un produit propriétaire";
        LicensesVerdictStrongReciprocal => "Strong copyleft, reciprocal", "Copyleft fort, réciproque";
        LicensesVerdictWeak => "Weak copyleft", "Copyleft faible";
        LicensesVerdictPermissive => "Permissive", "Permissive";
        LicensesVerdictUnknown => "Unknown licence", "Licence inconnue";
        LicensesConflictsOpen => "Conflicts with an open-source release", "Conflits avec une diffusion open source";
        LicensesProprietaryHint => "Switched off, the conflicts are those of a product released under an open licence: a strong copyleft is then reciprocal rather than forbidden.", "Désactivé, les conflits sont ceux d'un produit diffusé sous licence ouverte : un copyleft fort devient alors réciproque plutôt qu'interdit.";

        // ------------------------------------------------------------------ the export schema
        SchemaTitle => "The project export's schema", "Le schéma de l'export de projet";
        SchemaHint => "The JSON Schema of the document a report plugin is handed — major {{major}}, the one this installation produces.", "Le schéma JSON du document qu'un plugin de rapport reçoit — majeure {{major}}, celle que produit cette installation.";
        SchemaButton => "Export schema (JSON)", "Schéma de l'export (JSON)";
        SchemaPreparing => "Preparing the schema…", "Préparation du schéma…";
        SchemaError => "The export schema could not be downloaded.", "Le schéma de l'export n'a pas pu être téléchargé.";
        // The registration form's list had no name: axe-core's `select-name` once /plugins was examined.
        PluginsRegistry => "Registry the manifest is registered in", "Registre où le manifeste est enregistré";
    }
}
