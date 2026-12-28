//! The configuration screens' words — settings, rule sets, plugins, licences — in English and in French.
//! **Each word is written with both languages or not at all**: the macro takes the pair, and the one
//! `match` it writes holds both arms, as [`super::Text`] does.

use vectispire_contracts::settings::Section;

words! {
    /// A word of the configuration screens.
    pub enum Words {
        MenuSettings => "Settings", "Paramètres";
        MenuRuleSets => "Rule sets", "Jeux de règles";
        MenuPlugins => "Plugins", "Plugins";
        MenuLicenses => "Licences", "Licences";

        SettingsTitle => "Settings", "Paramètres";
        SettingsSubtitle => "What Vectispire looks at, what it keeps, and what it announces.", "Ce que Vectispire examine, ce qu'il conserve et ce qu'il annonce.";
        SettingsSave => "Save", "Enregistrer";
        SettingsSaved => "Settings saved.", "Paramètres enregistrés.";
        SettingsNothingChanged => "Nothing changed.", "Rien n'a changé.";
        SettingsErrorLoad => "Could not load the settings.", "Impossible de charger les paramètres.";
        SettingsErrorSave => "Saving failed.", "L'enregistrement a échoué.";
        SettingsByDefault => "default", "par défaut";
        SettingsSet => "set", "modifié";
        SettingsDetails => "Details", "Détails";
        SettingsGovernorOnly => "Only a platform governor may change this rule.", "Seul un gouverneur de la plateforme peut modifier cette règle.";
        SettingsReadOnlyGovernor => "Read only: only a platform governor may change these rules.", "Lecture seule : seul un gouverneur de la plateforme peut modifier ces règles.";
        SettingsReadOnlyAdministrator => "Read only: only an administrator may change these rules.", "Lecture seule : seul un administrateur peut modifier ces règles.";
        SettingsContents => "Settings sections", "Sections des paramètres";
        SettingsAdministratorOnly => "Only an administrator may change this setting.", "Seul un administrateur peut modifier ce paramètre.";
        SettingsWithheld => "Withheld: only an administrator reads it.", "Masqué : seul un administrateur le lit.";
        SettingsCredentialsTitle => "Credentials", "Identifiants";
        SettingsCredentialsHint => "Encrypted at rest and never shown again: saving an empty field clears the credential.", "Chiffrés au repos et jamais réaffichés : enregistrer un champ vide efface l'identifiant.";
        SettingsConfigured => "configured", "configuré";
        SettingsNotConfigured => "none", "aucun";
        SettingsCredentialSaved => "Credential saved.", "Identifiant enregistré.";
        SettingsTicketToken => "Tracker access token", "Jeton d'accès au gestionnaire de tickets";
        SettingsWebhookSecret => "Webhook signing secret", "Secret de signature des webhooks";
        SettingsOpenaiKey => "OpenAI API key", "Clé d'API OpenAI";
        SettingsTicketWebhookSecret => "Inbound webhook secret", "Secret du webhook entrant";
        SettingsTokenExpiresOn => "Expires on {{date}}", "Expire le {{date}}";
        SettingsTokenExpiryUnknown => "Expiry unknown.", "Expiration inconnue.";
        SettingsTokenRefused => "The tracker refuses this token (HTTP {{status}}) since {{date}} UTC.", "Le gestionnaire de tickets refuse ce jeton (HTTP {{status}}) depuis le {{date}} UTC.";
        SettingsTrackerSuspended => "Suspended — the platform governor switched {{integration}} off.", "Suspendu — le gouverneur de la plateforme a désactivé {{integration}}.";
        SettingsTestModel => "Test the model endpoint", "Tester le point d'accès du modèle";
        SettingsTestFailed => "The test could not be run:", "Le test n'a pas pu être exécuté :";
        SettingsTrue => "on", "activé";
        SettingsFalse => "off", "désactivé";

        SectionAccess => "Access", "Accès";
        SectionTriage => "VEX Triage & Approval", "Triage VEX et approbation";
        SectionEnrichment => "Enrichment", "Enrichissement";
        SectionEndOfLife => "End of life", "Fin de vie";
        SectionScheduling => "Scheduling", "Planification";
        SectionRemediation => "Remediation deadlines", "Délais de remédiation";
        SectionRetention => "Retention", "Conservation";
        SectionNotifications => "Notifications", "Notifications";
        SectionLicenses => "Licenses", "Licences";
        SectionChecklists => "Security checklists", "Checklists de sécurité";
        SectionTickets => "Ticket tracker", "Gestionnaire de tickets";
        SectionModelReview => "OWASP review", "Revue OWASP";
        SectionInterface => "Interface", "Interface";

        RuleSetsTitle => "Rule sets", "Jeux de règles";
        RuleSetsSubtitle => "The Semgrep rules every scan runs beside the bundled one. Activating a set resolves the open issues of the rules that leave it — said before, accepted by its number.", "Les règles Semgrep que chaque analyse exécute à côté de la règle fournie. Activer un jeu résout les constats ouverts des règles qui le quittent — annoncé avant, accepté par leur nombre.";
        RuleSetsNone => "No rule set uploaded: scans run the bundled rule alone.", "Aucun jeu de règles chargé : les analyses n'exécutent que la règle fournie.";
        RuleSetsColName => "Name", "Nom";
        RuleSetsColRules => "Rules", "Règles";
        RuleSetsColFiles => "Files", "Fichiers";
        RuleSetsColHash => "Content hash", "Empreinte du contenu";
        RuleSetsColUploaded => "Uploaded", "Chargé";
        RuleSetsColState => "State", "État";
        RuleSetsActive => "active", "actif";
        RuleSetsInactive => "inactive", "inactif";
        RuleSetsPreview => "Preview activation", "Prévoir l'activation";
        RuleSetsDeactivate => "Return to the bundled rules", "Revenir aux règles fournies";
        RuleSetsImpact => "{{affected}} open issue(s) resolve at the next scan, with their triage — rules leaving: {{rules}}. {{added}} rule(s) added, {{removed}} removed.", "{{affected}} constat(s) ouvert(s) seront résolus à la prochaine analyse, avec leur triage — règles qui partent : {{rules}}. {{added}} règle(s) ajoutée(s), {{removed}} retirée(s).";
        RuleSetsNote => "What you were shown (kept with the activation)", "Ce qui vous a été montré (conservé avec l'activation)";
        RuleSetsConfirmActivate => "Activate, accepting this loss", "Activer en acceptant cette perte";
        RuleSetsConfirmDeactivate => "Deactivate, accepting this loss", "Désactiver en acceptant cette perte";
        RuleSetsActivated => "Rule set activated.", "Jeu de règles activé.";
        RuleSetsDeactivated => "Back to the bundled rules.", "Retour aux règles fournies.";
        RuleSetsUploadTitle => "Upload a rule set", "Charger un jeu de règles";
        RuleSetsUploadHint => "YAML files only, 512 KiB each, 32 MiB in all. They are stored under Vectispire's own names and never parsed here: uploading does not activate.", "Fichiers YAML seulement, 512 Kio chacun, 32 Mio au total. Ils sont stockés sous des noms choisis par Vectispire et jamais interprétés ici : charger n'active pas.";
        RuleSetsFiles => "Rule files", "Fichiers de règles";
        RuleSetsFilesRead => "{{count}} file(s) read.", "{{count}} fichier(s) lu(s).";
        RuleSetsUpload => "Upload", "Charger";
        RuleSetsUploaded => "Uploaded: {{rules}} rule(s) in {{files}} file(s).", "Chargé : {{rules}} règle(s) dans {{files}} fichier(s).";
        RuleSetsCoverageUnconfigured => "Only the bundled rule is installed: one pattern, one language. Code no rule reads reports no finding, which looks exactly like clean code.", "Seule la règle fournie est installée : un motif, un langage. Le code qu'aucune règle ne lit ne remonte aucun constat, ce qui ressemble exactement à du code sain.";
        RuleSetsCoveragePartial => "No installed rule reaches these ecosystems of the estate: {{ecosystems}}.", "Aucune règle installée ne couvre ces écosystèmes du parc : {{ecosystems}}.";
        RuleSetsCoverageCovered => "Every ecosystem of the estate has rules.", "Chaque écosystème du parc a des règles.";
        RuleSetsUploadedLeftOut => "Uploaded: {{rules}} rule(s) in {{files}} file(s). Left out: {{audit}} audit rule(s) and {{low}} low-confidence rule(s).", "Chargé : {{rules}} règle(s) dans {{files}} fichier(s). Écartées : {{audit}} règle(s) d'audit et {{low}} règle(s) de faible confiance.";
        RuleSetsKeepAll => "Keep the audit and low-confidence rules", "Garder les règles d'audit et de faible confiance";
        RuleSetsKeepAllHint => "By default, a rule whose metadata says subcategory audit (a construct to review, not a confirmed flaw) or confidence LOW (a match its author calls often wrong) is left out, rule by rule.", "Par défaut, une règle dont les métadonnées disent subcategory audit (une construction à revoir, pas une faille confirmée) ou confidence LOW (une correspondance que son auteur dit souvent fausse) est écartée, règle par règle.";
        RuleSetsCatalogueTitle => "Import the upstream catalogue", "Importer le catalogue amont";
        RuleSetsCatalogueHint => "opengrep/opengrep-rules, fetched by this server at the head of main on your instruction. Nothing is activated.", "opengrep/opengrep-rules, récupéré par ce serveur à la tête de main sur votre instruction. Rien n'est activé.";
        RuleSetsCatalogueRead => "Read the catalogue", "Lire le catalogue";
        RuleSetsCatalogueCommit => "Commit {{commit}} — licence: {{licence}}", "Commit {{commit}} — licence : {{licence}}";
        RuleSetsCatalogueLicence => "The licence, in full", "La licence, en entier";
        RuleSetsCatalogueLanguage => "{{language}} — {{files}} file(s), {{audit}} audit and {{low}} low-confidence rule(s)", "{{language}} — {{files}} fichier(s), {{audit}} règle(s) d'audit et {{low}} de faible confiance";
        RuleSetsCatalogueGitleaks => "Include the {{count}} file(s) that duplicate the secrets step", "Inclure les {{count}} fichier(s) qui doublent l'étape des secrets";
        RuleSetsCatalogueAudit => "Include the audit rules", "Inclure les règles d'audit";
        RuleSetsCatalogueLow => "Include the low-confidence rules", "Inclure les règles de faible confiance";
        RuleSetsCatalogueAccept => "I accept this licence for this installation", "J'accepte cette licence pour cette installation";
        RuleSetsCatalogueImport => "Import", "Importer";
        RuleSetsErrorLoad => "Could not load the rule sets.", "Impossible de charger les jeux de règles.";
        RuleSetsErrorChange => "The change was refused:", "La modification a été refusée :";

        PluginsTitle => "Plugins", "Plugins";
        PluginsSubtitle => "Third-party analysers, run as containers pinned by digest. Registering one is the platform governor's; switching one on for a project is a security lead's.", "Des analyseurs tiers, exécutés en conteneurs épinglés par empreinte. Les enregistrer revient au gouverneur de la plateforme ; les activer pour un projet, à un responsable sécurité.";
        PluginsNone => "No plugin registered.", "Aucun plugin enregistré.";
        PluginsColId => "Id", "Identifiant";
        PluginsColImage => "Image", "Image";
        PluginsColLanguages => "Languages", "Langages";
        PluginsColSigner => "Signer", "Signataire";
        PluginsColState => "State", "État";
        PluginsEnabled => "Enabled", "Activé";
        PluginsDisabled => "Disabled", "Désactivé";
        PluginsEnable => "Enable", "Activer";
        PluginsDisable => "Disable", "Désactiver";
        PluginsUnsigned => "no signer declared", "aucun signataire déclaré";
        PluginsKeyless => "keyless", "sans clé";
        PluginsKey => "public key", "clé publique";
        PluginsWaived => "Runs unsigned, waived: {{justification}}", "S'exécute sans signature, dérogation : {{justification}}";
        PluginsWaive => "Waive the signature", "Déroger à la signature";
        PluginsRevokeWaiver => "Withdraw the waiver", "Retirer la dérogation";
        PluginsJustification => "Justification (20 to 500 characters)", "Justification (20 à 500 caractères)";
        PluginsProjects => "Projects", "Projets";
        PluginsNoProject => "Switched on for no project.", "Activé pour aucun projet.";
        PluginsManifest => "Manifest (JSON)", "Manifeste (JSON)";
        PluginsRegister => "Register", "Enregistrer";
        PluginsUpdate => "Give it this manifest", "Lui donner ce manifeste";
        PluginsRegisterTitle => "Register or update a plugin", "Enregistrer ou mettre à jour un plugin";
        PluginsManifestHint => "The image is pinned by digest (repository@sha256:…), the id is never reused and never renamed. Updating keeps the id, and every issue's triage with it.", "L'image est épinglée par empreinte (dépôt@sha256:…), l'identifiant n'est jamais réutilisé ni renommé. Une mise à jour garde l'identifiant, et le triage de chaque constat avec lui.";
        PluginsManifestUnreadable => "The manifest is not JSON.", "Le manifeste n'est pas du JSON.";
        PluginsSaved => "Plugin saved.", "Plugin enregistré.";
        PluginsErrorLoad => "Could not load the plugins.", "Impossible de charger les plugins.";
        PluginsErrorChange => "The change was refused:", "La modification a été refusée :";

        ReportPluginsTitle => "Report plugins", "Plugins de rapport";
        ReportPluginsSubtitle => "Signed images turning a project's export into one document. A manifest registered under four-eyes is approved by somebody else; a withdrawn one never runs again.", "Des images signées qui transforment l'export d'un projet en un document. Un manifeste enregistré sous double validation est approuvé par quelqu'un d'autre ; un manifeste retiré ne s'exécute plus jamais.";
        ReportPluginsNone => "No report plugin registered.", "Aucun plugin de rapport enregistré.";
        ReportPluginsServing => "serving {{digest}}", "en service : {{digest}}";
        ReportPluginsNotServing => "no approved manifest", "aucun manifeste approuvé";
        ReportPluginsApprove => "Approve", "Approuver";
        ReportPluginsWithdraw => "Withdraw", "Retirer";
        ReportPluginsWithdrawalJustification => "What was wrong with it (20 to 500 characters)", "Ce qui n'allait pas (20 à 500 caractères)";
        ReportPluginsColDigest => "Digest", "Empreinte";
        ReportPluginsColStatus => "Status", "Statut";
        ReportPluginsColRegistered => "Registered", "Enregistré";
        ReportPluginsStatusPending => "pending approval", "en attente d'approbation";
        ReportPluginsStatusApproved => "approved", "approuvé";
        ReportPluginsStatusSuperseded => "superseded", "remplacé";
        ReportPluginsStatusWithdrawn => "withdrawn", "retiré";

        LicensesTitle => "Licences", "Licences";
        LicensesSubtitle => "The licence of every dependency of the targets you see, judged by the policy in force.", "La licence de chaque dépendance des cibles que vous voyez, jugée par la politique en vigueur.";
        LicensesTotal => "{{total}} dependencies, {{unique}} licences, {{refused}} refused by the policy.", "{{total}} dépendances, {{unique}} licences, {{refused}} refusées par la politique.";
        LicensesSummaryWithheld => "The estate's figures are read by those who see the whole estate.", "Les chiffres du parc sont lus par ceux qui voient tout le parc.";
        LicensesNone => "No dependency inventoried yet.", "Aucune dépendance inventoriée pour l'instant.";
        LicensesColPackage => "Package", "Paquet";
        LicensesColVersion => "Version", "Version";
        LicensesColLicense => "Licence", "Licence";
        LicensesColRisk => "Risk", "Risque";
        LicensesColTarget => "Target", "Cible";
        LicensesRiskPermissive => "Permissive", "Permissive";
        LicensesRiskWeakCopyleft => "Weak copyleft", "Copyleft faible";
        LicensesRiskStrongCopyleft => "Strong copyleft", "Copyleft fort";
        LicensesRiskForbidden => "Forbidden", "Interdite";
        LicensesRiskUnknown => "Unknown", "Inconnue";
        LicensesKpiDependencies => "Dependencies", "Dépendances";
        LicensesKpiLicences => "Distinct licences", "Licences distinctes";
        LicensesKpiRefused => "Refused by the policy", "Refusées par la politique";
        LicensesCompliant => "Allowed", "Autorisée";
        LicensesRefused => "Refused", "Refusée";
        LicensesConflicts => "Conflicts with a proprietary release", "Conflits avec une diffusion propriétaire";
        LicensesNoConflict => "No conflict.", "Aucun conflit.";
        LicensesMatrix => "Compatibility matrix", "Matrice de compatibilité";
        LicensesPolicy => "Policy", "Politique";
        LicensesPolicyCategories => "Refused categories", "Catégories refusées";
        LicensesPolicyAllowed => "Allowed by name (comma-separated SPDX identifiers)", "Autorisées nommément (identifiants SPDX séparés par des virgules)";
        LicensesPolicyDisallowed => "Refused by name (comma-separated SPDX identifiers)", "Refusées nommément (identifiants SPDX séparés par des virgules)";
        LicensesPolicySaved => "Policy saved.", "Politique enregistrée.";
        LicensesErrorLoad => "Could not load the licences.", "Impossible de charger les licences.";
        LicensesUnknownGroup => "{{count}} dependencies without a declared licence — to check", "{{count}} dépendances sans licence déclarée — à vérifier";
        LicensesAllRisks => "All risks", "Tous les risques";
        LicensesAllTargets => "All targets", "Toutes les cibles";
        LicensesGroupCount => "{{count}} dependencies", "{{count}} dépendances";
        LicensesGroupCountOne => "1 dependency", "1 dépendance";
        LicensesOnlyRefused => "Only the dependencies the policy refuses are shown.", "Seules les dépendances refusées par la politique sont affichées.";
        LicensesFilterRisk => "Risk", "Risque";
        LicensesFilterTarget => "Target", "Cible";

        CommonLoading => "Loading…", "Chargement…";
        CommonCancel => "Cancel", "Annuler";
    }
}

/// A section's title.
#[must_use]
pub const fn section(section: Section) -> Words {
    match section {
        Section::Access => Words::SectionAccess,
        Section::Triage => Words::SectionTriage,
        Section::Enrichment => Words::SectionEnrichment,
        Section::EndOfLife => Words::SectionEndOfLife,
        Section::Scheduling => Words::SectionScheduling,
        Section::Remediation => Words::SectionRemediation,
        Section::Retention => Words::SectionRetention,
        Section::Notifications => Words::SectionNotifications,
        Section::Licenses => Words::SectionLicenses,
        Section::Checklists => Words::SectionChecklists,
        Section::Tickets => Words::SectionTickets,
        Section::ModelReview => Words::SectionModelReview,
        Section::Interface => Words::SectionInterface,
    }
}
