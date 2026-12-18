//! The integrations screens' words — the registry, the forge connections, an issue's tickets, a repository's
//! API surface and the repositories filed twice — in English and in French. **Each word is written with both
//! languages or not at all**: the macro takes the pair, and the one `match` it writes holds both arms.

words! {
    /// A word of the integrations screens.
    pub enum Words {
        MenuIntegrations => "Integrations", "Intégrations";
        MenuForges => "Forge connections", "Connexions aux forges";

        IntegrationsTitle => "Integrations", "Intégrations";
        IntegrationsSubtitle => "The outside systems this installation may talk to. A platform governor switches each on or off; what an integration carries is kept while it is off.", "Les systèmes extérieurs auxquels cette installation peut parler. Un gouverneur de la plateforme active ou désactive chacun ; ce qu'une intégration porte est conservé pendant qu'elle est désactivée.";
        IntegrationsKey => "Integration", "Intégration";
        IntegrationsFamily => "Kind", "Type";
        IntegrationsState => "State", "État";
        IntegrationsUpdated => "Last switched", "Dernière bascule";
        IntegrationsNeverSwitched => "never switched", "jamais basculée";
        IntegrationsEnabled => "Enabled", "Activée";
        IntegrationsDisabled => "Disabled", "Désactivée";
        IntegrationsEnable => "Enable", "Activer";
        IntegrationsDisable => "Disable", "Désactiver";
        IntegrationsErrorLoad => "Could not load the integrations.", "Impossible de charger les intégrations.";
        IntegrationsErrorSwitch => "The switch was refused.", "La bascule a été refusée.";
        FamilyForge => "Forge", "Forge";
        FamilySiem => "SIEM transport", "Transport SIEM";
        FamilyAi => "AI provider", "Fournisseur d'IA";
        FamilyNotification => "Notification channel", "Canal de notification";
        FamilyTracker => "Ticket tracker", "Gestionnaire de tickets";

        ForgesTitle => "Forge connections", "Connexions aux forges";
        ForgesSubtitle => "A read-only token to a GitHub or a GitLab, probed before it is kept and never shown again: discover the repositories an organisation holds, then import a selection of them as targets.", "Un jeton en lecture seule vers un GitHub ou un GitLab, éprouvé avant d'être conservé et jamais réaffiché : découvrez les dépôts d'une organisation, puis importez-en une sélection comme cibles.";
        ForgesNone => "No forge connection yet.", "Aucune connexion à une forge pour l'instant.";
        ForgesErrorLoad => "Could not load the forge connections.", "Impossible de charger les connexions aux forges.";
        ForgesColName => "Name", "Nom";
        ForgesColForge => "Forge", "Forge";
        ForgesColCredential => "Token", "Jeton";
        ForgesColDiscovery => "Last discovery", "Dernière découverte";
        ForgesColImported => "Imported", "Importés";
        ForgesColActions => "Actions", "Actions";
        ForgesCanWrite => "can write", "peut écrire";
        ForgesScopesUnknown => "permissions not reported", "permissions non communiquées";
        ForgesExpires => "expires {{date}}", "expire le {{date}}";
        ForgesSuspended => "suspended — {{integration}} is disabled", "suspendue — {{integration}} est désactivée";
        ForgesInternal => "internal network", "réseau interne";
        ForgesCaPinnedShort => "CA pinned until {{date}}", "CA épinglée jusqu'au {{date}}";
        ForgesCaPinned => "CA pinned: {{subject}}, valid until {{date}} — the public CAs are not trusted for this server", "AC épinglée : {{subject}}, valide jusqu'au {{date}} — les AC publiques ne valent pas pour ce serveur";
        ForgesCaUnreadable => "a CA is pinned and no longer reads: replace it, nothing is sent meanwhile", "une AC est épinglée et ne se lit plus : remplacez-la, rien n'est envoyé d'ici là";
        ForgesCaPem => "The server's CA (PEM), when its certificate comes from your own CA", "L'AC du serveur (PEM), quand son certificat vient de votre propre AC";
        ForgesCaPemHint => "The CA certificate, a root and its intermediates if need be, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----. Trusted for this server alone, in place of the public CAs; its name is still verified. Empty: the public CAs.", "Le certificat de l'AC, une racine et ses intermédiaires au besoin, de -----BEGIN CERTIFICATE----- à -----END CERTIFICATE-----. Reconnue pour ce seul serveur, à la place des AC publiques ; son nom reste vérifié. Vide : les AC publiques.";
        ForgesPreviousKey => "sealed under a previous key: save the connection to re-seal it", "scellé sous une clé précédente : enregistrez la connexion pour le resceller";
        ForgesUnreadable => "no configured key opens the token: replace it", "aucune clé configurée n'ouvre le jeton : remplacez-le";
        ForgesNeverDiscovered => "never discovered", "jamais découverte";
        ForgesFormTitle => "New connection", "Nouvelle connexion";
        ForgesKind => "Forge", "Forge";
        ForgesBaseUrl => "Web address", "Adresse web";
        ForgesBaseUrlHint => "What the browser shows, https only; empty for github.com or gitlab.com.", "Ce que le navigateur affiche, https uniquement ; vide pour github.com ou gitlab.com.";
        ForgesOwner => "GitHub organisation or user", "Organisation ou utilisateur GitHub";
        ForgesOwnerHint => "The owner the token was issued for; none for GitLab, whose groups are discovered.", "Le propriétaire pour lequel le jeton a été émis ; aucun pour GitLab, dont les groupes sont découverts.";
        ForgesInternalNetwork => "The server is on our internal network", "Le serveur est sur notre réseau interne";
        ForgesInternalHint => "Allows a private address; never for github.com, gitlab.com or ghe.com.", "Autorise une adresse privée ; jamais pour github.com, gitlab.com ou ghe.com.";
        ForgesToken => "Token", "Jeton";
        ForgesTokenHint => "Read-only: GitLab read_api, or a GitHub fine-grained token with Metadata: read. Probed before anything is kept.", "En lecture seule : GitLab read_api, ou un jeton GitHub à granularité fine avec Metadata: read. Éprouvé avant toute conservation.";
        ForgesCreate => "Connect", "Connecter";
        ForgesCreated => "Connection {{name}} created.", "Connexion {{name}} créée.";
        ForgesErrorCreate => "The connection was refused.", "La connexion a été refusée.";
        ForgesDiscover => "Discover", "Découvrir";
        ForgesRefresh => "Refresh", "Actualiser";
        ForgesReplaceToken => "Replace token", "Remplacer le jeton";
        ForgesNewToken => "New token", "Nouveau jeton";
        ForgesTokenReplaced => "Token replaced.", "Jeton remplacé.";
        ForgesRename => "Rename", "Renommer";
        ForgesRenamed => "Connection renamed.", "Connexion renommée.";
        ForgesMenuAria => "Gestures for {{name}}", "Gestes pour {{name}}";
        ForgesDelete => "Delete", "Supprimer";
        ForgesDeleteQuestion => "Delete the connection {{name}}?", "Supprimer la connexion {{name}} ?";
        ForgesDeleteConsequence => "Its discoveries and its snapshot go with it. The repositories imported through it stay targets like any other; they only stop saying where they came from.", "Ses découvertes et son instantané partent avec elle. Les dépôts importés par elle restent des cibles comme les autres ; ils cessent seulement de dire d'où ils viennent.";
        ForgesDeleted => "Connection deleted.", "Connexion supprimée.";
        ForgesErrorAction => "Refused:", "Refusé :";
        ForgesDiscoveryQueued => "Discovery {{id}} queued.", "Découverte {{id}} mise en file d'attente.";

        DiscoveryPending => "pending", "en attente";
        DiscoveryRunning => "running", "en cours";
        DiscoveryCompleted => "completed", "terminée";
        DiscoveryPartial => "partial", "partielle";
        DiscoveryFailed => "failed", "échouée";
        DiscoveryCounts => "{{namespaces}} namespaces, {{repositories}} repositories, {{requests}} requests", "{{namespaces}} espaces de noms, {{repositories}} dépôts, {{requests}} requêtes";
        DiscoveryMoves => "{{new}} new, {{changed}} changed, {{gone}} gone", "{{new}} nouveaux, {{changed}} modifiés, {{gone}} disparus";
        DiscoveryGoneUnknown => "nothing marked gone: the run did not complete", "rien de marqué disparu : la découverte ne s'est pas terminée";
        DiscoveryUnreadable => "Not readable with this token:", "Illisibles avec ce jeton :";
        DiscoveryWithheld => "(unnamed)", "(sans nom)";

        SelectionTitle => "Select repositories to import from discovery {{id}}", "Sélectionner les dépôts à importer de la découverte {{id}}";
        SelectionRepository => "Repository", "Dépôt";
        SelectionVisibility => "Visibility", "Visibilité";
        SelectionLanguage => "Language", "Langage";
        SelectionActivity => "Last activity", "Dernière activité";
        SelectionProposed => "Filed into", "Rangé dans";
        SelectionNoProject => "no project", "aucun projet";
        SelectionUnknown => "unknown", "inconnu";
        SelectionPersonal => "personal", "personnel";
        SelectionProposedButton => "Tick the proposal", "Cocher la proposition";
        SelectionNone => "Untick all", "Tout décocher";
        SelectionCount => "{{count}} ticked of {{listed}} listed.", "{{count}} cochés sur {{listed}} listés.";
        SelectionDropped => "{{count}} could not stay ticked: already targets, empty, or no longer listed.", "{{count}} n'ont pas pu rester cochés : déjà cibles, vides, ou plus listés.";
        SkipAlreadyImported => "already imported", "déjà importé";
        SkipAlreadyPresent => "already a target", "déjà une cible";
        SkipNoDefaultBranch => "empty — no default branch", "vide — pas de branche par défaut";
        SkipNoCloneUrl => "no clone URL", "pas d'URL de clonage";
        SkipDuplicate => "the same repository twice in the selection", "le même dépôt deux fois dans la sélection";
        SkipBranchAbsent => "the branch is not there", "la branche n'existe pas";
        SkipBranchUnknown => "the forge did not say whether the branch is there", "la forge n'a pas dit si la branche existe";
        SelectionBranches => "Branches", "Branches";
        SelectionBranchesNone => "none tracked", "aucune suivie";
        SelectionBranchFilter => "Only repositories having one of these branches:", "Seulement les dépôts ayant l'une de ces branches :";
        SelectionBranchUnjudged => "{{count}} left out: the forge did not say which branches they have.", "{{count}} écartés : la forge n'a pas dit quelles branches ils ont.";
        ImportBranches => "Import, one target per branch each repository has:", "Importer, une cible par branche que chaque dépôt possède :";
        ImportDefaultBranch => "default branch", "branche par défaut";
        ImportSkippedBranch => "{{path}} on {{branch}}: {{reason}}", "{{path}} sur {{branch}} : {{reason}}";
        ImportFirstScans => "Queue a first scan of each, one a minute", "Planifier une première analyse de chacun, une par minute";
        ImportScheduleLabel => "Rescan schedule", "Calendrier des réanalyses";
        ImportScheduleDefault => "Installation default", "Défaut de l'installation";
        ImportScheduleDaily => "Daily", "Chaque jour";
        ImportScheduleWeekly => "Weekly", "Chaque semaine";
        ImportScheduleMonthly => "Monthly (every 30 days)", "Chaque mois (tous les 30 jours)";
        ImportScheduleHint => "One schedule for every target the import creates. Daily, weekly or monthly counts from each target's first scan when first scans are queued; otherwise the targets are spread over the coming interval, so that they do not all scan at the same moment. The installation default gives them no schedule of their own.", "Un seul calendrier pour toutes les cibles que l'import crée. Chaque jour, chaque semaine ou chaque mois se compte depuis la première analyse de chaque cible quand les premières analyses sont mises en file ; sinon les cibles sont réparties sur l'intervalle qui vient, pour ne pas toutes s'analyser au même moment. Le défaut de l'installation ne leur donne pas de calendrier propre.";
        ImportScheduledDaily => "Rescanned every day, each target on its own schedule.", "Réanalysées chaque jour, chaque cible selon son propre calendrier.";
        ImportScheduledWeekly => "Rescanned every week, each target on its own schedule.", "Réanalysées chaque semaine, chaque cible selon son propre calendrier.";
        ImportScheduledMonthly => "Rescanned every 30 days, each target on its own schedule.", "Réanalysées tous les 30 jours, chaque cible selon son propre calendrier.";
        ImportScheduledMinutes => "Rescanned every {{count}} minute(s), each target on its own schedule.", "Réanalysées toutes les {{count}} minute(s), chaque cible selon son propre calendrier.";
        ImportScheduledByDefault => "No schedule of their own: the installation's default, every {{days}} day(s), each target at its own slot.", "Pas de calendrier propre : le défaut de l'installation, tous les {{days}} jour(s), chaque cible à son propre créneau.";
        ImportScheduledOnRequest => "No schedule of their own, and the installation has no default: each target is scanned only on request.", "Pas de calendrier propre, et l'installation n'a pas de défaut : chaque cible n'est analysée qu'à la demande.";
        ImportPreview => "Preview the import", "Prévisualiser l'import";
        ImportApply => "Import", "Importer";
        ImportPreviewLine => "{{targets}} target(s) to create, {{skipped}} skipped, {{refused}} refused.", "{{targets}} cible(s) à créer, {{skipped}} ignorée(s), {{refused}} refusée(s).";
        ImportRefusedTitle => "Refused — untick them or change what is named:", "Refusés — décochez-les ou modifiez ce qui est indiqué :";
        ImportPlaces => "Solutions: {{solutions}}. Projects: {{projects}}.", "Solutions : {{solutions}}. Projets : {{projects}}.";
        ImportNew => "new", "nouveau";
        ImportReused => "reused", "réutilisé";
        ImportVisibleTo => "Who will see them: {{who}}", "Qui les verra : {{who}}";
        ImportDone => "{{count}} target(s) created.", "{{count}} cible(s) créée(s).";

        TicketsTitle => "Tickets", "Tickets";
        TicketsReference => "Tracker reference", "Référence dans le gestionnaire";
        TicketsReferenceHint => "Attaching a reference stops the sweep from opening a second ticket; Vectispire will not close one a person attached.", "Rattacher une référence empêche le balayage d'ouvrir un second ticket ; Vectispire ne ferme pas un ticket rattaché par une personne.";
        TicketsNone => "No reference attached.", "Aucune référence rattachée.";
        TicketsUrl => "Address (optional)", "Adresse (facultative)";
        TicketsAttach => "Attach", "Rattacher";
        TicketsAttachOpen => "Attach a reference", "Rattacher une référence";
        TicketsLinkUrl => "Ticket address", "Adresse du ticket";
        TicketsAttached => "Reference attached.", "Référence rattachée.";
        TicketsLinks => "Linked tickets", "Tickets liés";
        TicketsNoLinks => "No ticket linked.", "Aucun ticket lié.";
        TicketsProvider => "Tracker", "Gestionnaire";
        TicketsKey => "Key", "Clé";
        TicketsStatus => "Status", "Statut";
        TicketsLinked => "Linked", "Lié le";
        TicketsLink => "Link a ticket", "Lier un ticket";
        TicketsLinkedDone => "Ticket linked.", "Ticket lié.";
        TicketsError => "Refused:", "Refusé :";

        ApisTitle => "API surface", "Surface d'API";
        ApisAria => "API surface of {{name}}", "Surface d'API de {{name}}";
        ApisSubtitle => "The endpoints the last scans discovered in the code, and the contracts the repository declares.", "Les points d'entrée découverts dans le code par les dernières analyses, et les contrats que le dépôt déclare.";
        ApisNone => "No endpoint discovered.", "Aucun point d'entrée découvert.";
        ApisMethod => "Method", "Méthode";
        ApisPath => "Path", "Chemin";
        ApisAuth => "Authentication", "Authentification";
        ApisAuthRequired => "required", "requise";
        ApisAuthNone => "none", "aucune";
        ApisVisibility => "Visibility", "Visibilité";
        ApisLocation => "Where", "Où";
        ApisStatus => "Contract", "Contrat";
        StatusDocumented => "documented", "documenté";
        StatusShadowShort => "shadow API", "API fantôme";
        StatusUndocumentedShort => "no contract", "sans contrat";
        StatusShadow => "shadow API — not in the declared contracts", "API fantôme — absente des contrats déclarés";
        StatusUndocumented => "no contract declared", "aucun contrat déclaré";
        ApisKpiTotal => "Endpoints", "Points d'entrée";
        ApisKpiPublic => "Public", "Publics";
        ApisKpiUnauthenticated => "Without authentication", "Sans authentification";
        ApisKpiSensitive => "Sensitive, unprotected", "Sensibles non protégés";
        ApisKpiShadow => "Missing from the contracts", "Absents des contrats";
        ApisKpiShadowNote => "shadow APIs", "API fantômes";
        ApisSummary => "{{total}} endpoints: {{public}} public, {{unauthenticated}} without authentication, {{sensitive}} sensitive and unprotected.", "{{total}} points d'entrée : {{public}} publics, {{unauthenticated}} sans authentification, {{sensitive}} sensibles et non protégés.";
        ApisContracts => "Declared contracts", "Contrats déclarés";
        ApisNoContracts => "No contract declared.", "Aucun contrat déclaré.";
        ApisShowDocument => "Show the synthesized OpenAPI document", "Afficher le document OpenAPI synthétisé";
        ApisPurge => "Purge", "Purger";
        ApisPurgeQuestion => "Purge this repository's API surface?", "Purger la surface d'API de ce dépôt ?";
        ApisPurgeConsequence => "The endpoints and contracts are deleted; the next scan whose discovery runs writes them again.", "Les points d'entrée et les contrats sont supprimés ; la prochaine analyse dont la découverte s'exécute les réécrit.";
        ApisErrorLoad => "Could not load the API surface.", "Impossible de charger la surface d'API.";

        DuplicatesTitle => "Filed more than once", "Enregistrés plusieurs fois";
        DuplicatesSubtitle => "The same repository on the same branch and sub-path, filed before duplicates were refused. Either filing may hold the triage: merge them by hand, the oldest first.", "Le même dépôt sur la même branche et le même sous-chemin, enregistré avant le refus des doublons. Chaque enregistrement peut porter le triage : fusionnez-les à la main, le plus ancien d'abord.";
        DuplicatesNone => "No repository is filed twice.", "Aucun dépôt n'est enregistré deux fois.";
        DuplicatesGroup => "{{repository}} — branch {{branch}}, {{where}}", "{{repository}} — branche {{branch}}, {{where}}";
        DuplicatesRoot => "at its root", "à sa racine";
        DuplicatesUnder => "under {{path}}", "sous {{path}}";
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    #[test]
    fn every_word_has_both_languages() {
        assert_eq!(Words::MenuForges.get(Lang::Fr), "Connexions aux forges");
        assert_ne!(
            Words::StatusShadow.get(Lang::En),
            Words::StatusShadow.get(Lang::Fr)
        );
    }
}
