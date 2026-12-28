//! Every setting's label and help, in English and in French — taken from the Angular interface's
//! `settings.keys.*` for French and the Java catalogue for English — the words an operator already knows. Generated once; a
//! setting added to the catalogue does not compile here until both languages are written.

use super::Lang;
use vectispire_contracts::settings::Setting;

/// The setting's label.
#[must_use]
pub const fn label(lang: Lang, setting: Setting) -> &'static str {
    match (setting, lang) {
        (Setting::EnrichmentEnabled, Lang::En) => "Apply the EPSS scores and the KEV catalog",
        (Setting::EnrichmentEnabled, Lang::Fr) => "Enrichissement CISA KEV et scores EPSS",
        (Setting::EolDetectionEnabled, Lang::En) => "Detect platforms past their support window",
        (Setting::EolDetectionEnabled, Lang::Fr) => {
            "Détection des plateformes et frameworks obsolètes (EOL)"
        }
        (Setting::EolWarnDays, Lang::En) => "Warning window (days)",
        (Setting::EolWarnDays, Lang::Fr) => "Fenêtre d'avertissement avant fin de vie (jours)",
        (Setting::ScanDefaultIntervalDays, Lang::En) => "Default rescan interval (days)",
        (Setting::ScanDefaultIntervalDays, Lang::Fr) => {
            "Intervalle de réanalyse par défaut (jours)"
        }
        (Setting::RetentionKeepPerTarget, Lang::En) => "Raw payloads kept per target",
        (Setting::RetentionKeepPerTarget, Lang::Fr) => "Nombre de scans bruts conservés par cible",
        (Setting::RetentionMaxAgeDays, Lang::En) => "Maximum age of raw payloads (days)",
        (Setting::RetentionMaxAgeDays, Lang::Fr) => "Âge maximal des scans bruts (jours)",
        (Setting::EvidenceRetentionDays, Lang::En) => "Evidence kept for (days)",
        (Setting::EvidenceRetentionDays, Lang::Fr) => "Preuves conservées pendant (jours)",
        (Setting::NotificationWebhookUrl, Lang::En) => "Webhook URL",
        (Setting::NotificationWebhookUrl, Lang::Fr) => "URL de Webhook générique",
        (Setting::NotificationTeamsEnabled, Lang::En) => "Enable Microsoft Teams notifications",
        (Setting::NotificationTeamsEnabled, Lang::Fr) => {
            "Activer les notifications Microsoft Teams"
        }
        (Setting::NotificationTeamsUrl, Lang::En) => "Microsoft Teams webhook URL",
        (Setting::NotificationTeamsUrl, Lang::Fr) => "URL de Webhook Microsoft Teams",
        (Setting::NotificationSlackUrl, Lang::En) => "Slack webhook URL",
        (Setting::NotificationSlackUrl, Lang::Fr) => "URL de webhook Slack",
        (Setting::NotificationDiscordUrl, Lang::En) => "Discord webhook URL",
        (Setting::NotificationDiscordUrl, Lang::Fr) => "URL de webhook Discord",
        (Setting::NotificationWebhookSecret, Lang::En) => "Webhook signing secret",
        (Setting::NotificationWebhookSecret, Lang::Fr) => "Secret de signature Webhook",
        (Setting::NotificationMailTo, Lang::En) => "E-mail recipients",
        (Setting::NotificationMailTo, Lang::Fr) => "Destinataires des e-mails",
        (Setting::NotificationDigestEnabled, Lang::En) => "Send a weekly posture report",
        (Setting::NotificationDigestEnabled, Lang::Fr) => {
            "Envoyer un rapport hebdomadaire de posture"
        }
        (Setting::ChecklistRemindersEnabled, Lang::En) => "Remind checklist contacts weekly",
        (Setting::ChecklistRemindersEnabled, Lang::Fr) => {
            "Rappeler chaque semaine les contacts des checklists"
        }
        (Setting::NotificationMinSeverity, Lang::En) => "Minimum severity notified",
        (Setting::NotificationMinSeverity, Lang::Fr) => "Sévérité minimale notifiée",
        (Setting::NotificationAlwaysOnKev, Lang::En) => {
            "Notify any actively exploited vulnerability"
        }
        (Setting::NotificationAlwaysOnKev, Lang::Fr) => {
            "Notifier toute vulnérabilité activement exploitée"
        }
        (Setting::NotificationAllowPrivateUrl, Lang::En) => "Allow a private webhook URL",
        (Setting::NotificationAllowPrivateUrl, Lang::Fr) => "Autoriser une URL de webhook privée",
        (Setting::SiemAllowPrivateDestination, Lang::En) => "Allow a private SIEM destination",
        (Setting::SiemAllowPrivateDestination, Lang::Fr) => "Autoriser une destination SIEM privée",
        (Setting::LicenseBlocklist, Lang::En) => "Forbidden licenses",
        (Setting::LicenseBlocklist, Lang::Fr) => "Licences interdites",
        (Setting::TargetVisibility, Lang::En) => "What a non-administrator sees",
        (Setting::TargetVisibility, Lang::Fr) => "Ce que voit un non-administrateur",
        (Setting::TicketProvider, Lang::En) => "Provider",
        (Setting::TicketProvider, Lang::Fr) => "Fournisseur de tickets d'incidents",
        (Setting::TicketBaseUrl, Lang::En) => "Tracker URL",
        (Setting::TicketBaseUrl, Lang::Fr) => "URL du gestionnaire de tickets",
        (Setting::TicketProject, Lang::En) => "Project",
        (Setting::TicketProject, Lang::Fr) => "Projet ou Référentiel cible",
        (Setting::TicketToken, Lang::En) => "Access token",
        (Setting::TicketToken, Lang::Fr) => "Jeton d'accès",
        (Setting::TicketWebhookSecret, Lang::En) => "Inbound webhook secret",
        (Setting::TicketWebhookSecret, Lang::Fr) => "Secret du webhook entrant",
        (Setting::TicketTokenExpiresOn, Lang::En) => "Token expiry date",
        (Setting::TicketTokenExpiresOn, Lang::Fr) => "Date d'expiration du jeton",
        (Setting::TicketUser, Lang::En) => "Jira account",
        (Setting::TicketUser, Lang::Fr) => "Compte Jira",
        (Setting::TicketIssueType, Lang::En) => "Jira issue type",
        (Setting::TicketIssueType, Lang::Fr) => "Type de ticket Jira",
        (Setting::TicketLabels, Lang::En) => "Labels",
        (Setting::TicketLabels, Lang::Fr) => "Étiquettes",
        (Setting::TicketAllowPrivateUrl, Lang::En) => "Allow an internal URL",
        (Setting::TicketAllowPrivateUrl, Lang::Fr) => "Autoriser une URL interne",
        (Setting::TicketCaPem, Lang::En) => "Tracker CA (PEM)",
        (Setting::TicketCaPem, Lang::Fr) => "CA du gestionnaire de tickets (PEM)",
        (Setting::AiReviewEnabled, Lang::En) => "Let a model write the OWASP report",
        (Setting::AiReviewEnabled, Lang::Fr) => "Faire rédiger le rapport OWASP par un modèle",
        (Setting::AiReviewOwaspAfterScan, Lang::En) => {
            "Write the OWASP report after each repository scan"
        }
        (Setting::AiReviewOwaspAfterScan, Lang::Fr) => {
            "Rédiger le rapport OWASP après chaque scan de dépôt"
        }
        (Setting::AiReviewProvider, Lang::En) => "Provider",
        (Setting::AiReviewProvider, Lang::Fr) => "Fournisseur",
        (Setting::AiReviewOllamaUrl, Lang::En) => "Ollama service URL",
        (Setting::AiReviewOllamaUrl, Lang::Fr) => "URL de l'instance Ollama",
        (Setting::AiReviewOpenaiUrl, Lang::En) => "OpenAI-compatible API URL",
        (Setting::AiReviewOpenaiUrl, Lang::Fr) => "URL de l'API compatible OpenAI",
        (Setting::AiReviewOpenaiKey, Lang::En) => "OpenAI API key",
        (Setting::AiReviewOpenaiKey, Lang::Fr) => "Clé d'API OpenAI",
        (Setting::AiReviewModel, Lang::En) => "Model",
        (Setting::AiReviewModel, Lang::Fr) => "Modèle LLM pour la revue",
        (Setting::AiReviewTimeoutSeconds, Lang::En) => "How long to wait for the model (seconds)",
        (Setting::AiReviewTimeoutSeconds, Lang::Fr) => "Attente maximale du modèle (secondes)",
        (Setting::AiReviewAllowRemoteUrl, Lang::En) => "Allow a public model endpoint",
        (Setting::AiReviewAllowRemoteUrl, Lang::Fr) => {
            "Autoriser un point d'accès public pour le modèle"
        }
        (Setting::AiReviewRiskAcknowledgedBy, Lang::En) => "Data-leak risk accepted by",
        (Setting::AiReviewRiskAcknowledgedBy, Lang::Fr) => "Risque de fuite de données accepté par",
        (Setting::AiReviewRiskAcknowledgedAt, Lang::En) => "Data-leak risk accepted on",
        (Setting::AiReviewRiskAcknowledgedAt, Lang::Fr) => "Risque de fuite de données accepté le",
        (Setting::ComplianceFreshnessDays, Lang::En) => {
            "Compliance: an observation counts as current for"
        }
        (Setting::ComplianceFreshnessDays, Lang::Fr) => {
            "Conformité : une observation reste courante pendant"
        }
        (Setting::IsmsScopeStatement, Lang::En) => "Certified scope",
        (Setting::IsmsScopeStatement, Lang::Fr) => "Périmètre certifié",
        (Setting::IsmsScopeAssets, Lang::En) => "Assets the certified scope covers",
        (Setting::IsmsScopeAssets, Lang::Fr) => "Actifs couverts par le périmètre certifié",
        (Setting::SlaCriticalDays, Lang::En) => "Critical: days to remediate",
        (Setting::SlaCriticalDays, Lang::Fr) => "Délai SLA Critique (jours)",
        (Setting::SlaHighDays, Lang::En) => "High: days to remediate",
        (Setting::SlaHighDays, Lang::Fr) => "Délai SLA Élevé (jours)",
        (Setting::SlaMediumDays, Lang::En) => "Medium: days to remediate",
        (Setting::SlaMediumDays, Lang::Fr) => "Délai SLA Moyen (jours)",
        (Setting::SlaLowDays, Lang::En) => "Low: days to remediate",
        (Setting::SlaLowDays, Lang::Fr) => "Délai SLA Faible (jours)",
        (Setting::TriageFourEyesRequired, Lang::En) => {
            "Require double validation (Four-Eyes approval) for VEX triage"
        }
        (Setting::TriageFourEyesRequired, Lang::Fr) => {
            "Exiger une double validation (quatre yeux) pour le triage VEX"
        }
        (Setting::FourEyesIndependenceDays, Lang::En) => "Approver independence window (days)",
        (Setting::FourEyesIndependenceDays, Lang::Fr) => {
            "Fenêtre d'indépendance de l'approbateur (jours)"
        }
        (Setting::FourEyesChampionApproves, Lang::En) => "Requests a security champion may approve",
        (Setting::FourEyesChampionApproves, Lang::Fr) => {
            "Demandes qu'un champion sécurité peut approuver"
        }
        (Setting::ChecklistAutoAnswer, Lang::En) => "Answer measured checklist lines automatically",
        (Setting::ChecklistAutoAnswer, Lang::Fr) => {
            "Répondre automatiquement aux lignes mesurées des checklists"
        }
        (Setting::ChecklistAiSuggestions, Lang::En) => "Let a model suggest checklist answers",
        (Setting::ChecklistAiSuggestions, Lang::Fr) => {
            "Laisser un modèle suggérer des réponses aux checklists"
        }
        (Setting::ChecklistSuggestionRetentionDays, Lang::En) => {
            "Keep a model exchange no answer rests on (days)"
        }
        (Setting::ChecklistSuggestionRetentionDays, Lang::Fr) => {
            "Garder un échange avec le modèle sur lequel aucune réponse ne repose (jours)"
        }
        (Setting::DefaultLanguage, Lang::En) => "Default language of the interface",
        (Setting::DefaultLanguage, Lang::Fr) => "Langue par défaut de l'interface",
    }
}

/// What the setting changes, and above all what it does not.
#[must_use]
pub const fn help(lang: Lang, setting: Setting) -> &'static str {
    match (setting, lang) {
        (Setting::EnrichmentEnabled, Lang::En) => {
            "Scans read the copies the control plane synchronises; nothing about a scan leaves the machine. Switched off, the \"actively exploited\" counter stays at zero, which then means \"we did not ask\" and not \"there are none\"."
        }
        (Setting::EnrichmentEnabled, Lang::Fr) => {
            "Les scans lisent les copies que le plan de contrôle synchronise : rien de ce qu'un scan trouve ne quitte l'infrastructure. Désactivé, le compteur « activement exploitées » reste à zéro, ce qui veut alors dire « nous n'avons pas demandé » et non « il n'y en a aucune »."
        }
        (Setting::EolDetectionEnabled, Lang::En) => {
            "A class of risk with no CVE attached: an expired environment will receive no fix for the next vulnerability, whatever it turns out to be. Switching this off leaves existing findings open rather than resolving them — \"we stopped looking\" is not \"it is fixed\"."
        }
        (Setting::EolDetectionEnabled, Lang::Fr) => {
            "Signale les environnements arrivés en fin de vie qui ne recevront plus de mises à jour de sécurité."
        }
        (Setting::EolWarnDays, Lang::En) => {
            "A cycle whose end falls inside this window is reported at medium severity. Beyond it, nothing: everything reaches end of life one day, and flagging a version supported for another three years would teach people to filter this type out."
        }
        (Setting::EolWarnDays, Lang::Fr) => {
            "Délai d'anticipation avant l'échéance EOL pour déclencher un avertissement moyen."
        }
        (Setting::ScanDefaultIntervalDays, Lang::En) => {
            "How often a repository or an image is rescanned when it has neither an interval nor a cron expression of its own — which is every target added without touching the schedule. A target's own interval or expression always wins, and a target set to \"manual only\" is never rescanned. Each target has its own moment in the interval, so an estate is spread over the week rather than scanned all at once. Zero means no default: a target with no schedule of its own is then not rescanned, as before 0.11.0."
        }
        (Setting::ScanDefaultIntervalDays, Lang::Fr) => {
            "La fréquence de réanalyse d'un dépôt ou d'une image qui n'a ni intervalle ni expression cron — c'est-à-dire toute cible ajoutée sans toucher à la planification. L'intervalle ou l'expression d'une cible l'emporte toujours, et une cible « manuel uniquement » n'est jamais réanalysée. Chaque cible a son propre moment dans l'intervalle : un parc est étalé sur la semaine au lieu d'être analysé d'un coup. Zéro : pas de défaut, une cible sans planification n'est alors plus réanalysée, comme avant la 0.11.0."
        }
        (Setting::RetentionKeepPerTarget, Lang::En) => {
            "The SBOMs and scanner output of each target's last N scans are kept whatever their age. Zero means \"no limit on this axis\". Findings, issues and summaries are never purged."
        }
        (Setting::RetentionKeepPerTarget, Lang::Fr) => {
            "Conserve les sorties brutes et SBOMs des N derniers scans pour chaque cible (0 = illimité)."
        }
        (Setting::RetentionMaxAgeDays, Lang::En) => {
            "The two rules combine: a payload is purged only if it is both outside the window above and older than this age. Both at zero disables purging."
        }
        (Setting::RetentionMaxAgeDays, Lang::Fr) => {
            "Purge les sorties brutes et SBOMs des scans antérieurs à cette durée (0 = aucune purge)."
        }
        (Setting::EvidenceRetentionDays, Lang::En) => {
            "Gate verdicts — every pass and every refusal the barrier returned — the monthly compliance captures and the weekly OWASP record. This is the only record that a control executed, and unlike a payload it cannot be regenerated. A week of the OWASP record is kept while any of it is inside the window. Set it to the period an assessor asks you to cover, plus the delay before they read it; the default is twelve months and five weeks. Zero keeps them for ever. Kept deliberately apart from the payload window above: bounding disk growth and surviving an audit are different questions. Set by a platform governor only: the roles whose controls this record proves do not decide how long it survives."
        }
        (Setting::EvidenceRetentionDays, Lang::Fr) => {
            "Les verdicts de la barrière — chaque passage et chaque refus qu'elle a rendus —, les relevés mensuels de conformité et le relevé OWASP hebdomadaire. C'est la seule trace qu'un contrôle s'est exécuté, et contrairement à une sortie brute elle ne peut pas être régénérée. Une semaine du relevé OWASP est gardée tant qu'une partie se trouve dans la fenêtre. Réglez-la sur la période qu'un auditeur vous demande de couvrir, plus le délai avant qu'il la lise ; par défaut douze mois et cinq semaines. Zéro conserve tout. Volontairement distincte de la fenêtre des sorties brutes ci-dessus : borner la croissance du disque et tenir un audit sont deux questions différentes. Réservé à un gouverneur de la plateforme : les rôles dont cette trace prouve les contrôles ne décident pas de sa durée de vie."
        }
        (Setting::NotificationWebhookUrl, Lang::En) => {
            "A generic JSON POST, which reaches Slack, Teams, Discord, Mattermost or a script. Empty disables notifications. The URL is validated on every send: a private destination is refused unless explicitly allowed."
        }
        (Setting::NotificationWebhookUrl, Lang::Fr) => {
            "Envoi de notifications JSON POST vers Slack, Mattermost, Discord ou un webhook sur mesure."
        }
        (Setting::NotificationTeamsEnabled, Lang::En) => {
            "Master toggle to enable or disable Microsoft Teams webhook notifications across the application."
        }
        (Setting::NotificationTeamsEnabled, Lang::Fr) => {
            "Interrupteur général pour activer ou désactiver l'envoi de cartes adaptatives vers Microsoft Teams."
        }
        (Setting::NotificationTeamsUrl, Lang::En) => {
            "The URL of a Teams workflow — \"when a Teams webhook request is received\" in Power Automate. The old Office 365 connector was retired, and a workflow is what replaces it. Vectispire posts an Adaptive Card, so nothing has to be mapped in the designer. Empty disables it; it can run beside the generic webhook and the e-mail rather than instead of them."
        }
        (Setting::NotificationTeamsUrl, Lang::Fr) => {
            "URL du workflow Power Automate Teams pour diffuser des fiches adaptatives enrichies."
        }
        (Setting::NotificationSlackUrl, Lang::En) => {
            "Incoming webhook URL for posting interactive Slack Block Kit cards. Empty disables it."
        }
        (Setting::NotificationSlackUrl, Lang::Fr) => {
            "URL de webhook entrant pour publier des cartes Slack Block Kit. Vide, Slack est désactivé."
        }
        (Setting::NotificationDiscordUrl, Lang::En) => {
            "Webhook URL for posting Discord Rich Embed cards. Empty disables it."
        }
        (Setting::NotificationDiscordUrl, Lang::Fr) => {
            "URL de webhook pour publier des cartes Discord (Rich Embed). Vide, Discord est désactivé."
        }
        (Setting::NotificationWebhookSecret, Lang::En) => {
            "Signs every webhook message — the global one and each team's — so a receiver can tell a message Vectispire sent from one sent by whoever learned the URL. An `X-Vectispire-Signature` header carries HMAC-SHA256 over the timestamp and the exact body. Worth it for a script, a bus or your own gateway, which can check it; Slack, Teams and Discord accept whatever arrives and will ignore it. Empty means unsigned, which is what every existing deployment stays. Stored encrypted, like a tracker token, and never returned by any route — only by `PUT /api/v1/settings/webhook-secret`."
        }
        (Setting::NotificationWebhookSecret, Lang::Fr) => {
            "Signe chaque payload avec HMAC-SHA256 dans l'en-tête X-Vectispire-Signature (chiffré au repos)."
        }
        (Setting::NotificationMailTo, Lang::En) => {
            "Comma-separated. Empty disables e-mail. The server itself is configured with `VECTISPIRE_MAIL_HOST` and its companions: a mail relay is deployment infrastructure, not something to retype on a settings screen, and its password has no business in a table this application can export."
        }
        (Setting::NotificationMailTo, Lang::Fr) => {
            "Séparés par des virgules. Vide, l'e-mail est désactivé. Le serveur d'envoi se configure par `VECTISPIRE_MAIL_HOST` et les variables qui l'accompagnent : un relais de messagerie relève de l'infrastructure du déploiement, pas d'un écran de réglages, et son mot de passe n'a rien à faire dans une table que l'application peut exporter."
        }
        (Setting::NotificationDigestEnabled, Lang::En) => {
            "Every other notification fires when something appears, which is right for an alert and wrong for a report: on a quiet week nobody is told anything — and a quiet week is also the week a target has silently not been scanned for twenty days. This says how much there is, which way it is moving, and what was never examined, once a week, to the global webhook and the e-mail recipients. Off by default: switching it on for an existing deployment would be a silent change to what its channels receive."
        }
        (Setting::NotificationDigestEnabled, Lang::Fr) => {
            "Toutes les autres notifications partent quand quelque chose apparaît, ce qui convient à une alerte et pas à un rapport : une semaine calme, personne n'est prévenu de rien — et une semaine calme est aussi celle où une cible n'a pas été analysée depuis vingt jours sans que personne le voie. Ce rapport dit combien il y en a, dans quel sens cela évolue et ce qui n'a jamais été examiné, une fois par semaine, au webhook global et aux destinataires des e-mails. Désactivé par défaut : l'activer sur un déploiement existant changerait sans prévenir ce que reçoivent ses canaux."
        }
        (Setting::ChecklistRemindersEnabled, Lang::En) => {
            "Once a week, every account a project linked to a profile of its checklist's contact column (PO, BA, Arch…) receives by e-mail the lines of that profile still unanswered, or waiting for confirmation, in the project's draft. A profile with such lines and nobody to remind — no account linked, or one deactivated, without an address or no longer able to fill the checklist in — is listed to the CISOs instead. Needs the mail relay (`VECTISPIRE_MAIL_HOST`); the recipients are the accounts' own addresses, not the e-mail recipients above. Off by default."
        }
        (Setting::ChecklistRemindersEnabled, Lang::Fr) => {
            "Une fois par semaine, chaque compte qu'un projet a lié à un profil de la colonne de contact de sa checklist (PO, BA, Arch…) reçoit par e-mail les lignes de ce profil encore sans réponse, ou en attente de confirmation, dans le brouillon du projet. Un profil qui a de telles lignes et personne à rappeler — aucun compte lié, ou un compte désactivé, sans adresse ou qui ne peut plus remplir la checklist — est signalé aux CISO à la place. Nécessite le relais de messagerie (`VECTISPIRE_MAIL_HOST`) ; les destinataires sont les adresses des comptes eux-mêmes, pas les destinataires des e-mails ci-dessus. Désactivé par défaut."
        }
        (Setting::NotificationMinSeverity, Lang::En) => {
            "Nothing new above this threshold, no message. One notification per scan teaches people to filter the channel."
        }
        (Setting::NotificationMinSeverity, Lang::Fr) => {
            "Rien de nouveau au-dessus de ce seuil, aucun message. Une notification par scan apprend aux gens à filtrer le canal."
        }
        (Setting::NotificationAlwaysOnKev, Lang::En) => {
            "Whatever its severity: the threshold alone would discard a \"medium\" being exploited today."
        }
        (Setting::NotificationAlwaysOnKev, Lang::Fr) => {
            "Quelle que soit sa sévérité : le seuil seul écarterait une vulnérabilité « moyenne » exploitée aujourd'hui."
        }
        (Setting::NotificationAllowPrivateUrl, Lang::En) => {
            "For an internal bus. Off by default, and set by an administrator only: a webhook URL resolving to a private address is far more often a server-side request forgery attempt than an intranet endpoint, and the channels are configured and tested by a security lead. The instance metadata endpoint stays refused in every case."
        }
        (Setting::NotificationAllowPrivateUrl, Lang::Fr) => {
            "Pour un bus interne. Désactivé par défaut, et réservé à un administrateur : une URL de webhook qui se résout vers une adresse privée est bien plus souvent une tentative de falsification de requête côté serveur (SSRF) qu'un point d'accès intranet, et les canaux sont configurés et testés par un responsable sécurité. Le point d'accès des métadonnées de l'instance reste refusé dans tous les cas."
        }
        (Setting::SiemAllowPrivateDestination, Lang::En) => {
            "For a collector on the internal network. Off by default, and set by an administrator only: the SIEM export is configured by a security lead, and a private destination opens the internal network to it. Vectispire's own database and Docker daemon and the instance metadata endpoint stay refused in every case."
        }
        (Setting::SiemAllowPrivateDestination, Lang::Fr) => {
            "Pour un collecteur sur le réseau interne. Désactivé par défaut, et réglé par un administrateur seulement : l'export SIEM est configuré par un responsable sécurité, et une destination privée lui ouvre le réseau interne. La base de données et le démon Docker de Vectispire, ainsi que l'adresse de métadonnées de l'instance, restent refusés dans tous les cas."
        }
        (Setting::LicenseBlocklist, Lang::En) => {
            "Comma-separated SPDX identifiers, for example \"GPL-3.0-only,AGPL-3.0-only\". Empty, nothing is reported: which licenses are forbidden is an organizational decision, not a technical one. Read from the SBOM already produced — no extra tool is needed."
        }
        (Setting::LicenseBlocklist, Lang::Fr) => {
            "Identifiants SPDX séparés par des virgules, par exemple « GPL-3.0-only,AGPL-3.0-only ». Vide, rien n'est signalé : les licences interdites sont une décision de l'organisation, pas une question technique. Lu dans le SBOM déjà produit — aucun outil supplémentaire n'est nécessaire."
        }
        (Setting::TargetVisibility, Lang::En) => {
            "\"everyone\" means every signed-in account sees every target — the behaviour of a deployment that has never thought about it, and the value an upgrade keeps so that nothing blanks overnight. \"assigned\" means an account sees only the targets an administrator has assigned to it, and an account with no assignment sees nothing. Administrators always see everything: somebody has to be able to make the assignments. A new installation is created with \"assigned\" — the safe value is written into the table when the database is empty, which is the one moment it cannot break anything."
        }
        (Setting::TargetVisibility, Lang::Fr) => {
            "« everyone » : chaque compte connecté voit toutes les cibles — le comportement d'un déploiement qui ne s'est jamais posé la question, et la valeur qu'une mise à niveau conserve pour que rien ne disparaisse du jour au lendemain. « assigned » : un compte ne voit que les cibles qu'un administrateur lui a attribuées, et un compte sans attribution ne voit rien. Les administrateurs voient toujours tout : il faut bien que quelqu'un puisse faire les attributions. Une nouvelle installation est créée avec « assigned » — la valeur sûre est écrite dans la table quand la base est vide, le seul moment où elle ne peut rien casser."
        }
        (Setting::TicketProvider, Lang::En) => {
            "\"gitlab\", \"github\", \"jira\", \"servicenow\", or \"none\" to disable. A ticket is opened for any issue that would fail a build under the gate policy — there is no second threshold, so that one single place defines \"serious enough to act on\"."
        }
        (Setting::TicketProvider, Lang::Fr) => {
            "« gitlab », « github », « jira », « servicenow », ou « none » pour désactiver. Un ticket est ouvert pour toute issue qui ferait échouer un build selon la politique de la barrière — il n'y a pas de second seuil, pour qu'un seul endroit définisse ce qui est « assez grave pour agir »."
        }
        (Setting::TicketBaseUrl, Lang::En) => {
            "An internal destination is accepted here, unlike the webhook: a self-hosted GitLab or Jira commonly lives on an internal network. The instance metadata endpoint stays refused."
        }
        (Setting::TicketBaseUrl, Lang::Fr) => {
            "Une destination interne est acceptée ici, contrairement au webhook : un GitLab ou un Jira auto-hébergé se trouve souvent sur un réseau interne. Le point d'accès des métadonnées de l'instance reste refusé."
        }
        (Setting::TicketProject, Lang::En) => {
            "The GitLab path (\"group/project\"), the GitHub repository (\"owner/repository\") or the Jira project key (\"SEC\"). Set by an administrator only: the tracker token goes wherever this points, on the tracker's host."
        }
        (Setting::TicketProject, Lang::Fr) => {
            "Clé du projet Jira (ex: SEC) ou chemin du dépôt (ex: organisation/depot)."
        }
        (Setting::TicketToken, Lang::En) => {
            "Grants write access to the tracker, which is a different class of secret from a webhook URL: it is therefore encrypted at rest like an SSH key, not stored in the clear alongside the other settings. Written only by `PUT /api/v1/settings/ticket-token`."
        }
        (Setting::TicketToken, Lang::Fr) => {
            "Donne un accès en écriture au gestionnaire de tickets, un secret d'une autre nature qu'une URL de webhook : il est donc chiffré au repos comme une clé SSH, pas stocké en clair avec les autres réglages. Écrit uniquement par `PUT /api/v1/settings/ticket-token`."
        }
        (Setting::TicketWebhookSecret, Lang::En) => {
            "Authenticates the tracker calling us, which is the opposite direction from the access token above. The webhook route is anonymous by necessity — Jira holds no session — and it moves a triage decision, so without this an anonymous caller who guesses a ticket reference can close a finding. GitLab sends `X-Gitlab-Token` verbatim; GitHub sends `X-Hub-Signature-256` as HMAC-SHA256 over the raw body; Jira and ServiceNow have no convention, so a shared token in `X-Vectispire-Token` is accepted for those. While it is empty the route refuses every call with a 403 telling the tracker the webhook is not configured: set it, then set the same value in the tracker. Encrypted at rest and written only by `PUT /api/v1/settings/ticket-webhook-secret`."
        }
        (Setting::TicketWebhookSecret, Lang::Fr) => {
            "Authentifie le gestionnaire de tickets quand il nous appelle, dans le sens inverse du jeton d'accès ci-dessus. La route du webhook est anonyme par nécessité — Jira ne tient pas de session — et elle déplace une décision de triage : sans ce secret, un appelant anonyme qui devine une référence de ticket peut clore un constat. GitLab envoie `X-Gitlab-Token` tel quel ; GitHub envoie `X-Hub-Signature-256`, un HMAC-SHA256 du corps brut ; Jira et ServiceNow n'ont pas de convention, un jeton partagé dans `X-Vectispire-Token` est donc accepté pour eux. Tant qu'il est vide, la route refuse chaque appel par un 403 qui dit au gestionnaire que le webhook n'est pas configuré : réglez-le, puis saisissez la même valeur dans le gestionnaire. Chiffré au repos et écrit uniquement par `PUT /api/v1/settings/ticket-webhook-secret`."
        }
        (Setting::TicketTokenExpiresOn, Lang::En) => {
            "The date the access token stops working, as YYYY-MM-DD, for a tracker that does not report it — Jira and ServiceNow. GitLab and GitHub report their tokens' expiry, read when the token is saved and daily after; this date applies to them only when they report none. The settings screen announces it fourteen days ahead; empty, the expiry is shown as unknown. Set by an administrator only, like the token it describes."
        }
        (Setting::TicketTokenExpiresOn, Lang::Fr) => {
            "La date à laquelle le jeton d'accès cesse de fonctionner, au format AAAA-MM-JJ, pour un tracker qui ne la donne pas — Jira et ServiceNow. GitLab et GitHub donnent l'expiration de leurs jetons, lue à l'enregistrement du jeton puis chaque jour ; cette date ne s'applique à eux que s'ils n'en donnent aucune. L'écran des réglages l'annonce quatorze jours à l'avance ; vide, l'expiration est affichée comme inconnue. Réservé à un administrateur, comme le jeton qu'elle décrit."
        }
        (Setting::TicketUser, Lang::En) => {
            "The account address, required by Jira alongside the token for basic authentication. ServiceNow uses it the same way when it is set, and the token alone otherwise; GitLab and GitHub do not use it. Set by an administrator only, like the token it travels with."
        }
        (Setting::TicketUser, Lang::Fr) => {
            "L'adresse du compte, exigée par Jira avec le jeton pour l'authentification basique. ServiceNow l'utilise de la même façon quand elle est renseignée, et le jeton seul sinon ; GitLab et GitHub ne l'utilisent pas. Réservé à un administrateur, comme le jeton qui l'accompagne."
        }
        (Setting::TicketIssueType, Lang::En) => {
            "The type name in the target Jira project. The other trackers do not use it."
        }
        (Setting::TicketIssueType, Lang::Fr) => {
            "Le nom du type dans le projet Jira cible. Les autres gestionnaires ne l'utilisent pas."
        }
        (Setting::TicketLabels, Lang::En) => {
            "Comma-separated, applied to every ticket opened on GitLab, GitHub or Jira. ServiceNow incidents carry no labels."
        }
        (Setting::TicketLabels, Lang::Fr) => {
            "Séparées par des virgules, apposées sur chaque ticket ouvert dans GitLab, GitHub ou Jira. Les incidents ServiceNow ne portent pas d'étiquettes."
        }
        (Setting::TicketAllowPrivateUrl, Lang::En) => {
            "On by default. Clear it for a deployment that only uses a hosted tracker."
        }
        (Setting::TicketAllowPrivateUrl, Lang::Fr) => {
            "Activé par défaut. Désactivez-le pour un déploiement qui n'utilise qu'un gestionnaire hébergé."
        }
        (Setting::TicketCaPem, Lang::En) => {
            "For a tracker whose certificate comes from your organisation's own CA: paste that CA's certificate in PEM form (-----BEGIN CERTIFICATE-----), a root and its intermediates if need be. Used for the tracker only, and in place of the server's trust store — the public CAs are then not trusted for it; the tracker's name is still verified. Empty, the server's trust store applies. Set by an administrator only: it decides whom the tracker token is presented to."
        }
        (Setting::TicketCaPem, Lang::Fr) => {
            "Pour un gestionnaire de tickets dont le certificat vient de l'autorité de certification interne de votre organisation : collez le certificat de cette CA au format PEM (-----BEGIN CERTIFICATE-----), une racine et ses intermédiaires au besoin. Utilisée pour le gestionnaire seul, et à la place du magasin de confiance du serveur — les CA publiques ne sont alors pas reconnues pour lui ; son nom reste vérifié. Vide, le magasin du serveur s'applique. Réservé à un administrateur : elle décide à qui le jeton du gestionnaire est présenté."
        }
        (Setting::AiReviewEnabled, Lang::En) => {
            "Today this switch turns on one thing: the OWASP report written by the model configured below, asked from the OWASP page or, with the next setting, after each repository scan. The model is sent the repository's open findings — identifiers, components, paths, descriptions — not its source, though a description can quote a line of it. The report is a document: nothing in it becomes an issue, and nothing in it reaches a gate. No scan reviews the code with a model: that review is not wired, and a scan examines exactly the same with this on as with it off."
        }
        (Setting::AiReviewEnabled, Lang::Fr) => {
            "Aujourd'hui, cet interrupteur active une seule chose : le rapport OWASP rédigé par le modèle configuré ci-dessous, demandé depuis la page OWASP ou, avec le réglage suivant, après chaque scan de dépôt. Le modèle reçoit les constats ouverts du dépôt — identifiants, composants, chemins, descriptions — et non son code source, même si une description peut en citer une ligne. Le rapport est un document : rien n'y devient un constat, rien n'atteint une barrière. Aucun scan ne fait relire le code par un modèle : cette revue n'est pas branchée, et un scan examine exactement la même chose avec ou sans cet interrupteur."
        }
        (Setting::AiReviewOwaspAfterScan, Lang::En) => {
            "When a repository's scan completes, Vectispire asks the model for that repository's OWASP report, as the button on its page does — what is sent is the same: the open findings, never the source. Only while model review is on; never for a failed scan or a container image. One report at a time, beside the scans and never holding them up: a repository whose report is still being written is not asked again, and scans arriving while one waits are folded into it. A failure is recorded on the report, as for a report asked by hand, and the scan stays completed."
        }
        (Setting::AiReviewOwaspAfterScan, Lang::Fr) => {
            "Quand le scan d'un dépôt se termine, Vectispire demande au modèle le rapport OWASP de ce dépôt, comme le fait le bouton de sa page — ce qui est envoyé est le même : les constats ouverts, jamais le code source. Seulement quand la revue par modèle est active ; jamais pour un scan en échec ni pour une image de conteneur. Un rapport à la fois, à côté des scans et sans jamais les retenir : un dépôt dont le rapport est en cours de rédaction n'est pas redemandé, et les scans qui arrivent pendant l'attente y sont regroupés. Un échec est consigné sur le rapport, comme pour un rapport demandé à la main, et le scan reste terminé."
        }
        (Setting::AiReviewProvider, Lang::En) => {
            "`ollama` keeps what is sent on a machine you run. `openai` sends it to OpenAI. That is the whole difference, and it is not a performance one: with `openai`, the open findings of every repository whose report is written — identifiers, components, file paths and descriptions, of private repositories too, a description able to quote a committed line — leave your estate in the body of an HTTPS request to a third party, who applies their own retention and their own jurisdiction to it; the day the code review is wired, the source of every scanned repository will, and whatever secrets are still committed in it. Check what your contract with them says about training and retention before turning this on, and check whether what you scan is yours to send. Requires an API key, and the acknowledgement below."
        }
        (Setting::AiReviewProvider, Lang::Fr) => {
            "« Ollama » garde ce qui est transmis — aujourd'hui les constats ouverts, le jour où la revue de code sera branchée le code source — sur une machine que vous exploitez. « API compatible OpenAI » l'envoie à l'adresse configurée — publique ou locale, c'est l'URL qui décide."
        }
        (Setting::AiReviewOllamaUrl, Lang::En) => {
            "This endpoint receives the open findings of every repository whose report is written — identifiers, components, paths, descriptions — and will receive its source code the day the code review is wired. The risk is therefore not that it points inward, but outward: a well-formed public URL is exactly what an exfiltration channel looks like. A public destination is refused unless explicitly acknowledged below."
        }
        (Setting::AiReviewOllamaUrl, Lang::Fr) => {
            "Adresse HTTP du serveur Ollama local ou d'entreprise (ex: http://localhost:11434)."
        }
        (Setting::AiReviewOpenaiUrl, Lang::En) => {
            "The API root, without `/chat/completions` — it is appended. Public and local are both allowed, and the same rule decides which: this URL goes through the outbound guard exactly like the Ollama one, so a public destination is refused until the acknowledgement below is on. Left at OpenAI's own address, what is sent goes to OpenAI. Pointed at vLLM, LM Studio, llama.cpp or an internal gateway — anything speaking the same wire protocol — it never leaves, and no acknowledgement is needed."
        }
        (Setting::AiReviewOpenaiUrl, Lang::Fr) => {
            "Racine de l'API, sans /chat/completions. Celle d'OpenAI envoie ce qui est transmis chez OpenAI ; pointée sur vLLM, LM Studio ou une passerelle interne, rien ne sort."
        }
        (Setting::AiReviewOpenaiKey, Lang::En) => {
            "Sent as `Authorization: Bearer`. Stored encrypted, like a tracker token, and never returned by any route — a screen shows whether one is configured, never the key. A local endpoint that authenticates nobody can be left without one."
        }
        (Setting::AiReviewOpenaiKey, Lang::Fr) => {
            "Envoyée dans `Authorization: Bearer`. Stockée chiffrée, comme un jeton de gestionnaire de tickets, et jamais renvoyée par aucune route — un écran indique si une clé est configurée, jamais la clé. Un point d'accès local qui n'authentifie personne peut s'en passer."
        }
        (Setting::AiReviewModel, Lang::En) => {
            "The name as the provider knows it — an Ollama tag, or a model your OpenAI account may call. It does not have to exist yet to be saved here; the connection test is what says whether it does."
        }
        (Setting::AiReviewModel, Lang::Fr) => {
            "Identifiant du modèle installé dans Ollama (ex: llama3:8b, mistral, deepseek-r1:8b, qwen2.5-coder)."
        }
        (Setting::AiReviewTimeoutSeconds, Lang::En) => {
            "A local model writing a report takes minutes on ordinary hardware, and the ten seconds that suit a webhook turn every run into \"request timed out\" — which reads as a broken Ollama rather than as a limit set here. The right value depends on the machine and the model, which is why it is a setting and not a constant."
        }
        (Setting::AiReviewTimeoutSeconds, Lang::Fr) => {
            "Un modèle local qui rédige un rapport prend plusieurs minutes sur du matériel ordinaire, et les dix secondes qui conviennent à un webhook transforment chaque exécution en « délai dépassé » — qui se lit comme un Ollama en panne plutôt que comme une limite réglée ici. La bonne valeur dépend de la machine et du modèle : c'est pourquoi c'est un réglage et non une constante."
        }
        (Setting::AiReviewAllowRemoteUrl, Lang::En) => {
            "Off by default, and it is the most consequential setting on this screen: turning it on allows the findings of every scanned repository — and, once the code review is wired, its source code — to be sent to a host outside your estate — OpenAI's API, or any other public address entered above. Leave it off and both providers are held to a destination on your own network. It governs the URL, not the provider: a local OpenAI-compatible endpoint needs nothing acknowledged."
        }
        (Setting::AiReviewAllowRemoteUrl, Lang::Fr) => {
            "Désactivé par défaut, et c'est le réglage le plus lourd de conséquences de cet écran : l'activer permet d'envoyer les constats de chaque dépôt analysé — et, une fois la revue de code branchée, son code source — à un hôte hors de votre parc : l'API d'OpenAI, ou toute autre adresse publique saisie ci-dessus. Désactivé, les deux fournisseurs sont limités à une destination sur votre propre réseau. Il porte sur l'URL, pas sur le fournisseur : un point d'accès local compatible OpenAI n'a rien à faire accepter."
        }
        (Setting::AiReviewRiskAcknowledgedBy, Lang::En) => {
            "The account that turned on the public endpoint, recorded by the server at that moment. Empty means nobody has — which is also what it says after somebody turned it back off."
        }
        (Setting::AiReviewRiskAcknowledgedBy, Lang::Fr) => {
            "Le compte qui a activé le point d'accès public, consigné par le serveur à ce moment-là. Vide, personne ne l'a fait — c'est aussi ce qu'il indique après que quelqu'un l'a désactivé."
        }
        (Setting::AiReviewRiskAcknowledgedAt, Lang::En) => {
            "When that acceptance was recorded, in UTC. The audit log holds the same event and is never purged; this row is what the screen can show without a query."
        }
        (Setting::AiReviewRiskAcknowledgedAt, Lang::Fr) => {
            "Le moment où cette acceptation a été consignée, en UTC. Le journal d'audit porte le même événement et n'est jamais purgé ; cette ligne est ce que l'écran peut afficher sans requête."
        }
        (Setting::ComplianceFreshnessDays, Lang::En) => {
            "A target never observed has no known vulnerability, and on a naive dashboard it is green — the one green that should raise an alarm. Past this number of days a target's last successful scan stops counting as an observation — a later scan that failed or is still running neither erases nor renews it — and a control assessed on incomplete coverage can no longer be reported compliant: it is \"not assessed\", which is a different sentence in front of an auditor. Zero disables the ceiling and gives the assessment back its earlier behaviour."
        }
        (Setting::ComplianceFreshnessDays, Lang::Fr) => {
            "Une cible jamais observée n'a aucune vulnérabilité connue, et sur un tableau naïf elle est verte — c'est le seul vert qui devrait déclencher une alarme. Au-delà de ce nombre de jours, le dernier scan réussi d'une cible cesse de compter comme une observation — un scan ultérieur échoué ou encore en cours ne l'efface ni ne la renouvelle — et un contrôle évalué sur une couverture incomplète ne peut plus être rendu conforme : il est « non évalué », ce qui n'est pas la même phrase devant un auditeur. Zéro désactive le plafond et rend à l'évaluation son comportement d'avant."
        }
        (Setting::IsmsScopeStatement, Lang::En) => {
            "What the management system's certified scope covers, in the words of the document that defines it. Copied here so an evidence bundle carries the scope it describes — an archive whose reader has to be told separately what it was about is half an archive."
        }
        (Setting::IsmsScopeStatement, Lang::Fr) => {
            "Ce que couvre le périmètre certifié du système de management, dans les termes du document qui le définit. Recopié ici pour qu'un dossier de preuves porte le périmètre qu'il décrit — une archive dont il faut expliquer à part le sujet à son lecteur n'est qu'une demi-archive."
        }
        (Setting::IsmsScopeAssets, Lang::En) => {
            "A tool measuring its own coverage always reports full coverage. Vectispire knows the targets somebody registered in it; an asset inside the certified scope that was never registered has no row here to be missing from, so an estate made of half the certified assets reports as entirely scanned. Taken from the scope document, this number is what makes the difference visible. Zero means nobody has said — which is reported as undeclared, never as complete."
        }
        (Setting::IsmsScopeAssets, Lang::Fr) => {
            "Un outil qui mesure sa propre couverture la déclare toujours complète. Vectispire connaît les cibles que quelqu'un y a enregistrées ; un actif du périmètre certifié jamais enregistré n'a ici aucune ligne dont il pourrait manquer, et un parc fait de la moitié des actifs certifiés se présente comme entièrement analysé. Repris du document de périmètre, ce nombre rend l'écart visible. Zéro signifie que personne ne l'a renseigné — ce qui est présenté comme non déclaré, jamais comme complet."
        }
        (Setting::SlaCriticalDays, Lang::En) => {
            "Counted from when the issue was first seen, never from the last scan — otherwise a target scanned nightly would reset every deadline every night and nothing would ever be late. Zero disables the deadline for this severity. No window blocks a gate: being late is reported to people, not used to stop a deployment that might carry the fix."
        }
        (Setting::SlaCriticalDays, Lang::Fr) => {
            "Délai maximal autorisé pour corriger une vulnérabilité critique avant non-conformité."
        }
        (Setting::SlaHighDays, Lang::En) => {
            "As above: from the first sighting, zero to disable, and it blocks nothing."
        }
        (Setting::SlaHighDays, Lang::Fr) => {
            "Délai maximal autorisé pour corriger une vulnérabilité élevée avant non-conformité."
        }
        (Setting::SlaMediumDays, Lang::En) => {
            "As above: from the first sighting, zero to disable, and it blocks nothing."
        }
        (Setting::SlaMediumDays, Lang::Fr) => {
            "Délai maximal recommandé pour corriger une vulnérabilité moyenne."
        }
        (Setting::SlaLowDays, Lang::En) => {
            "As above. Negligible and unknown severities carry no window at all and are not settable: neither describes work anybody schedules, and a deadline on either would fill the report with lateness that means nothing."
        }
        (Setting::SlaLowDays, Lang::Fr) => {
            "Délai maximal indicatif pour corriger une vulnérabilité faible."
        }
        (Setting::TriageFourEyesRequired, Lang::En) => {
            "Governs \"fixed\" only. When enabled, a developer marking an issue as fixed creates a request that an administrator, a CISO or a security champion approves; when disabled, anybody who may triage settles \"fixed\" directly. An exception — not affected, or a risk accepted — waits for a second person whatever this says, an approver's own included: nobody accepts a risk alone."
        }
        (Setting::TriageFourEyesRequired, Lang::Fr) => {
            "Ne régit que « corrigé ». Activé, un développeur qui marque une vulnérabilité comme corrigée crée une demande qu'un administrateur, un RSSI ou un champion sécurité approuve ; désactivé, toute personne autorisée à trier tranche « corrigé » directement. Une exception — non affecté, ou risque accepté — attend une seconde personne quel que soit ce réglage, y compris quand un approbateur la demande : personne n'accepte un risque seul."
        }
        (Setting::FourEyesIndependenceDays, Lang::En) => {
            "With four-eyes on, an approval is refused when the person who asked for it created the approver's account, reset its password or changed its role within this many days: the second pair of eyes would otherwise be an account the first one made, or whose password it typed. Applies to triage approvals and to account changes waiting for a second administrator. Zero switches the check off; at most 3650."
        }
        (Setting::FourEyesIndependenceDays, Lang::Fr) => {
            "Double validation activée, une approbation est refusée quand la personne qui l'a demandée a créé le compte de l'approbateur, réinitialisé son mot de passe ou changé son rôle depuis moins de ce nombre de jours : la seconde paire d'yeux serait sinon un compte que la première a fabriqué, ou dont elle a saisi le mot de passe. S'applique aux approbations de triage et aux modifications de comptes qui attendent un second administrateur. Zéro désactive le contrôle ; 3650 au plus."
        }
        (Setting::FourEyesChampionApproves, Lang::En) => {
            "\"Any request\" — the default, and what an upgrade keeps: a security champion approves any request but their own, so an organisation without a CISO is never blocked. \"Developers' requests only\": a champion approves only what an account holding the developer role (DEVELOPER) asked for; a request raised by a champion, a CISO or an administrator, by a tracker, or by an account that no longer exists waits for a CISO or an administrator — two champions can no longer approve each other's exceptions. \"Developers' requests, endorsed\": the same, and a champion's approval of a developer's exception (not affected, risk accepted) only endorses it — the request keeps waiting until a CISO or an administrator grants it, who may also grant it without an endorsement; a developer's \"fixed\" is still the champion's to settle, and standing triage rules are approved by a CISO or an administrator only. Applies to the requests waiting on an issue and to standing triage rules. The requester's role is the one held when the approval is given. A champion may still turn any request down, and still settles \"fixed\" alone as every approver does. Refused while no administrator or CISO is active, and while it holds the last active administrator or CISO cannot be demoted, deactivated or deleted."
        }
        (Setting::FourEyesChampionApproves, Lang::Fr) => {
            "« Toute demande » — la valeur par défaut, conservée par une mise à niveau : un champion sécurité approuve toute demande sauf la sienne, pour qu'une organisation sans RSSI ne soit jamais bloquée. « Demandes des développeurs seulement » : un champion n'approuve que ce qu'a demandé un compte au rôle développeur (DEVELOPER) ; une demande déposée par un champion, un RSSI ou un administrateur, par un outil de tickets, ou par un compte qui n'existe plus attend un RSSI ou un administrateur — deux champions ne peuvent plus approuver les exceptions l'un de l'autre. « Demandes des développeurs, visées » : de même, et l'approbation par un champion d'une exception d'un développeur (non affecté, risque accepté) ne fait que la viser — la demande attend encore qu'un RSSI ou un administrateur l'accorde, lequel peut aussi l'accorder sans visa ; le « corrigé » d'un développeur reste tranché par le champion, et les règles de triage permanentes ne sont approuvées que par un RSSI ou un administrateur. S'applique aux demandes en attente sur une vulnérabilité et aux règles de triage permanentes. Le rôle du demandeur est celui qu'il détient au moment de l'approbation. Un champion peut toujours refuser une demande, et tranche toujours « corrigé » seul, comme tout approbateur. Refusé tant qu'aucun administrateur ni RSSI n'est actif, et tant qu'il s'applique le dernier administrateur ou RSSI actif ne peut être ni rétrogradé, ni désactivé, ni supprimé."
        }
        (Setting::ChecklistAutoAnswer, Lang::En) => {
            "When a scan or an import completes, and when a checklist is opened or moved to another version, Vectispire answers every line bound to a rule in a draft checklist: yes when it passes, no with the measurement as its comment when it fails, nothing when there is no data. The answers are marked as Vectispire's, never replace a person's, and a person still submits and signs off. Switched off, existing answers stay and nothing new is written automatically; answering as measured in one click remains."
        }
        (Setting::ChecklistAutoAnswer, Lang::Fr) => {
            "Quand une analyse ou un import se termine, et quand une checklist est ouverte ou passée à une autre version, Vectispire répond aux lignes liées à une règle d'une checklist en brouillon : oui si elle est atteinte, non avec la mesure pour commentaire sinon, rien sans données. Ses réponses sont marquées comme les siennes, ne remplacent jamais celle d'une personne, et la soumission comme l'approbation restent des actes de personnes. Désactivé, les réponses existantes restent et plus rien n'est écrit automatiquement ; la réponse comme mesuré en un clic demeure."
        }
        (Setting::ChecklistAiSuggestions, Lang::En) => {
            "A person may ask the configured model to suggest answers to an ASVS checklist, chapter by chapter, from the source excerpts the project's scans read. A suggestion is never an answer: it is shown apart, marked as a model's, and becomes an answer only when a person accepts or edits it, that person then its author. The exchange with the model is kept sealed. Switched off, no request is sent; existing suggestions stay readable."
        }
        (Setting::ChecklistAiSuggestions, Lang::Fr) => {
            "Une personne peut demander au modèle configuré de suggérer des réponses à une checklist ASVS, chapitre par chapitre, à partir des extraits de code lus par les analyses du projet. Une suggestion n'est jamais une réponse : elle est montrée à part, marquée comme celle d'un modèle, et ne devient une réponse que lorsqu'une personne l'accepte ou la modifie, cette personne en étant alors l'autrice. L'échange avec le modèle est conservé scellé. Désactivé, aucune demande n'est envoyée ; les suggestions existantes restent lisibles."
        }
        (Setting::ChecklistSuggestionRetentionDays, Lang::En) => {
            "An exchange with the model — the excerpts of source code sent, and the raw answer — behind an answer of a signed-off revision is kept as long as that revision. One behind nothing is deleted after this many days."
        }
        (Setting::ChecklistSuggestionRetentionDays, Lang::Fr) => {
            "Un échange avec le modèle — les extraits de code envoyés et la réponse brute — derrière une réponse d'une révision approuvée est conservé aussi longtemps qu'elle. Celui sur lequel rien ne repose est supprimé après ce nombre de jours."
        }
        (Setting::DefaultLanguage, Lang::En) => {
            "The language the sign-in page opens in, and the interface for every account that never chose one. A person who picks a language on the top bar keeps it, from any browser, until they pick another: changing this setting does not override their choice. Reports and exports keep the language asked for when they are produced."
        }
        (Setting::DefaultLanguage, Lang::Fr) => {
            "La langue dans laquelle s'ouvre la page de connexion, et l'interface de tout compte qui n'en a jamais choisi. Une personne qui choisit une langue dans la barre du haut la garde, depuis n'importe quel navigateur, jusqu'à ce qu'elle en choisisse une autre : changer ce paramètre ne remplace pas son choix. Les rapports et exports gardent la langue demandée au moment de les produire."
        }
    }
}

/// One of a setting's few values ([`Setting::choices`]), in words — the list the screen offers. A value the
/// catalogue does not offer is shown as stored: the screen must not rename what it cannot explain.
#[must_use]
pub fn choice(lang: Lang, setting: Setting, value: &str) -> &str {
    match (setting, value, lang) {
        (Setting::FourEyesChampionApproves, "any_request", Lang::En) => "Any request",
        (Setting::FourEyesChampionApproves, "any_request", Lang::Fr) => "Toute demande",
        (Setting::FourEyesChampionApproves, "developers_only", Lang::En) => {
            "Developers' requests only"
        }
        (Setting::FourEyesChampionApproves, "developers_only", Lang::Fr) => {
            "Demandes des développeurs seulement"
        }
        (Setting::FourEyesChampionApproves, "developers_endorsed", Lang::En) => {
            "Developers' requests, endorsed — a CISO or an administrator grants exceptions"
        }
        (Setting::FourEyesChampionApproves, "developers_endorsed", Lang::Fr) => {
            "Demandes des développeurs, visées — un RSSI ou un administrateur accorde les exceptions"
        }
        (Setting::DefaultLanguage, "en", _) => "English",
        (Setting::DefaultLanguage, "fr", _) => "Français",
        // The visibility rule is read loosely by the server (`VisibilityMode::of`: case and spaces aside, anything
        // but "everyone" partitions); the words follow the same reading.
        (Setting::TargetVisibility, v, lang) => {
            let everyone = v.trim().eq_ignore_ascii_case("everyone");
            match (everyone, lang) {
                (true, Lang::En) => "Every target, to every account",
                (true, Lang::Fr) => "Toutes les cibles, pour tous les comptes",
                (false, Lang::En) => "The targets assigned to each account",
                (false, Lang::Fr) => "Les cibles attribuées à chaque compte",
            }
        }
        _ => value,
    }
}
