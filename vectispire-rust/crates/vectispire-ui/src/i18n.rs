//! Every string of the interface, in English and in French — taken from the Angular interface's
//! `public/i18n/{en,fr}.json`, so the words a user knows do not change with the framework.
//!
//! **A key is an enum variant, and both languages are arms of one `match`**: a string added in
//! English and forgotten in French does not compile. Angular checked this with a spec over two
//! JSON files; here it is the type checker's.

/// The interface's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Fr,
}

/// A string of the interface. Its doc is the Angular key it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    /// `auth.login_subtitle`
    AuthLoginSubtitle,
    /// `auth.username_label`
    AuthUsernameLabel,
    /// `auth.password_label`
    AuthPasswordLabel,
    /// `auth.signin_btn`
    AuthSigninBtn,
    /// `auth.change_pw_title`
    AuthChangePwTitle,
    /// `auth.temporary_pw_msg`
    AuthTemporaryPwMsg,
    /// `auth.other_sessions_msg`
    AuthOtherSessionsMsg,
    /// `auth.current_pw_label`
    AuthCurrentPwLabel,
    /// `auth.next_pw_label`
    AuthNextPwLabel,
    /// `auth.confirm_pw_label`
    AuthConfirmPwLabel,
    /// `auth.min_length_msg`
    AuthMinLengthMsg,
    /// `auth.change_pw_btn`
    AuthChangePwBtn,
    /// `auth.notfound_title`
    AuthNotfoundTitle,
    /// `auth.notfound_desc`
    AuthNotfoundDesc,
    /// `auth.notfound_back_btn`
    AuthNotfoundBackBtn,
    /// `auth.error_confirmation_differs`
    AuthErrorConfirmationDiffers,
    /// `auth.error_server_unreachable`
    AuthErrorServerUnreachable,
    /// `auth.error_invalid_credentials`
    AuthErrorInvalidCredentials,
    /// `auth.error_server_busy`
    AuthErrorServerBusy,
    /// `auth.error_change_failed`
    AuthErrorChangeFailed,
    /// `menu.dashboard`
    MenuDashboard,
    /// `menu.repositories`
    MenuRepositories,
    /// `menu.audit_log`
    MenuAuditLog,
    /// `topbar.sign_out`
    TopbarSignOut,
    /// `topbar.language`
    TopbarLanguage,
    /// `audit_log.title`
    AuditLogTitle,
    /// `audit_log.operation`
    AuditLogOperation,
    /// `audit_log.user`
    AuditLogUser,
    /// `audit_log.col_timestamp`
    AuditLogColTimestamp,
    /// `audit_log.col_ip`
    AuditLogColIp,
    /// `audit_log.empty`
    AuditLogEmpty,
    /// `audit_log.chain_broken`
    AuditLogChainBroken,
    /// `audit_log.verifying`
    AuditLogVerifying,
    /// `audit_log.error_load`
    AuditLogErrorLoad,
    /// `audit_log.chain_intact_one`
    AuditLogChainIntactOne,
    /// `audit_log.chain_intact_other`
    AuditLogChainIntactOther,
    /// `common.description`
    CommonDescription,
    /// `common.loading`
    CommonLoading,
    /// `common.name`
    CommonName,
    /// `common.status`
    CommonStatus,
    /// `common.previous`
    CommonPrevious,
    /// `common.next`
    CommonNext,
    /// `common.page_range`
    CommonPageRange,
    /// `repositories.title`
    RepositoriesTitle,
    /// `repositories.no_repo`
    RepositoriesNoRepo,
    /// `repositories.error_load`
    RepositoriesErrorLoad,
    /// `repositories.branch`
    RepositoriesBranch,
    /// `repositories.url_label`
    RepositoriesUrlLabel,
    /// `menu.gate_policies`
    MenuGatePolicies,
    /// `gate_policies.title`
    GatePoliciesTitle,
    /// `gate_policies.subtitle`
    GatePoliciesSubtitle,
    /// `gate_policies.global_policy`
    GatePoliciesGlobalPolicy,
    /// `gate_policies.repo_override`
    GatePoliciesRepoOverride,
    /// `gate_policies.no_overrides`
    GatePoliciesNoOverrides,
    /// `gate_policies.builtin_title`
    GatePoliciesBuiltinTitle,
    /// `gate_policies.col_target`
    GatePoliciesColTarget,
    /// `gate_policies.col_threshold`
    GatePoliciesColThreshold,
    /// `gate_policies.col_exploited`
    GatePoliciesColExploited,
    /// `gate_policies.col_fixable`
    GatePoliciesColFixable,
    /// `gate_policies.col_triaged`
    GatePoliciesColTriaged,
    /// `gate_policies.col_model`
    GatePoliciesColModel,
    /// `gate_policies.col_plugins`
    GatePoliciesColPlugins,
    /// `gate_policies.col_unexamined`
    GatePoliciesColUnexamined,
    /// `gate_policies.counted`
    GatePoliciesCounted,
    /// `gate_policies.not_counted`
    GatePoliciesNotCounted,
    /// `gate_policies.fails_short`
    GatePoliciesFailsShort,
    /// `gate_policies.ignored`
    GatePoliciesIgnored,
    /// `gate_policies.version_label`
    GatePoliciesVersionLabel,
    /// `gate_policies.set_by`
    GatePoliciesSetBy,
    /// `gate_policies.error_load`
    GatePoliciesErrorLoad,
    /// `gate_policies.severity_rules.none`
    GatePoliciesSeverityRulesNone,
    /// `gate_policies.severity_rules.critical`
    GatePoliciesSeverityRulesCritical,
    /// `gate_policies.severity_rules.high`
    GatePoliciesSeverityRulesHigh,
    /// `gate_policies.severity_rules.medium`
    GatePoliciesSeverityRulesMedium,
    /// `gate_policies.severity_rules.low`
    GatePoliciesSeverityRulesLow,
    /// `agents.error_name_required`
    AgentsErrorName,
    /// `agents.modal_title`
    AgentsModalTitle,
    /// `menu.agents`
    MenuAgents,
    /// `agents.agents_title`
    AgentsAgentsTitle,
    /// `agents.declare_btn`
    AgentsDeclareBtn,
    /// `agents.name_label`
    AgentsNameLabel,
    /// `agents.name_placeholder`
    AgentsNamePlaceholder,
    /// `agents.desc_label`
    AgentsDescLabel,
    /// `agents.labels_label`
    AgentsLabelsLabel,
    /// `agents.labels_hint`
    AgentsLabelsHint,
    /// `agents.concurrent_label`
    AgentsConcurrentLabel,
    /// `agents.credentials`
    AgentsCredentials,
    /// `agents.credentials_modes.local`
    AgentsCredentialsModesLocal,
    /// `agents.credentials_modes.delegated`
    AgentsCredentialsModesDelegated,
    /// `agents.no_agents`
    AgentsNoAgents,
    /// `agents.disabled_badge`
    AgentsDisabledBadge,
    /// `agents.silent_badge`
    AgentsSilentBadge,
    /// `agents.never_announced`
    AgentsNeverAnnounced,
    /// `agents.seen_at`
    AgentsSeenAt,
    /// `agents.sealing.sealed`
    AgentsSealingSealed,
    /// `agents.sealing.withheld`
    AgentsSealingWithheld,
    /// `agents.signing.attested`
    AgentsSigningAttested,
    /// `agents.signing.unsigned`
    AgentsSigningUnsigned,
    /// `agents.token_modal_title`
    AgentsTokenModalTitle,
    /// `agents.token_modal_desc`
    AgentsTokenModalDesc,
    /// `agents.signing_key_title`
    AgentsSigningKeyTitle,
    /// `agents.signing_key_notice_before`
    AgentsSigningKeyNoticeBefore,
    /// `agents.signing_key_notice_after`
    AgentsSigningKeyNoticeAfter,
    /// `agents.aria_disable`
    AgentsAriaDisable,
    /// `agents.aria_reenable`
    AgentsAriaReenable,
    /// `agents.aria_delete`
    AgentsAriaDelete,
    /// `agents.aria_require_signatures`
    AgentsAriaRequireSignatures,
    /// `agents.aria_stop_requiring_signatures`
    AgentsAriaStopRequiringSignatures,
    /// `agents.aria_reset_sealing`
    AgentsAriaResetSealing,
    /// `agents.delete_confirm`
    AgentsDeleteConfirm,
    /// `agents.error_load`
    AgentsErrorLoad,
    /// `agents.error_operation`
    AgentsErrorOperation,
    /// `agents.error_declare`
    AgentsErrorDeclare,
    /// `agents.error_signing_key`
    AgentsErrorSigningKey,
    /// `agents.error_delete`
    AgentsErrorDelete,
    /// `agents.machine`
    AgentsMachine,
    /// `agents.state`
    AgentsState,
    /// `agents.labels`
    AgentsLabels,
    /// `agents.running_of_max`
    AgentsRunningOfMax,
    /// `agents.status_idle`
    AgentsStatusIdle,
    /// `agents.status_busy`
    AgentsStatusBusy,
}

impl Text {
    #[must_use]
    pub const fn get(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::AuthLoginSubtitle, Lang::En) => "Application security analysis",
            (Self::AuthLoginSubtitle, Lang::Fr) => "Analyse de sécurité applicative",
            (Self::AuthUsernameLabel, Lang::En) => "Username",
            (Self::AuthUsernameLabel, Lang::Fr) => "Nom d'utilisateur",
            (Self::AuthPasswordLabel, Lang::En) => "Password",
            (Self::AuthPasswordLabel, Lang::Fr) => "Mot de passe",
            (Self::AuthSigninBtn, Lang::En) => "Sign in",
            (Self::AuthSigninBtn, Lang::Fr) => "Se connecter",
            (Self::AuthChangePwTitle, Lang::En) => "Change your password",
            (Self::AuthChangePwTitle, Lang::Fr) => "Changement de mot de passe",
            (Self::AuthTemporaryPwMsg, Lang::En) => {
                "This account was created with a temporary password."
            }
            (Self::AuthTemporaryPwMsg, Lang::Fr) => {
                "Ce compte a été créé avec un mot de passe temporaire."
            }
            (Self::AuthOtherSessionsMsg, Lang::En) => "Your other sessions will be closed.",
            (Self::AuthOtherSessionsMsg, Lang::Fr) => {
                "Toutes vos autres sessions actives seront fermées."
            }
            (Self::AuthCurrentPwLabel, Lang::En) => "Current password",
            (Self::AuthCurrentPwLabel, Lang::Fr) => "Mot de passe actuel",
            (Self::AuthNextPwLabel, Lang::En) => "New password",
            (Self::AuthNextPwLabel, Lang::Fr) => "Nouveau mot de passe",
            (Self::AuthConfirmPwLabel, Lang::En) => "Confirmation",
            (Self::AuthConfirmPwLabel, Lang::Fr) => "Confirmation",
            (Self::AuthMinLengthMsg, Lang::En) => "At least 12 characters.",
            (Self::AuthMinLengthMsg, Lang::Fr) => "Au moins 12 caractères.",
            (Self::AuthChangePwBtn, Lang::En) => "Change the password",
            (Self::AuthChangePwBtn, Lang::Fr) => "Modifier le mot de passe",
            (Self::AuthNotfoundTitle, Lang::En) => "Page not found",
            (Self::AuthNotfoundTitle, Lang::Fr) => "Page non trouvée",
            (Self::AuthNotfoundDesc, Lang::En) => "This address matches no Vectispire screen.",
            (Self::AuthNotfoundDesc, Lang::Fr) => {
                "Cette adresse ne correspond à aucun écran Vectispire."
            }
            (Self::AuthNotfoundBackBtn, Lang::En) => "Back to the dashboard",
            (Self::AuthNotfoundBackBtn, Lang::Fr) => "Retour au tableau de bord",
            (Self::AuthErrorConfirmationDiffers, Lang::En) => {
                "The new password and its confirmation differ."
            }
            (Self::AuthErrorConfirmationDiffers, Lang::Fr) => {
                "Le nouveau mot de passe et sa confirmation diffèrent."
            }
            (Self::AuthErrorServerUnreachable, Lang::En) => {
                "Server unreachable. Check that Vectispire is running."
            }
            (Self::AuthErrorServerUnreachable, Lang::Fr) => {
                "Serveur injoignable. Vérifier que Vectispire est démarré."
            }
            (Self::AuthErrorInvalidCredentials, Lang::En) => "Invalid credentials.",
            (Self::AuthErrorInvalidCredentials, Lang::Fr) => "Identifiants invalides.",
            (Self::AuthErrorServerBusy, Lang::En) => {
                "The server is busy with other sign-ins. Try again in a moment."
            }
            (Self::AuthErrorServerBusy, Lang::Fr) => {
                "Le serveur est occupé par d'autres connexions. Réessayer dans un instant."
            }
            (Self::AuthErrorChangeFailed, Lang::En) => "The change failed.",
            (Self::AuthErrorChangeFailed, Lang::Fr) => "La modification a échoué.",
            (Self::MenuDashboard, Lang::En) => "Dashboard",
            (Self::MenuDashboard, Lang::Fr) => "Tableau de bord",
            (Self::MenuRepositories, Lang::En) => "Repositories",
            (Self::MenuRepositories, Lang::Fr) => "Dépôts Git",
            (Self::MenuAuditLog, Lang::En) => "Audit log",
            (Self::MenuAuditLog, Lang::Fr) => "Journal d'audit",
            (Self::TopbarSignOut, Lang::En) => "Sign out",
            (Self::TopbarSignOut, Lang::Fr) => "Déconnexion",
            (Self::TopbarLanguage, Lang::En) => "Language",
            (Self::TopbarLanguage, Lang::Fr) => "Langue",
            (Self::AuditLogTitle, Lang::En) => "Tamper-evident audit log",
            (Self::AuditLogTitle, Lang::Fr) => "Journal d'audit à altération détectable",
            (Self::AuditLogOperation, Lang::En) => "Operation",
            (Self::AuditLogOperation, Lang::Fr) => "Opération",
            (Self::AuditLogUser, Lang::En) => "User",
            (Self::AuditLogUser, Lang::Fr) => "Utilisateur",
            (Self::AuditLogColTimestamp, Lang::En) => "Timestamp",
            (Self::AuditLogColTimestamp, Lang::Fr) => "Horodatage",
            (Self::AuditLogColIp, Lang::En) => "IP address",
            (Self::AuditLogColIp, Lang::Fr) => "Adresse IP",
            (Self::AuditLogEmpty, Lang::En) => "No entry.",
            (Self::AuditLogEmpty, Lang::Fr) => "Aucune entrée.",
            (Self::AuditLogChainBroken, Lang::En) => "Chain broken.",
            (Self::AuditLogChainBroken, Lang::Fr) => "Chaîne rompue.",
            (Self::AuditLogVerifying, Lang::En) => "Verifying the chain…",
            (Self::AuditLogVerifying, Lang::Fr) => "Vérification de la chaîne…",
            (Self::AuditLogErrorLoad, Lang::En) => "Could not load the log.",
            (Self::AuditLogErrorLoad, Lang::Fr) => "Impossible de charger le journal.",
            (Self::AuditLogChainIntactOne, Lang::En) => "Chain intact — {{count}} entry verified.",
            (Self::AuditLogChainIntactOne, Lang::Fr) => {
                "Chaîne intègre — {{count}} entrée vérifiée."
            }
            (Self::AuditLogChainIntactOther, Lang::En) => {
                "Chain intact — {{count}} entries verified."
            }
            (Self::AuditLogChainIntactOther, Lang::Fr) => {
                "Chaîne intègre — {{count}} entrées vérifiées."
            }
            (Self::CommonDescription, Lang::En) => "Description",
            (Self::CommonDescription, Lang::Fr) => "Description",
            (Self::CommonLoading, Lang::En) => "Loading...",
            (Self::CommonLoading, Lang::Fr) => "Chargement...",
            (Self::CommonName, Lang::En) => "Name",
            (Self::CommonName, Lang::Fr) => "Nom",
            (Self::CommonStatus, Lang::En) => "Status",
            (Self::CommonStatus, Lang::Fr) => "Statut",
            (Self::CommonPrevious, Lang::En) => "Previous",
            (Self::CommonPrevious, Lang::Fr) => "Précédent",
            (Self::CommonNext, Lang::En) => "Next",
            (Self::CommonNext, Lang::Fr) => "Suivant",
            (Self::CommonPageRange, Lang::En) => "{{from}}–{{to}} of {{total}}",
            (Self::CommonPageRange, Lang::Fr) => "{{from}}–{{to}} sur {{total}}",
            (Self::RepositoriesTitle, Lang::En) => "Git Repositories",
            (Self::RepositoriesTitle, Lang::Fr) => "Dépôts Git",
            (Self::RepositoriesNoRepo, Lang::En) => "No monitored repository.",
            (Self::RepositoriesNoRepo, Lang::Fr) => "Aucun dépôt surveillé.",
            (Self::RepositoriesErrorLoad, Lang::En) => "Could not load the repository list.",
            (Self::RepositoriesErrorLoad, Lang::Fr) => "Impossible de charger la liste des dépôts.",
            (Self::RepositoriesBranch, Lang::En) => "Branch",
            (Self::RepositoriesBranch, Lang::Fr) => "Branche",
            (Self::RepositoriesUrlLabel, Lang::En) => "Repository URL",
            (Self::RepositoriesUrlLabel, Lang::Fr) => "URL du dépôt",
            (Self::MenuGatePolicies, Lang::En) => "Gate policies",
            (Self::MenuGatePolicies, Lang::Fr) => "Politiques de gate",
            (Self::GatePoliciesTitle, Lang::En) => "Quality Gate Policies",
            (Self::GatePoliciesTitle, Lang::Fr) => "Politiques de Gate de sécurité",
            (Self::GatePoliciesSubtitle, Lang::En) => {
                "Define rules that determine whether a build or scan passes or fails."
            }
            (Self::GatePoliciesSubtitle, Lang::Fr) => {
                "Définir les critères bloquants pour l'acceptation ou le rejet d'un build/scan."
            }
            (Self::GatePoliciesGlobalPolicy, Lang::En) => "Global policy",
            (Self::GatePoliciesGlobalPolicy, Lang::Fr) => "Politique globale",
            (Self::GatePoliciesRepoOverride, Lang::En) => "Overrides",
            (Self::GatePoliciesRepoOverride, Lang::Fr) => "Dérogations",
            (Self::GatePoliciesNoOverrides, Lang::En) => {
                "No target has rules of its own; every one follows the policy above."
            }
            (Self::GatePoliciesNoOverrides, Lang::Fr) => {
                "Aucune cible n'a de règles propres ; toutes suivent la politique ci-dessus."
            }
            (Self::GatePoliciesBuiltinTitle, Lang::En) => "Built-in default",
            (Self::GatePoliciesBuiltinTitle, Lang::Fr) => "Défaut intégré",
            (Self::GatePoliciesColTarget, Lang::En) => "Target",
            (Self::GatePoliciesColTarget, Lang::Fr) => "Cible",
            (Self::GatePoliciesColThreshold, Lang::En) => "Threshold",
            (Self::GatePoliciesColThreshold, Lang::Fr) => "Seuil",
            (Self::GatePoliciesColExploited, Lang::En) => "Exploited",
            (Self::GatePoliciesColExploited, Lang::Fr) => "Exploité",
            (Self::GatePoliciesColFixable, Lang::En) => "Fixable only",
            (Self::GatePoliciesColFixable, Lang::Fr) => "Corrigeables seulement",
            (Self::GatePoliciesColTriaged, Lang::En) => "Triaged",
            (Self::GatePoliciesColTriaged, Lang::Fr) => "Triés",
            (Self::GatePoliciesColModel, Lang::En) => "Model review",
            (Self::GatePoliciesColModel, Lang::Fr) => "Revue du modèle",
            (Self::GatePoliciesColPlugins, Lang::En) => "Plugins",
            (Self::GatePoliciesColPlugins, Lang::Fr) => "Plugins",
            (Self::GatePoliciesColUnexamined, Lang::En) => "Unexamined",
            (Self::GatePoliciesColUnexamined, Lang::Fr) => "Non examinées",
            (Self::GatePoliciesCounted, Lang::En) => "counted",
            (Self::GatePoliciesCounted, Lang::Fr) => "compté",
            (Self::GatePoliciesNotCounted, Lang::En) => "not counted",
            (Self::GatePoliciesNotCounted, Lang::Fr) => "non compté",
            (Self::GatePoliciesFailsShort, Lang::En) => "fails",
            (Self::GatePoliciesFailsShort, Lang::Fr) => "échec",
            (Self::GatePoliciesIgnored, Lang::En) => "ignored",
            (Self::GatePoliciesIgnored, Lang::Fr) => "ignoré",
            (Self::GatePoliciesVersionLabel, Lang::En) => "version {{n}}",
            (Self::GatePoliciesVersionLabel, Lang::Fr) => "version {{n}}",
            (Self::GatePoliciesSetBy, Lang::En) => "Set by {{who}} on {{when}}",
            (Self::GatePoliciesSetBy, Lang::Fr) => "Posée par {{who}} le {{when}}",
            (Self::GatePoliciesErrorLoad, Lang::En) => "Could not load the gate policies.",
            (Self::GatePoliciesErrorLoad, Lang::Fr) => {
                "Impossible de charger les politiques de barrière."
            }
            (Self::GatePoliciesSeverityRulesNone, Lang::En) => {
                "No severity rule — actively exploited only"
            }
            (Self::GatePoliciesSeverityRulesNone, Lang::Fr) => {
                "Aucune règle de gravité — activement exploités seulement"
            }
            (Self::GatePoliciesSeverityRulesCritical, Lang::En) => "Critical and above",
            (Self::GatePoliciesSeverityRulesCritical, Lang::Fr) => "Critique et au-dessus",
            (Self::GatePoliciesSeverityRulesHigh, Lang::En) => "High and above",
            (Self::GatePoliciesSeverityRulesHigh, Lang::Fr) => "Élevée et au-dessus",
            (Self::GatePoliciesSeverityRulesMedium, Lang::En) => "Medium and above",
            (Self::GatePoliciesSeverityRulesMedium, Lang::Fr) => "Moyenne et au-dessus",
            (Self::GatePoliciesSeverityRulesLow, Lang::En) => "Low and above",
            (Self::GatePoliciesSeverityRulesLow, Lang::Fr) => "Faible et au-dessus",
            (Self::AgentsErrorName, Lang::En) => "Name is required.",
            (Self::AgentsErrorName, Lang::Fr) => "Le nom est obligatoire.",
            (Self::AgentsModalTitle, Lang::En) => "Declare an agent",
            (Self::AgentsModalTitle, Lang::Fr) => "Déclarer un agent",
            (Self::MenuAgents, Lang::En) => "Agents",
            (Self::MenuAgents, Lang::Fr) => "Agents",
            (Self::AgentsAgentsTitle, Lang::En) => "Registered Execution Agents",
            (Self::AgentsAgentsTitle, Lang::Fr) => "Agents d'analyse enregistrés",
            (Self::AgentsDeclareBtn, Lang::En) => "Declare an agent",
            (Self::AgentsDeclareBtn, Lang::Fr) => "Déclarer un agent",
            (Self::AgentsNameLabel, Lang::En) => "Name",
            (Self::AgentsNameLabel, Lang::Fr) => "Nom",
            (Self::AgentsNamePlaceholder, Lang::En) => "worker-eu-west-1",
            (Self::AgentsNamePlaceholder, Lang::Fr) => "worker-eu-west-1",
            (Self::AgentsDescLabel, Lang::En) => "Description",
            (Self::AgentsDescLabel, Lang::Fr) => "Description",
            (Self::AgentsLabelsLabel, Lang::En) => "Labels",
            (Self::AgentsLabelsLabel, Lang::Fr) => "Labels",
            (Self::AgentsLabelsHint, Lang::En) => {
                "Comma-separated. A target naming a label will be dispatched only to an agent that carries it."
            }
            (Self::AgentsLabelsHint, Lang::Fr) => {
                "Séparés par des virgules. Une cible avec un label sera dispatchée uniquement vers un agent disposant de ce label."
            }
            (Self::AgentsConcurrentLabel, Lang::En) => "Concurrent scans",
            (Self::AgentsConcurrentLabel, Lang::Fr) => "Analyses simultanées",
            (Self::AgentsCredentials, Lang::En) => "Credentials",
            (Self::AgentsCredentials, Lang::Fr) => "Identifiants",
            (Self::AgentsCredentialsModesLocal, Lang::En) => "Local keys",
            (Self::AgentsCredentialsModesLocal, Lang::Fr) => "Clés locales",
            (Self::AgentsCredentialsModesDelegated, Lang::En) => "Delegated keys",
            (Self::AgentsCredentialsModesDelegated, Lang::Fr) => "Clés déléguées",
            (Self::AgentsNoAgents, Lang::En) => "No agent registered.",
            (Self::AgentsNoAgents, Lang::Fr) => "Aucun agent enregistré.",
            (Self::AgentsDisabledBadge, Lang::En) => "Disabled",
            (Self::AgentsDisabledBadge, Lang::Fr) => "Désactivé",
            (Self::AgentsSilentBadge, Lang::En) => "Silent",
            (Self::AgentsSilentBadge, Lang::Fr) => "Inactif",
            (Self::AgentsNeverAnnounced, Lang::En) => "Never announced",
            (Self::AgentsNeverAnnounced, Lang::Fr) => "Jamais annoncé",
            (Self::AgentsSeenAt, Lang::En) => "Seen {{at}}",
            (Self::AgentsSeenAt, Lang::Fr) => "Vu le {{at}}",
            (Self::AgentsSealingSealed, Lang::En) => "Sealed end to end",
            (Self::AgentsSealingSealed, Lang::Fr) => "Scellé de bout en bout",
            (Self::AgentsSealingWithheld, Lang::En) => {
                "No verified sealing key: credentials withheld"
            }
            (Self::AgentsSealingWithheld, Lang::Fr) => {
                "Aucune clé de scellement vérifiée : identifiants retenus"
            }
            (Self::AgentsSigningAttested, Lang::En) => "Results attested",
            (Self::AgentsSigningAttested, Lang::Fr) => "Résultats attestés",
            (Self::AgentsSigningUnsigned, Lang::En) => "Results unsigned",
            (Self::AgentsSigningUnsigned, Lang::Fr) => "Résultats non signés",
            (Self::AgentsTokenModalTitle, Lang::En) => "Agent Credentials",
            (Self::AgentsTokenModalTitle, Lang::Fr) => "Identifiants de l'agent",
            (Self::AgentsTokenModalDesc, Lang::En) => {
                "Provide this bootstrap token to the remote agent daemon. It will not be shown again."
            }
            (Self::AgentsTokenModalDesc, Lang::Fr) => {
                "Transmettez ce jeton d'initialisation au démon distant. Il ne sera plus réaffiché."
            }
            (Self::AgentsSigningKeyTitle, Lang::En) => "Result-signing key",
            (Self::AgentsSigningKeyTitle, Lang::Fr) => "Clé de signature des résultats",
            (Self::AgentsSigningKeyNoticeBefore, Lang::En) => {
                "Put this in the agent's configuration as"
            }
            (Self::AgentsSigningKeyNoticeBefore, Lang::Fr) => {
                "Placez-la dans la configuration de l'agent sous"
            }
            (Self::AgentsSigningKeyNoticeAfter, Lang::En) => {
                ", then restart it. It is shown once and is not stored here. Until the agent has it, its results are refused."
            }
            (Self::AgentsSigningKeyNoticeAfter, Lang::Fr) => {
                ", puis redémarrez-le. Elle n'est affichée qu'une fois et n'est pas conservée ici. Tant que l'agent ne l'a pas, ses résultats sont refusés."
            }
            (Self::AgentsAriaDisable, Lang::En) => "Disable {{name}}",
            (Self::AgentsAriaDisable, Lang::Fr) => "Désactiver {{name}}",
            (Self::AgentsAriaReenable, Lang::En) => "Re-enable {{name}}",
            (Self::AgentsAriaReenable, Lang::Fr) => "Réactiver {{name}}",
            (Self::AgentsAriaDelete, Lang::En) => "Delete {{name}}",
            (Self::AgentsAriaDelete, Lang::Fr) => "Supprimer {{name}}",
            (Self::AgentsAriaRequireSignatures, Lang::En) => "Require signed results from {{name}}",
            (Self::AgentsAriaRequireSignatures, Lang::Fr) => {
                "Exiger des résultats signés de {{name}}"
            }
            (Self::AgentsAriaStopRequiringSignatures, Lang::En) => {
                "Stop requiring signed results from {{name}}"
            }
            (Self::AgentsAriaStopRequiringSignatures, Lang::Fr) => {
                "Ne plus exiger de résultats signés de {{name}}"
            }
            (Self::AgentsAriaResetSealing, Lang::En) => "Forget the sealing key of {{name}}",
            (Self::AgentsAriaResetSealing, Lang::Fr) => "Oublier la clé de scellement de {{name}}",
            (Self::AgentsDeleteConfirm, Lang::En) => "Are you sure you want to delete this agent?",
            (Self::AgentsDeleteConfirm, Lang::Fr) => {
                "Êtes-vous sûr de vouloir supprimer cet agent ?"
            }
            (Self::AgentsErrorLoad, Lang::En) => "Could not load the agent list.",
            (Self::AgentsErrorLoad, Lang::Fr) => "Impossible de charger la liste des agents.",
            (Self::AgentsErrorOperation, Lang::En) => "The operation failed.",
            (Self::AgentsErrorOperation, Lang::Fr) => "L'opération a échoué.",
            (Self::AgentsErrorDeclare, Lang::En) => "Could not declare the agent.",
            (Self::AgentsErrorDeclare, Lang::Fr) => "Impossible de déclarer l'agent.",
            (Self::AgentsErrorSigningKey, Lang::En) => "Could not change the result-signing key.",
            (Self::AgentsErrorSigningKey, Lang::Fr) => {
                "Impossible de modifier la clé de signature des résultats."
            }
            (Self::AgentsErrorDelete, Lang::En) => "Could not delete the agent.",
            (Self::AgentsErrorDelete, Lang::Fr) => "Impossible de supprimer l'agent.",
            (Self::AgentsMachine, Lang::En) => "Machine",
            (Self::AgentsMachine, Lang::Fr) => "Machine",
            (Self::AgentsState, Lang::En) => "State",
            (Self::AgentsState, Lang::Fr) => "État",
            (Self::AgentsLabels, Lang::En) => "Labels",
            (Self::AgentsLabels, Lang::Fr) => "Labels",
            (Self::AgentsRunningOfMax, Lang::En) => "{{running}} running, {{max}} allowed at once",
            (Self::AgentsRunningOfMax, Lang::Fr) => {
                "{{running}} en cours, {{max}} autorisées en parallèle"
            }
            (Self::AgentsStatusIdle, Lang::En) => "Idle",
            (Self::AgentsStatusIdle, Lang::Fr) => "Disponible",
            (Self::AgentsStatusBusy, Lang::En) => "Scanning",
            (Self::AgentsStatusBusy, Lang::Fr) => "En cours d'analyse",
        }
    }
}

/// `{{name}}` replaced by its value, as the Angular pipe did.
#[must_use]
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    values
        .iter()
        .fold(template.to_owned(), |text, (name, value)| {
            text.replace(&format!("{{{{{name}}}}}"), value)
        })
}

/// A problem in the reader's language: the French sentence of its `code`, or the server's
/// English `detail` — which the English catalogue is (`{{detail}}`) for every code.
#[must_use]
pub fn problem(lang: Lang, code: Option<&str>, detail: &str, extra: &[(&str, &str)]) -> String {
    let template = match (lang, code) {
        (Lang::Fr, Some(code)) => french_problem(code),
        _ => None,
    };
    let mut values = vec![("detail", detail)];
    values.extend_from_slice(extra);
    template.map_or_else(|| detail.to_owned(), |t| fill(t, &values))
}

fn french_problem(code: &str) -> Option<&'static str> {
    Some(match code {
        "integration-disabled" => {
            "L'intégration {{integration}} est désactivée sur cette installation. Un gouverneur de la plateforme la réactive dans Administration → Intégrations ; la même requête réussit alors."
        }
        "integration-in-use" => {
            "L'intégration {{integration}} est encore utilisée et n'a pas été désactivée : modifiez d'abord ce qui l'utilise — le serveur précise : {{detail}}"
        }
        "invalid-request" => "Requête refusée — le serveur précise : {{detail}}",
        "authentication-required" => {
            "Identification requise : aucun identifiant, ou un identifiant qui n'est pas valide. Reconnectez-vous, ou vérifiez la clé."
        }
        "forbidden" => "Votre compte n'a pas le droit de faire ceci.",
        "credential-not-accepted" => {
            "Cette route n'accepte pas une clé d'API ni un identifiant d'agent."
        }
        "password-change-required" => "Changez d'abord votre mot de passe.",
        "import-refused" => "Import refusé — le serveur précise : {{detail}}",
        "not-found" => "Introuvable — ou hors de ce que vous pouvez voir.",
        "no-such-route" => "Rien n'est servi à cette adresse.",
        "method-not-allowed" => "Cette route n'accepte pas cette méthode.",
        "not-acceptable" => "Cette route ne peut pas répondre dans le format demandé.",
        "unsupported-media-type" => "Cette route ne lit pas un corps dans ce format.",
        "conflict" => "L'état actuel refuse cette action — le serveur précise : {{detail}}",
        "already-queued" => "Une analyse de cette cible est déjà en file d'attente.",
        "not-attestable" => "Cette analyse n'a rien à attester — le serveur précise : {{detail}}",
        "solution-not-empty" => "Cette solution contient encore des projets.",
        "plugin-conflict" => {
            "L'état du plugin refuse cette action — le serveur précise : {{detail}}"
        }
        "precondition-failed" => {
            "Une condition préalable n'est pas remplie — le serveur précise : {{detail}}"
        }
        "encryption-key-missing" => {
            "La clé de chiffrement n'est pas configurée sur ce déploiement : un opérateur doit la définir."
        }
        "credential-withheld" => {
            "Un identifiant ne peut pas être transmis à l'agent — le serveur précise : {{detail}}"
        }
        "content-too-large" => {
            "Contenu trop volumineux pour cette route — le serveur précise : {{detail}}"
        }
        "unsafe-url" => {
            "Destination refusée par la politique des appels sortants — le serveur précise : {{detail}}"
        }
        "unprocessable" => "Requête impossible à traiter — le serveur précise : {{detail}}",
        "rate-limited" => "Trop de tentatives. Réessayez dans {{retryAfterSeconds}} secondes.",
        "account-throttled" => {
            "Ce compte reçoit trop de connexions échouées depuis d'autres endroits. Connectez-vous depuis un appareil habituel, avec votre code d'authentification, ou réessayez dans {{retryAfterSeconds}} secondes."
        }
        "unexpected-failure" => {
            "Échec inattendu. Référence à transmettre à votre administrateur : {{correlationId}}"
        }
        "unavailable" => "Service momentanément indisponible : réessayez dans quelques minutes.",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems_read_in_french_by_code_and_in_english_by_detail() {
        assert_eq!(
            problem(
                Lang::En,
                Some("password-change-required"),
                "A password change is required.",
                &[]
            ),
            "A password change is required."
        );
        assert_eq!(
            problem(Lang::Fr, Some("password-change-required"), "x", &[]),
            "Changez d'abord votre mot de passe."
        );
        assert_eq!(
            problem(Lang::Fr, Some("a-code-of-tomorrow"), "detail", &[]),
            "detail"
        );
        assert_eq!(
            fill("{{a}} and {{b}}", &[("a", "1"), ("b", "2")]),
            "1 and 2"
        );
    }
}
