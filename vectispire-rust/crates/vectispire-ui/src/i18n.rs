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
    /// `menu.issues`
    MenuIssues,
    /// `history.scans`
    HistoryScans,
    /// `issues.title`
    IssuesTitle,
    /// `issues.subtitle`
    IssuesSubtitle,
    /// `issues.filter_state`
    IssuesFilterState,
    /// `issues.filter_severity`
    IssuesFilterSeverity,
    /// `issues.filter_type`
    IssuesFilterType,
    /// `issues.col_type`
    IssuesColType,
    /// `issues.col_triage`
    IssuesColTriage,
    /// `issues.col_issue`
    IssuesColIssue,
    /// `issues.col_target`
    IssuesColTarget,
    /// `issues.component`
    IssuesComponent,
    /// `issues.col_history`
    IssuesColHistory,
    /// `issues.col_deadline`
    IssuesColDeadline,
    /// `issues.col_scan`
    IssuesColScan,
    /// `issues.col_when`
    IssuesColWhen,
    /// `issues.states.open`
    IssuesStatesOpen,
    /// `issues.states.resolved`
    IssuesStatesResolved,
    /// `issues.states.all`
    IssuesStatesAll,
    /// `issues.search_placeholder`
    IssuesSearchPlaceholder,
    /// `issues.search_label`
    IssuesSearchLabel,
    /// `issues.filter_kev_label`
    IssuesFilterKevLabel,
    /// `issues.filter_overdue`
    IssuesFilterOverdue,
    /// `issues.filter_unsettled`
    IssuesFilterUnsettled,
    /// `issues.filter_unsettled_hint`
    IssuesFilterUnsettledHint,
    /// `issues.filter_direct`
    IssuesFilterDirect,
    /// `issues.filter_direct_hint`
    IssuesFilterDirectHint,
    /// `issues.bulk_hint_decide`
    IssuesBulkHintDecide,
    /// `issues.bulk_hint_request`
    IssuesBulkHintRequest,
    /// `issues.reads_only`
    IssuesReadsOnly,
    /// `issues.aria_select`
    IssuesAriaSelect,
    /// `issues.aria_select_page`
    IssuesAriaSelectPage,
    /// `issues.this_issue`
    IssuesThisIssue,
    /// `issues.kind_image`
    IssuesKindImage,
    /// `issues.kind_repository`
    IssuesKindRepository,
    /// `issues.seen_times`
    IssuesSeenTimes,
    /// `issues.seen_once`
    IssuesSeenOnce,
    /// `issues.seen_many`
    IssuesSeenMany,
    /// `issues.triaged_by`
    IssuesTriagedBy,
    /// `issues.review_on`
    IssuesReviewOn,
    /// `issues.requested_status`
    IssuesRequestedStatus,
    /// `issues.empty_filtered`
    IssuesEmptyFiltered,
    /// `issues.triage_action`
    IssuesTriageAction,
    /// `issues.triage_request`
    IssuesTriageRequest,
    /// `issues.sla_late_today`
    IssuesSlaLateToday,
    /// `issues.sla_late_one`
    IssuesSlaLateOne,
    /// `issues.sla_late_many`
    IssuesSlaLateMany,
    /// `issues.sla_due_today`
    IssuesSlaDueToday,
    /// `issues.sla_due_one`
    IssuesSlaDueOne,
    /// `issues.sla_due_many`
    IssuesSlaDueMany,
    /// `severities.critical`
    SeveritiesCritical,
    /// `severities.high`
    SeveritiesHigh,
    /// `severities.medium`
    SeveritiesMedium,
    /// `severities.low`
    SeveritiesLow,
    /// `severities.negligible`
    SeveritiesNegligible,
    /// `severities.unknown`
    SeveritiesUnknown,
    /// `issues.types.vulnerability`
    IssuesTypesVulnerability,
    /// `issues.types.secret`
    IssuesTypesSecret,
    /// `issues.types.iac`
    IssuesTypesIac,
    /// `issues.types.license`
    IssuesTypesLicense,
    /// `issues.types.eol`
    IssuesTypesEol,
    /// `issues.types.sast`
    IssuesTypesSast,
    /// `issues.types.quality`
    IssuesTypesQuality,
    /// `issues.types.plugin`
    IssuesTypesPlugin,
    /// `issues.types.imported`
    IssuesTypesImported,
    /// `issues.types.ai_review`
    IssuesTypesAiReview,
    /// `issues.triage_status.under_review`
    IssuesTriageStatusUnderReview,
    /// `issues.triage_status.pending_approval`
    IssuesTriageStatusPendingApproval,
    /// `issues.triage_status.affected`
    IssuesTriageStatusAffected,
    /// `issues.triage_status.not_affected`
    IssuesTriageStatusNotAffected,
    /// `issues.triage_status.will_not_fix`
    IssuesTriageStatusWillNotFix,
    /// `issues.triage_status.fixed`
    IssuesTriageStatusFixed,
    /// `issues.vex.component_not_present`
    IssuesVexComponentNotPresent,
    /// `issues.vex.vulnerable_code_not_present`
    IssuesVexVulnerableCodeNotPresent,
    /// `issues.vex.vulnerable_code_not_in_execute_path`
    IssuesVexVulnerableCodeNotInExecutePath,
    /// `issues.vex.vulnerable_code_cannot_be_controlled_by_adversary`
    IssuesVexVulnerableCodeCannotBeControlledByAdversary,
    /// `issues.vex.inline_mitigations_already_exist`
    IssuesVexInlineMitigationsAlreadyExist,
    /// `issues.triage_dialog_title`
    IssuesTriageDialogTitle,
    /// `issues.triage_reason`
    IssuesTriageReason,
    /// `issues.choose`
    IssuesChoose,
    /// `issues.justification_hint`
    IssuesJustificationHint,
    /// `issues.comment`
    IssuesComment,
    /// `issues.triage_expires`
    IssuesTriageExpires,
    /// `issues.expires_hint`
    IssuesExpiresHint,
    /// `issues.will_not_fix_hint`
    IssuesWillNotFixHint,
    /// `issues.triage_header_bulk_one`
    IssuesTriageHeaderBulkOne,
    /// `issues.triage_header_bulk_other`
    IssuesTriageHeaderBulkOther,
    /// `issues.triage_header_single`
    IssuesTriageHeaderSingle,
    /// `issues.triage_refused`
    IssuesTriageRefused,
    /// `issues.bulk_triage_refused_one`
    IssuesBulkTriageRefusedOne,
    /// `issues.bulk_triage_refused_other`
    IssuesBulkTriageRefusedOther,
    /// `issues.bulk_triage_not_visible`
    IssuesBulkTriageNotVisible,
    /// `issues.triage_requested_hint`
    IssuesTriageRequestedHint,
    /// `common.cancel`
    CommonCancel,
    /// `common.save`
    CommonSave,
    /// `issues.back_to_issues`
    IssuesBackToIssues,
    /// `issues.what_it_is`
    IssuesWhatItIs,
    /// `issues.location`
    IssuesLocation,
    /// `issues.dependency`
    IssuesDependency,
    /// `issues.declared_direct`
    IssuesDeclaredDirect,
    /// `issues.transitive_dep`
    IssuesTransitiveDep,
    /// `issues.cvss`
    IssuesCvss,
    /// `issues.epss`
    IssuesEpss,
    /// `issues.cisa_kev_badge`
    IssuesCisaKevBadge,
    /// `issues.first_seen`
    IssuesFirstSeen,
    /// `issues.last_seen`
    IssuesLastSeen,
    /// `issues.fix_none_published`
    IssuesFixNonePublished,
    /// `issues.detail_load_failed`
    IssuesDetailLoadFailed,
    /// `issues.sightings_title`
    IssuesSightingsTitle,
    /// `issues.sightings_subtitle`
    IssuesSightingsSubtitle,
    /// `issues.sightings_empty`
    IssuesSightingsEmpty,
    /// `issues.ticket`
    IssuesTicket,
    /// `issues.ticket_none`
    IssuesTicketNone,
    /// `issues.provenance`
    IssuesProvenance,
    /// `issues.provenance_plugin`
    IssuesProvenancePlugin,
    /// `issues.provenance_imported`
    IssuesProvenanceImported,
    /// `history.branch`
    HistoryBranch,
    /// `history.version`
    HistoryVersion,
    /// `history.decisions`
    HistoryDecisions,
    /// `history.triage`
    HistoryTriage,
    /// `history.by`
    HistoryBy,
    /// `history.expired_auto`
    HistoryExpiredAuto,
    /// `history.reopened`
    HistoryReopened,
    /// `history.no_decision_recorded`
    HistoryNoDecisionRecorded,
    /// `history.unknown_version`
    HistoryUnknownVersion,
    /// `dashboard.recent_scans`
    DashboardRecentScans,
    /// `dashboard.no_scans_run`
    DashboardNoScansRun,
    /// `scans.scan_title`
    ScansScanTitle,
    /// `scans.issues`
    ScansIssues,
    /// `scans.new_issues`
    ScansNewIssues,
    /// `scans.resolved_issues`
    ScansResolvedIssues,
    /// `scans.state`
    ScansState,
    /// `scans.status_queued`
    ScansStatusQueued,
    /// `scans.status_running`
    ScansStatusRunning,
    /// `scans.status_completed`
    ScansStatusCompleted,
    /// `scans.status_failed`
    ScansStatusFailed,
    /// `scans.status_cancelled`
    ScansStatusCancelled,
    /// `scans.retry_at`
    ScansRetryAt,
    /// `scans.error_not_found`
    ScansErrorNotFound,
    /// `scans.error_load`
    ScansErrorLoad,
    /// `scans.findings_title`
    ScansFindingsTitle,
    /// `scans.findings_subtitle`
    ScansFindingsSubtitle,
    /// `scans.col_identifier`
    ScansColIdentifier,
    /// `scans.findings_truncated`
    ScansFindingsTruncated,
    /// `scans.fixed_in`
    ScansFixedIn,
    /// `scans.examined_title`
    ScansExaminedTitle,
    /// `scans.examined_explain`
    ScansExaminedExplain,
    /// `scans.examined_steps`
    ScansExaminedSteps,
    /// `scans.not_examined_steps`
    ScansNotExaminedSteps,
    /// `scans.examined_none`
    ScansExaminedNone,
    /// `scans.examined_unrecorded`
    ScansExaminedUnrecorded,
    /// `scans.plugins_title`
    ScansPluginsTitle,
    /// `scans.plugins_explain`
    ScansPluginsExplain,
    /// `scans.plugin_state.produced`
    ScansPluginStateProduced,
    /// `scans.plugin_state.not_applicable`
    ScansPluginStateNotApplicable,
    /// `scans.plugin_state.absent`
    ScansPluginStateAbsent,
    /// `scans.plugin_state.refused`
    ScansPluginStateRefused,
    /// `scans.plugin_findings_one`
    ScansPluginFindingsOne,
    /// `scans.plugin_findings_other`
    ScansPluginFindingsOther,
    /// `scans.plugin_not_applicable_detail`
    ScansPluginNotApplicableDetail,
    /// `scans.plugin_absent_no_reason`
    ScansPluginAbsentNoReason,
    /// `scans.plugin_refused_no_reason`
    ScansPluginRefusedNoReason,
    /// `scans.reported_by`
    ScansReportedBy,
    /// `scans.download_sbom`
    ScansDownloadSbom,
    /// `quality.no_finding`
    QualityNoFinding,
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
            (Self::MenuIssues, Lang::En) => "Issues",
            (Self::MenuIssues, Lang::Fr) => "Vulnérabilités",
            (Self::HistoryScans, Lang::En) => "Scans",
            (Self::HistoryScans, Lang::Fr) => "Analyses",
            (Self::IssuesTitle, Lang::En) => "Vulnerability Issues",
            (Self::IssuesTitle, Lang::Fr) => "Vulnérabilités",
            (Self::IssuesSubtitle, Lang::En) => {
                "Continuous backlog triage and remediation tracking."
            }
            (Self::IssuesSubtitle, Lang::Fr) => {
                "Arbitrage continu du backlog et suivi de remédiation."
            }
            (Self::IssuesFilterState, Lang::En) => "State",
            (Self::IssuesFilterState, Lang::Fr) => "État",
            (Self::IssuesFilterSeverity, Lang::En) => "Severity",
            (Self::IssuesFilterSeverity, Lang::Fr) => "Gravité",
            (Self::IssuesFilterType, Lang::En) => "Finding Type",
            (Self::IssuesFilterType, Lang::Fr) => "Type de constat",
            (Self::IssuesColType, Lang::En) => "Type",
            (Self::IssuesColType, Lang::Fr) => "Type",
            (Self::IssuesColTriage, Lang::En) => "Triage",
            (Self::IssuesColTriage, Lang::Fr) => "Triage",
            (Self::IssuesColIssue, Lang::En) => "Issue",
            (Self::IssuesColIssue, Lang::Fr) => "Constat",
            (Self::IssuesColTarget, Lang::En) => "Target",
            (Self::IssuesColTarget, Lang::Fr) => "Cible",
            (Self::IssuesComponent, Lang::En) => "Component",
            (Self::IssuesComponent, Lang::Fr) => "Composant",
            (Self::IssuesColHistory, Lang::En) => "History",
            (Self::IssuesColHistory, Lang::Fr) => "Historique",
            (Self::IssuesColDeadline, Lang::En) => "Deadline",
            (Self::IssuesColDeadline, Lang::Fr) => "Échéance",
            (Self::IssuesColScan, Lang::En) => "Scan",
            (Self::IssuesColScan, Lang::Fr) => "Scan",
            (Self::IssuesColWhen, Lang::En) => "When",
            (Self::IssuesColWhen, Lang::Fr) => "Quand",
            (Self::IssuesStatesOpen, Lang::En) => "Open",
            (Self::IssuesStatesOpen, Lang::Fr) => "Ouvert",
            (Self::IssuesStatesResolved, Lang::En) => "Resolved",
            (Self::IssuesStatesResolved, Lang::Fr) => "Résolu",
            (Self::IssuesStatesAll, Lang::En) => "All",
            (Self::IssuesStatesAll, Lang::Fr) => "Tous",
            (Self::IssuesSearchPlaceholder, Lang::En) => "Identifier, package, file",
            (Self::IssuesSearchPlaceholder, Lang::Fr) => "Identifiant, paquet, fichier",
            (Self::IssuesSearchLabel, Lang::En) => "Search the issues",
            (Self::IssuesSearchLabel, Lang::Fr) => "Rechercher dans les vulnérabilités",
            (Self::IssuesFilterKevLabel, Lang::En) => "Actively exploited (KEV)",
            (Self::IssuesFilterKevLabel, Lang::Fr) => "Exploité activement (KEV)",
            (Self::IssuesFilterOverdue, Lang::En) => "Past its deadline",
            (Self::IssuesFilterOverdue, Lang::Fr) => "Échéance dépassée",
            (Self::IssuesFilterUnsettled, Lang::En) => "Hide settled triage",
            (Self::IssuesFilterUnsettled, Lang::Fr) => "Masquer le triage réglé",
            (Self::IssuesFilterUnsettledHint, Lang::En) => {
                "Leaves out what was argued not affected or marked fixed — what the dashboard counts."
            }
            (Self::IssuesFilterUnsettledHint, Lang::Fr) => {
                "Écarte ce qui a été jugé non affecté ou marqué corrigé — ce que compte le tableau de bord."
            }
            (Self::IssuesFilterDirect, Lang::En) => "Declared dependencies only",
            (Self::IssuesFilterDirect, Lang::Fr) => "Dépendances déclarées uniquement",
            (Self::IssuesFilterDirectHint, Lang::En) => {
                "Hides transitive ones — and, on a target with no dependency graph, everything: an issue whose nature is unknown is not a direct one."
            }
            (Self::IssuesFilterDirectHint, Lang::Fr) => {
                "Masque les transitives — et, sur une cible sans graphe de dépendances, tout : un constat dont la nature est inconnue n'est pas un constat direct."
            }
            (Self::IssuesBulkHintDecide, Lang::En) => {
                "One decision, written to every selected issue — or to none of them."
            }
            (Self::IssuesBulkHintDecide, Lang::Fr) => {
                "Une seule décision, inscrite sur chaque constat sélectionné — ou sur aucun."
            }
            (Self::IssuesBulkHintRequest, Lang::En) => {
                "Your decision goes for approval: a security champion or a CISO will validate it."
            }
            (Self::IssuesBulkHintRequest, Lang::Fr) => {
                "Votre décision part en approbation : un référent sécurité ou un CISO la validera."
            }
            (Self::IssuesReadsOnly, Lang::En) => {
                "This account observes and does not decide — triage belongs to the teams that own the targets."
            }
            (Self::IssuesReadsOnly, Lang::Fr) => {
                "Ce compte constate et ne décide pas — le triage appartient aux équipes qui portent les cibles."
            }
            (Self::IssuesAriaSelect, Lang::En) => "Select {{name}}",
            (Self::IssuesAriaSelect, Lang::Fr) => "Sélectionner {{name}}",
            (Self::IssuesAriaSelectPage, Lang::En) => "Select every issue on this page",
            (Self::IssuesAriaSelectPage, Lang::Fr) => {
                "Sélectionner tous les constats de cette page"
            }
            (Self::IssuesThisIssue, Lang::En) => "this issue",
            (Self::IssuesThisIssue, Lang::Fr) => "ce constat",
            (Self::IssuesKindImage, Lang::En) => "image",
            (Self::IssuesKindImage, Lang::Fr) => "image",
            (Self::IssuesKindRepository, Lang::En) => "repository",
            (Self::IssuesKindRepository, Lang::Fr) => "dépôt",
            (Self::IssuesSeenTimes, Lang::En) => "seen {{count}}×",
            (Self::IssuesSeenTimes, Lang::Fr) => "vu {{count}}×",
            (Self::IssuesSeenOnce, Lang::En) => "seen once",
            (Self::IssuesSeenOnce, Lang::Fr) => "vu une fois",
            (Self::IssuesSeenMany, Lang::En) => "seen {{count}} times",
            (Self::IssuesSeenMany, Lang::Fr) => "vu {{count}} fois",
            (Self::IssuesTriagedBy, Lang::En) => "by {{name}}",
            (Self::IssuesTriagedBy, Lang::Fr) => "par {{name}}",
            (Self::IssuesReviewOn, Lang::En) => "review {{date}}",
            (Self::IssuesReviewOn, Lang::Fr) => "réexamen le {{date}}",
            (Self::IssuesRequestedStatus, Lang::En) => "asks for: {{status}}",
            (Self::IssuesRequestedStatus, Lang::Fr) => "demande : {{status}}",
            (Self::IssuesEmptyFiltered, Lang::En) => "No issue matches these filters.",
            (Self::IssuesEmptyFiltered, Lang::Fr) => "Aucun constat ne correspond à ces filtres.",
            (Self::IssuesTriageAction, Lang::En) => "Triage",
            (Self::IssuesTriageAction, Lang::Fr) => "Trier",
            (Self::IssuesTriageRequest, Lang::En) => "Send for approval",
            (Self::IssuesTriageRequest, Lang::Fr) => "Envoyer pour approbation",
            (Self::IssuesSlaLateToday, Lang::En) => "late today",
            (Self::IssuesSlaLateToday, Lang::Fr) => "en retard aujourd’hui",
            (Self::IssuesSlaLateOne, Lang::En) => "{{count}} day late",
            (Self::IssuesSlaLateOne, Lang::Fr) => "{{count}} jour de retard",
            (Self::IssuesSlaLateMany, Lang::En) => "{{count}} days late",
            (Self::IssuesSlaLateMany, Lang::Fr) => "{{count}} jours de retard",
            (Self::IssuesSlaDueToday, Lang::En) => "due today",
            (Self::IssuesSlaDueToday, Lang::Fr) => "échéance aujourd’hui",
            (Self::IssuesSlaDueOne, Lang::En) => "due in {{count}} day",
            (Self::IssuesSlaDueOne, Lang::Fr) => "échéance dans {{count}} jour",
            (Self::IssuesSlaDueMany, Lang::En) => "due in {{count}} days",
            (Self::IssuesSlaDueMany, Lang::Fr) => "échéance dans {{count}} jours",
            (Self::SeveritiesCritical, Lang::En) => "Critical",
            (Self::SeveritiesCritical, Lang::Fr) => "Critique",
            (Self::SeveritiesHigh, Lang::En) => "High",
            (Self::SeveritiesHigh, Lang::Fr) => "Élevée",
            (Self::SeveritiesMedium, Lang::En) => "Medium",
            (Self::SeveritiesMedium, Lang::Fr) => "Moyenne",
            (Self::SeveritiesLow, Lang::En) => "Low",
            (Self::SeveritiesLow, Lang::Fr) => "Faible",
            (Self::SeveritiesNegligible, Lang::En) => "Negligible",
            (Self::SeveritiesNegligible, Lang::Fr) => "Négligeable",
            (Self::SeveritiesUnknown, Lang::En) => "Unknown",
            (Self::SeveritiesUnknown, Lang::Fr) => "Inconnue",
            (Self::IssuesTypesVulnerability, Lang::En) => "Vulnerability",
            (Self::IssuesTypesVulnerability, Lang::Fr) => "Vulnérabilité",
            (Self::IssuesTypesSecret, Lang::En) => "Exposed secret",
            (Self::IssuesTypesSecret, Lang::Fr) => "Secret exposé",
            (Self::IssuesTypesIac, Lang::En) => "Infrastructure configuration",
            (Self::IssuesTypesIac, Lang::Fr) => "Configuration d'infrastructure",
            (Self::IssuesTypesLicense, Lang::En) => "License",
            (Self::IssuesTypesLicense, Lang::Fr) => "Licence",
            (Self::IssuesTypesEol, Lang::En) => "End of life",
            (Self::IssuesTypesEol, Lang::Fr) => "Fin de support",
            (Self::IssuesTypesSast, Lang::En) => "Vulnerable code",
            (Self::IssuesTypesSast, Lang::Fr) => "Code vulnérable",
            (Self::IssuesTypesQuality, Lang::En) => "Code quality",
            (Self::IssuesTypesQuality, Lang::Fr) => "Qualité du code",
            (Self::IssuesTypesPlugin, Lang::En) => "Plugin (analysed by Vectispire)",
            (Self::IssuesTypesPlugin, Lang::Fr) => "Plugin (analysé par Vectispire)",
            (Self::IssuesTypesImported, Lang::En) => "Imported (declared by CI)",
            (Self::IssuesTypesImported, Lang::Fr) => "Importé (déclaré par la CI)",
            (Self::IssuesTypesAiReview, Lang::En) => "Model review",
            (Self::IssuesTypesAiReview, Lang::Fr) => "Revue du modèle",
            (Self::IssuesTriageStatusUnderReview, Lang::En) => "Under review",
            (Self::IssuesTriageStatusUnderReview, Lang::Fr) => "En cours d'examen",
            (Self::IssuesTriageStatusPendingApproval, Lang::En) => "Pending approval",
            (Self::IssuesTriageStatusPendingApproval, Lang::Fr) => "En attente d'approbation",
            (Self::IssuesTriageStatusAffected, Lang::En) => "Affected",
            (Self::IssuesTriageStatusAffected, Lang::Fr) => "Affecté",
            (Self::IssuesTriageStatusNotAffected, Lang::En) => "Not affected",
            (Self::IssuesTriageStatusNotAffected, Lang::Fr) => "Non affecté",
            (Self::IssuesTriageStatusWillNotFix, Lang::En) => "Will not fix — risk accepted",
            (Self::IssuesTriageStatusWillNotFix, Lang::Fr) => {
                "Ne sera pas corrigé — risque accepté"
            }
            (Self::IssuesTriageStatusFixed, Lang::En) => "Fixed",
            (Self::IssuesTriageStatusFixed, Lang::Fr) => "Corrigé",
            (Self::IssuesVexComponentNotPresent, Lang::En) => "Component not present",
            (Self::IssuesVexComponentNotPresent, Lang::Fr) => "Composant absent",
            (Self::IssuesVexVulnerableCodeNotPresent, Lang::En) => "Vulnerable code not present",
            (Self::IssuesVexVulnerableCodeNotPresent, Lang::Fr) => "Code vulnérable absent",
            (Self::IssuesVexVulnerableCodeNotInExecutePath, Lang::En) => {
                "Vulnerable code not in the execute path"
            }
            (Self::IssuesVexVulnerableCodeNotInExecutePath, Lang::Fr) => {
                "Code vulnérable hors du chemin d'exécution"
            }
            (Self::IssuesVexVulnerableCodeCannotBeControlledByAdversary, Lang::En) => {
                "Not controllable by an adversary"
            }
            (Self::IssuesVexVulnerableCodeCannotBeControlledByAdversary, Lang::Fr) => {
                "Non contrôlable par un adversaire"
            }
            (Self::IssuesVexInlineMitigationsAlreadyExist, Lang::En) => {
                "Inline mitigations already exist"
            }
            (Self::IssuesVexInlineMitigationsAlreadyExist, Lang::Fr) => {
                "Des mesures d'atténuation existent déjà"
            }
            (Self::IssuesTriageDialogTitle, Lang::En) => "Triage Vulnerability Issue",
            (Self::IssuesTriageDialogTitle, Lang::Fr) => "Arbitrage de la vulnérabilité",
            (Self::IssuesTriageReason, Lang::En) => "Justification Rationale",
            (Self::IssuesTriageReason, Lang::Fr) => "Justification de la décision",
            (Self::IssuesChoose, Lang::En) => "Choose",
            (Self::IssuesChoose, Lang::Fr) => "Choisir",
            (Self::IssuesJustificationHint, Lang::En) => {
                "Required by the VEX standard: without it the exported statement would carry no information."
            }
            (Self::IssuesJustificationHint, Lang::Fr) => {
                "Exigée par le standard VEX : sans elle, la déclaration exportée ne porterait aucune information."
            }
            (Self::IssuesComment, Lang::En) => "Comment",
            (Self::IssuesComment, Lang::Fr) => "Commentaire",
            (Self::IssuesTriageExpires, Lang::En) => "Review Expiry (Days)",
            (Self::IssuesTriageExpires, Lang::Fr) => "Échéance de réévaluation (jours)",
            (Self::IssuesExpiresHint, Lang::En) => {
                "A decision is a statement about a context, and contexts change. Leave empty to schedule no review."
            }
            (Self::IssuesExpiresHint, Lang::Fr) => {
                "Une décision porte sur un contexte, et les contextes changent. Laissez vide pour ne programmer aucun réexamen."
            }
            (Self::IssuesWillNotFixHint, Lang::En) => {
                "Accepting a risk needs a review date, from 1 to 3650 days. It carries no VEX justification, and exports as affected, not as fixed."
            }
            (Self::IssuesWillNotFixHint, Lang::Fr) => {
                "Accepter un risque demande une date de réexamen, de 1 à 3650 jours. Il ne porte aucune justification VEX, et s'exporte comme affecté, non comme corrigé."
            }
            (Self::IssuesTriageHeaderBulkOne, Lang::En) => "Triage {{count}} selected issue",
            (Self::IssuesTriageHeaderBulkOne, Lang::Fr) => "Trier {{count}} constat sélectionné",
            (Self::IssuesTriageHeaderBulkOther, Lang::En) => "Triage {{count}} selected issues",
            (Self::IssuesTriageHeaderBulkOther, Lang::Fr) => {
                "Trier {{count}} constats sélectionnés"
            }
            (Self::IssuesTriageHeaderSingle, Lang::En) => "Triage this issue",
            (Self::IssuesTriageHeaderSingle, Lang::Fr) => "Trier ce constat",
            (Self::IssuesTriageRefused, Lang::En) => "The triage was refused.",
            (Self::IssuesTriageRefused, Lang::Fr) => "Le tri a été refusé.",
            (Self::IssuesBulkTriageRefusedOne, Lang::En) => {
                "The selected issue was not triaged: the batch is refused as a whole."
            }
            (Self::IssuesBulkTriageRefusedOne, Lang::Fr) => {
                "Le constat sélectionné n’a pas été trié : le lot est refusé dans son ensemble."
            }
            (Self::IssuesBulkTriageRefusedOther, Lang::En) => {
                "None of the {{count}} selected issues were triaged: the batch is refused as a whole."
            }
            (Self::IssuesBulkTriageRefusedOther, Lang::Fr) => {
                "Aucun des {{count}} constats sélectionnés n’a été trié : le lot est refusé dans son ensemble."
            }
            (Self::IssuesBulkTriageNotVisible, Lang::En) => {
                "One of them is no longer visible to you — reload the list and select again."
            }
            (Self::IssuesBulkTriageNotVisible, Lang::Fr) => {
                "L’un d’eux n’est plus visible pour ce compte — rechargez la liste et sélectionnez à nouveau."
            }
            (Self::IssuesTriageRequestedHint, Lang::En) => {
                "This request asks for “{{status}}”. Grant it as asked, or turn it down — under review or affected — and record your own decision afterwards."
            }
            (Self::IssuesTriageRequestedHint, Lang::Fr) => {
                "Cette demande porte sur « {{status}} ». Accordez-la telle quelle, ou refusez-la — en cours d'examen ou affecté — puis enregistrez votre propre décision."
            }
            (Self::CommonCancel, Lang::En) => "Cancel",
            (Self::CommonCancel, Lang::Fr) => "Annuler",
            (Self::CommonSave, Lang::En) => "Save",
            (Self::CommonSave, Lang::Fr) => "Enregistrer",
            (Self::IssuesBackToIssues, Lang::En) => "← Issues",
            (Self::IssuesBackToIssues, Lang::Fr) => "← Vulnérabilités",
            (Self::IssuesWhatItIs, Lang::En) => "What it is",
            (Self::IssuesWhatItIs, Lang::Fr) => "Description du constat",
            (Self::IssuesLocation, Lang::En) => "Location",
            (Self::IssuesLocation, Lang::Fr) => "Emplacement",
            (Self::IssuesDependency, Lang::En) => "Dependency",
            (Self::IssuesDependency, Lang::Fr) => "Dépendance",
            (Self::IssuesDeclaredDirect, Lang::En) => "declared by this project",
            (Self::IssuesDeclaredDirect, Lang::Fr) => "déclaré par ce projet (direct)",
            (Self::IssuesTransitiveDep, Lang::En) => "pulled in by something else",
            (Self::IssuesTransitiveDep, Lang::Fr) => "importé par une autre dépendance (transitif)",
            (Self::IssuesCvss, Lang::En) => "CVSS",
            (Self::IssuesCvss, Lang::Fr) => "Score CVSS",
            (Self::IssuesEpss, Lang::En) => "EPSS",
            (Self::IssuesEpss, Lang::Fr) => "Score EPSS",
            (Self::IssuesCisaKevBadge, Lang::En) => "Actively exploited (CISA KEV)",
            (Self::IssuesCisaKevBadge, Lang::Fr) => "Exploité activement (CISA KEV)",
            (Self::IssuesFirstSeen, Lang::En) => "First Seen",
            (Self::IssuesFirstSeen, Lang::Fr) => "Première détection",
            (Self::IssuesLastSeen, Lang::En) => "Last Seen",
            (Self::IssuesLastSeen, Lang::Fr) => "Dernière détection",
            (Self::IssuesFixNonePublished, Lang::En) => "none published",
            (Self::IssuesFixNonePublished, Lang::Fr) => "aucun correctif publié",
            (Self::IssuesDetailLoadFailed, Lang::En) => "This issue could not be loaded.",
            (Self::IssuesDetailLoadFailed, Lang::Fr) => "Ce constat n’a pas pu être chargé.",
            (Self::IssuesSightingsTitle, Lang::En) => "Seen by",
            (Self::IssuesSightingsTitle, Lang::Fr) => "Vu par",
            (Self::IssuesSightingsSubtitle, Lang::En) => {
                "— which scan, on which version of the project"
            }
            (Self::IssuesSightingsSubtitle, Lang::Fr) => {
                "— quel scan, sur quelle version du projet"
            }
            (Self::IssuesSightingsEmpty, Lang::En) => "No sighting recorded.",
            (Self::IssuesSightingsEmpty, Lang::Fr) => "Aucune détection enregistrée.",
            (Self::IssuesTicket, Lang::En) => "Ticket",
            (Self::IssuesTicket, Lang::Fr) => "Ticket",
            (Self::IssuesTicketNone, Lang::En) => "No ticket attached.",
            (Self::IssuesTicketNone, Lang::Fr) => "Aucun ticket rattaché.",
            (Self::IssuesProvenance, Lang::En) => "Provenance",
            (Self::IssuesProvenance, Lang::Fr) => "Provenance",
            (Self::IssuesProvenancePlugin, Lang::En) => {
                "Analysed by Vectispire: a plugin registered by the platform governor ran on a tree Vectispire cloned, under the scanners' confinement."
            }
            (Self::IssuesProvenancePlugin, Lang::Fr) => {
                "Analysé par Vectispire : un plugin enregistré par le gouverneur de la plateforme s'est exécuté sur un arbre cloné par Vectispire, sous le confinement des scanners."
            }
            (Self::IssuesProvenanceImported, Lang::En) => {
                "Declared by a CI: a SARIF report sent by a declared internal source with its integration key. Vectispire did not run this tool; the import, with the document's SHA-256, is in the repository's SARIF import history."
            }
            (Self::IssuesProvenanceImported, Lang::Fr) => {
                "Déclaré par une CI : un rapport SARIF envoyé par une source interne déclarée avec sa clé d'intégration. Vectispire n'a pas exécuté cet outil ; l'import, avec l'empreinte SHA-256 du document, figure dans l'historique des imports SARIF du dépôt."
            }
            (Self::HistoryBranch, Lang::En) => "Branch",
            (Self::HistoryBranch, Lang::Fr) => "Branche",
            (Self::HistoryVersion, Lang::En) => "Version",
            (Self::HistoryVersion, Lang::Fr) => "Version",
            (Self::HistoryDecisions, Lang::En) => "Decisions",
            (Self::HistoryDecisions, Lang::Fr) => "Décisions",
            (Self::HistoryTriage, Lang::En) => "Triage",
            (Self::HistoryTriage, Lang::Fr) => "Arbitrage",
            (Self::HistoryBy, Lang::En) => "by",
            (Self::HistoryBy, Lang::Fr) => "par",
            (Self::HistoryExpiredAuto, Lang::En) => "expired automatically",
            (Self::HistoryExpiredAuto, Lang::Fr) => "expiré automatiquement",
            (Self::HistoryReopened, Lang::En) => "reopened — found again by a scan or an import",
            (Self::HistoryReopened, Lang::Fr) => "rouvert — retrouvé par une analyse ou un import",
            (Self::HistoryNoDecisionRecorded, Lang::En) => "no decision recorded",
            (Self::HistoryNoDecisionRecorded, Lang::Fr) => "aucune décision enregistrée",
            (Self::HistoryUnknownVersion, Lang::En) => "unknown",
            (Self::HistoryUnknownVersion, Lang::Fr) => "inconnue",
            (Self::DashboardRecentScans, Lang::En) => "Recent scans",
            (Self::DashboardRecentScans, Lang::Fr) => "Dernières analyses",
            (Self::DashboardNoScansRun, Lang::En) => "No scan has been run yet.",
            (Self::DashboardNoScansRun, Lang::Fr) => "Aucune analyse exécutée pour le moment.",
            (Self::ScansScanTitle, Lang::En) => "Scan",
            (Self::ScansScanTitle, Lang::Fr) => "Analyse",
            (Self::ScansIssues, Lang::En) => "Issues",
            (Self::ScansIssues, Lang::Fr) => "Issues",
            (Self::ScansNewIssues, Lang::En) => "New issues",
            (Self::ScansNewIssues, Lang::Fr) => "Nouvelles issues",
            (Self::ScansResolvedIssues, Lang::En) => "Resolved issues",
            (Self::ScansResolvedIssues, Lang::Fr) => "Issues résolues",
            (Self::ScansState, Lang::En) => "State",
            (Self::ScansState, Lang::Fr) => "État",
            (Self::ScansStatusQueued, Lang::En) => "Queued",
            (Self::ScansStatusQueued, Lang::Fr) => "En attente",
            (Self::ScansStatusRunning, Lang::En) => "Scanning",
            (Self::ScansStatusRunning, Lang::Fr) => "En cours d'analyse",
            (Self::ScansStatusCompleted, Lang::En) => "Completed",
            (Self::ScansStatusCompleted, Lang::Fr) => "Terminé",
            (Self::ScansStatusFailed, Lang::En) => "Failed",
            (Self::ScansStatusFailed, Lang::Fr) => "Échoué",
            (Self::ScansStatusCancelled, Lang::En) => "Cancelled",
            (Self::ScansStatusCancelled, Lang::Fr) => "Annulé",
            (Self::ScansRetryAt, Lang::En) => {
                "Its last attempt could not run: the next may start at {{time}}."
            }
            (Self::ScansRetryAt, Lang::Fr) => {
                "Sa dernière tentative n'a pas pu s'exécuter : la suivante peut démarrer à {{time}}."
            }
            (Self::ScansErrorNotFound, Lang::En) => "This scan does not exist.",
            (Self::ScansErrorNotFound, Lang::Fr) => "Cette analyse n'existe pas.",
            (Self::ScansErrorLoad, Lang::En) => "Could not load this scan.",
            (Self::ScansErrorLoad, Lang::Fr) => "Impossible de charger cette analyse.",
            (Self::ScansFindingsTitle, Lang::En) => "Occurrences in this scan",
            (Self::ScansFindingsTitle, Lang::Fr) => "Occurrences dans ce scan",
            (Self::ScansFindingsSubtitle, Lang::En) => {
                "— one row per place a tool reported, so an issue found in several places has several rows; what this scan observed, not the target's backlog"
            }
            (Self::ScansFindingsSubtitle, Lang::Fr) => {
                "— une ligne par endroit signalé par un outil, si bien qu'une issue trouvée à plusieurs endroits a plusieurs lignes ; ce que ce scan a observé, et non le backlog de la cible"
            }
            (Self::ScansColIdentifier, Lang::En) => "Identifier",
            (Self::ScansColIdentifier, Lang::Fr) => "Identifiant",
            (Self::ScansFindingsTruncated, Lang::En) => {
                "{{total}} occurrences in total; the first {{shown}} are shown."
            }
            (Self::ScansFindingsTruncated, Lang::Fr) => {
                "{{total}} occurrences au total ; les {{shown}} premières sont affichées."
            }
            (Self::ScansFixedIn, Lang::En) => "fixed in {{versions}}",
            (Self::ScansFixedIn, Lang::Fr) => "corrigé en {{versions}}",
            (Self::ScansExaminedTitle, Lang::En) => "What this scan examined",
            (Self::ScansExaminedTitle, Lang::Fr) => "Ce que ce scan a examiné",
            (Self::ScansExaminedExplain, Lang::En) => {
                "A step that produced examined the tree: a type with no finding here was looked for and not found, and its open issues on this target were resolved. A step that did not produce did not look — it failed, or this scan did not run it — and its issues were left as they were. Plugins are listed below, in their own three states."
            }
            (Self::ScansExaminedExplain, Lang::Fr) => {
                "Une étape qui a produit a examiné l'arbre : un type sans constat ici a été recherché et non trouvé, et ses issues ouvertes sur cette cible ont été résolues. Une étape qui n'a pas produit n'a pas regardé — elle a échoué, ou ce scan ne l'a pas lancée — et ses issues sont restées en l'état. Les plugins sont listés plus bas, dans leurs trois états."
            }
            (Self::ScansExaminedSteps, Lang::En) => "Examined",
            (Self::ScansExaminedSteps, Lang::Fr) => "Examiné",
            (Self::ScansNotExaminedSteps, Lang::En) => "Not examined",
            (Self::ScansNotExaminedSteps, Lang::Fr) => "Non examiné",
            (Self::ScansExaminedNone, Lang::En) => "No step examined the tree in this scan.",
            (Self::ScansExaminedNone, Lang::Fr) => "Aucune étape n'a examiné l'arbre dans ce scan.",
            (Self::ScansExaminedUnrecorded, Lang::En) => {
                "Not recorded: this scan predates the version that records which steps examined the tree. The next scan of this target records it."
            }
            (Self::ScansExaminedUnrecorded, Lang::Fr) => {
                "Non enregistré : ce scan est antérieur à la version qui enregistre les étapes ayant examiné l'arbre. Le prochain scan de cette cible l'enregistrera."
            }
            (Self::ScansPluginsTitle, Lang::En) => "Plugins",
            (Self::ScansPluginsTitle, Lang::Fr) => "Plugins",
            (Self::ScansPluginsExplain, Lang::En) => {
                "Not applicable is not a failure: none of the plugin's languages is in this tree, it was not started, and its issues are left as they were. Absent is a failure: the plugin should have run and gave no usable report; its issues are left as they were and the scan lists the failure. Refused is a failure too: the executor would not start the plugin — its image is not signed and no waiver covers it, or the signer it declares did not verify it."
            }
            (Self::ScansPluginsExplain, Lang::Fr) => {
                "Non applicable n'est pas un échec : aucun des langages du plugin n'est présent dans cet arbre, il n'a pas été lancé, et ses issues restent en l'état. Absent est un échec : le plugin aurait dû s'exécuter et n'a rendu aucun rapport exploitable ; ses issues restent en l'état et le scan signale l'échec. Refusé est aussi un échec : l’exécuteur n’a pas démarré le plugin — son image n’est pas signée et aucune dérogation ne le couvre, ou le signataire déclaré ne l’a pas vérifiée."
            }
            (Self::ScansPluginStateProduced, Lang::En) => "Produced",
            (Self::ScansPluginStateProduced, Lang::Fr) => "Produit",
            (Self::ScansPluginStateNotApplicable, Lang::En) => "Not applicable",
            (Self::ScansPluginStateNotApplicable, Lang::Fr) => "Non applicable",
            (Self::ScansPluginStateAbsent, Lang::En) => "Absent — failed",
            (Self::ScansPluginStateAbsent, Lang::Fr) => "Absent — échec",
            (Self::ScansPluginStateRefused, Lang::En) => "Refused",
            (Self::ScansPluginStateRefused, Lang::Fr) => "Refusé",
            (Self::ScansPluginFindingsOne, Lang::En) => "{{count}} finding in its report",
            (Self::ScansPluginFindingsOne, Lang::Fr) => "{{count}} constat dans son rapport",
            (Self::ScansPluginFindingsOther, Lang::En) => "{{count}} findings in its report",
            (Self::ScansPluginFindingsOther, Lang::Fr) => "{{count}} constats dans son rapport",
            (Self::ScansPluginNotApplicableDetail, Lang::En) => {
                "looked for {{languages}}, none present"
            }
            (Self::ScansPluginNotApplicableDetail, Lang::Fr) => {
                "cherchait {{languages}}, aucun présent"
            }
            (Self::ScansPluginAbsentNoReason, Lang::En) => "no usable report, no reason recorded",
            (Self::ScansPluginAbsentNoReason, Lang::Fr) => {
                "aucun rapport exploitable, aucune raison enregistrée"
            }
            (Self::ScansPluginRefusedNoReason, Lang::En) => "not started, no reason recorded",
            (Self::ScansPluginRefusedNoReason, Lang::Fr) => {
                "non démarré, aucune raison enregistrée"
            }
            (Self::ScansReportedBy, Lang::En) => "reported by {{tool}}",
            (Self::ScansReportedBy, Lang::Fr) => "signalé par {{tool}}",
            (Self::ScansDownloadSbom, Lang::En) => "Download SBOM",
            (Self::ScansDownloadSbom, Lang::Fr) => "Télécharger le SBOM",
            (Self::QualityNoFinding, Lang::En) => "No finding.",
            (Self::QualityNoFinding, Lang::Fr) => "Aucun constat.",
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
        "issue-changed-meanwhile" => {
            "Le constat a changé pendant l'enregistrement de cette décision — une analyse ou une autre personne l'a modifié avant. Rien n'a été enregistré : rechargez le constat et reprenez la décision."
        }
        "triage-approval-differs" => {
            "Cette demande ne peut être accordée que telle qu'elle a été demandée. Accordez-la, ou refusez-la (en cours d'examen ou affecté) puis enregistrez votre propre décision. Le serveur précise : {{detail}}"
        }
        "approver-not-independent" => {
            "Vous ne pouvez pas approuver cette demande : son auteur a administré votre compte récemment (création, réinitialisation du mot de passe ou changement de rôle). Une autre personne doit l'approuver. Le serveur précise : {{detail}}"
        }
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
