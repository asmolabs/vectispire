//! Every string of the interface, in English and in French — taken from the Angular interface's
//! `public/i18n/{en,fr}.json`, so the words a user knows do not change with the framework.
//!
//! **A key is an enum variant, and both languages are arms of one `match`**: a string added in
//! English and forgotten in French does not compile. Angular checked this with a spec over two
//! JSON files; here it is the type checker's.

pub mod access;
pub mod checklists;
pub mod configuration;
pub mod exploration;
pub mod integrations;
pub mod owasp;
pub mod posture;
pub mod setting_words;
pub mod shell;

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
    /// `menu.compliance`
    MenuCompliance,
    /// `menu.soa`
    MenuSoa,
    /// `compliance.title`
    ComplianceTitle,
    /// `compliance.subtitle`
    ComplianceSubtitle,
    /// `compliance.scope`
    ComplianceScope,
    /// `compliance.global_view`
    ComplianceGlobalView,
    /// `compliance.error_load`
    ComplianceErrorLoad,
    /// `compliance.controls_breakdown`
    ComplianceControlsBreakdown,
    /// `compliance.matrix_by_target`
    ComplianceMatrixByTarget,
    /// `compliance.matrix_by_target_help`
    ComplianceMatrixByTargetHelp,
    /// `compliance.mttr_overall`
    ComplianceMttrOverall,
    /// `compliance.mttr_days`
    ComplianceMttrDays,
    /// `compliance.not_available`
    ComplianceNotAvailable,
    /// `compliance.mttr_resolved_other`
    ComplianceMttrResolved,
    /// `compliance.overdue_findings`
    ComplianceOverdueFindings,
    /// `compliance.gate_pass_rate`
    ComplianceGatePassRate,
    /// `compliance.gate_pass_targets`
    ComplianceGatePassTargets,
    /// `compliance.coverage_freshness`
    ComplianceCoverageFreshness,
    /// `compliance.coverage_freshness_help`
    ComplianceCoverageFreshnessHelp,
    /// `compliance.open_issues`
    ComplianceOpenIssues,
    /// `compliance.target`
    ComplianceTarget,
    /// `compliance.gate`
    ComplianceGate,
    /// `compliance.global_score`
    ComplianceGlobalScore,
    /// `compliance.gate_passed`
    ComplianceGatePassed,
    /// `compliance.gate_failed`
    ComplianceGateFailed,
    /// `(new) compliance.gate_scanning`
    ComplianceGateScanning,
    /// `compliance.coverage_never_observed`
    ComplianceNeverObserved,
    /// `compliance.control_guidance`
    ComplianceControlGuidance,
    /// `(new) compliance.col_score`
    ComplianceColScore,
    /// `compliance.inspect`
    ComplianceInspect,
    /// `soa.title`
    SoaTitle,
    /// `soa.subtitle`
    SoaSubtitle,
    /// `soa.load_failed`
    SoaLoadFailed,
    /// `soa.column.control`
    SoaColumnControl,
    /// `soa.column.declared`
    SoaColumnDeclared,
    /// `soa.column.measured`
    SoaColumnMeasured,
    /// `soa.column.divergence`
    SoaColumnDivergence,
    /// `soa.column.owner`
    SoaColumnOwner,
    /// `soa.column.action`
    SoaColumnAction,
    /// `soa.declared`
    SoaDeclared,
    /// `soa.findings`
    SoaFindings,
    /// `soa.reviews_overdue`
    SoaReviewsOverdue,
    /// `soa.complete`
    SoaComplete,
    /// `soa.complete_yes`
    SoaCompleteYes,
    /// `soa.complete_no`
    SoaCompleteNo,
    /// `soa.not_declared`
    SoaNotDeclared,
    /// `soa.review_lapsed`
    SoaReviewLapsed,
    /// `soa.overdue_title`
    SoaOverdueTitle,
    /// `soa.overdue_since`
    SoaOverdueSince,
    /// `soa.declare`
    SoaDeclare,
    /// `soa.revise`
    SoaRevise,
    /// `soa.declare_failed`
    SoaDeclareFailed,
    /// `soa.incomplete_notice`
    SoaIncompleteNotice,
    /// `soa.applicability.APPLICABLE`
    SoaApplicabilityApplicable,
    /// `soa.applicability.EXCLUDED`
    SoaApplicabilityExcluded,
    /// `soa.implementation.IMPLEMENTED`
    SoaImplementationImplemented,
    /// `soa.implementation.PARTIALLY_IMPLEMENTED`
    SoaImplementationPartiallyImplemented,
    /// `soa.implementation.PLANNED`
    SoaImplementationPlanned,
    /// `soa.implementation.NOT_IMPLEMENTED`
    SoaImplementationNotImplemented,
    /// `soa.evidence.VECTISPIRE`
    SoaEvidenceVectispire,
    /// `soa.evidence.EXTERNAL`
    SoaEvidenceExternal,
    /// `soa.evidence.BOTH`
    SoaEvidenceBoth,
    /// `soa.measured.COMPLIANT`
    SoaMeasuredCompliant,
    /// `soa.measured.PARTIAL`
    SoaMeasuredPartial,
    /// `soa.measured.NON_COMPLIANT`
    SoaMeasuredNonCompliant,
    /// `soa.measured.NO_DATA`
    SoaMeasuredNoData,
    /// `soa.divergence.CONTRADICTED`
    SoaDivergenceContradicted,
    /// `soa.divergence.EXCLUDED_WITHOUT_JUSTIFICATION`
    SoaDivergenceExcludedWithoutJustification,
    /// `soa.divergence.UNDECLARED`
    SoaDivergenceUndeclared,
    /// `soa.divergence.OVERSTATED`
    SoaDivergenceOverstated,
    /// `soa.divergence.UNEVIDENCED`
    SoaDivergenceUnevidenced,
    /// `soa.divergence.UNDERSTATED`
    SoaDivergenceUnderstated,
    /// `soa.divergence.NOT_MEASURED_HERE`
    SoaDivergenceNotMeasuredHere,
    /// `soa.divergence.NOT_APPLICABLE`
    SoaDivergenceNotApplicable,
    /// `soa.divergence.CONSISTENT`
    SoaDivergenceConsistent,
    /// `soa.dialog.title`
    SoaDialogTitle,
    /// `soa.dialog.applicability`
    SoaDialogApplicability,
    /// `soa.dialog.implementation`
    SoaDialogImplementation,
    /// `soa.dialog.evidence_source`
    SoaDialogEvidenceSource,
    /// `soa.dialog.evidence_help`
    SoaDialogEvidenceHelp,
    /// `soa.dialog.external_evidence`
    SoaDialogExternalEvidence,
    /// `soa.dialog.justification`
    SoaDialogJustification,
    /// `soa.dialog.justification_required`
    SoaDialogJustificationRequired,
    /// `soa.dialog.owner`
    SoaDialogOwner,
    /// `soa.dialog.review_due`
    SoaDialogReviewDue,
    /// `soa.dialog.record`
    SoaDialogRecord,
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
    /// new, no Angular key: a finding the scanned source waived, reported rather than obeyed
    IssuesSuppressedInSource,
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
    /// new, no Angular key
    AdminFederated,
    /// new, no Angular key
    AdminOtherGrants,
    /// new, no Angular key
    AdminProjectId,
    /// new, no Angular key
    AdminScimManaged,
    /// new, no Angular key
    AdminSecondFactorEnrolled,
    /// `api_keys.aria_revoke`
    ApiKeysAriaRevoke,
    /// `api_keys.delete_confirm`
    ApiKeysDeleteConfirm,
    /// `api_keys.error_issue`
    ApiKeysErrorIssue,
    /// `api_keys.error_load`
    ApiKeysErrorLoad,
    /// `api_keys.error_revoke`
    ApiKeysErrorRevoke,
    /// `api_keys.expiration`
    ApiKeysExpiration,
    /// `api_keys.expired_badge`
    ApiKeysExpiredBadge,
    /// `api_keys.expires_label`
    ApiKeysExpiresLabel,
    /// `api_keys.issue_btn`
    ApiKeysIssueBtn,
    /// `api_keys.last_used`
    ApiKeysLastUsed,
    /// `api_keys.modal_title`
    ApiKeysModalTitle,
    /// `api_keys.name`
    ApiKeysName,
    /// `api_keys.name_label`
    ApiKeysNameLabel,
    /// `api_keys.name_placeholder`
    ApiKeysNamePlaceholder,
    /// `api_keys.never`
    ApiKeysNever,
    /// `api_keys.no_keys`
    ApiKeysNoKeys,
    /// `api_keys.no_owner`
    ApiKeysNoOwner,
    /// `api_keys.owner`
    ApiKeysOwner,
    /// `api_keys.prefix`
    ApiKeysPrefix,
    /// `api_keys.scopes`
    ApiKeysScopes,
    /// `api_keys.scopes_label`
    ApiKeysScopesLabel,
    /// `api_keys.scopes_list.agent`
    ApiKeysScopesListAgent,
    /// `api_keys.scopes_list.agent_hint`
    ApiKeysScopesListAgentHint,
    /// `api_keys.scopes_list.export`
    ApiKeysScopesListExport,
    /// `api_keys.scopes_list.export_hint`
    ApiKeysScopesListExportHint,
    /// `api_keys.scopes_list.read`
    ApiKeysScopesListRead,
    /// `api_keys.scopes_list.read_hint`
    ApiKeysScopesListReadHint,
    /// `api_keys.scopes_list.report_import`
    ApiKeysScopesListReportImport,
    /// `api_keys.scopes_list.report_import_hint`
    ApiKeysScopesListReportImportHint,
    /// `api_keys.scopes_list.sarif_import`
    ApiKeysScopesListSarifImport,
    /// `api_keys.scopes_list.sarif_import_hint`
    ApiKeysScopesListSarifImportHint,
    /// `api_keys.scopes_list.scan`
    ApiKeysScopesListScan,
    /// `api_keys.scopes_list.scan_hint`
    ApiKeysScopesListScanHint,
    /// `api_keys.subtitle`
    ApiKeysSubtitle,
    /// `api_keys.target`
    ApiKeysTarget,
    /// `api_keys.target_all`
    ApiKeysTargetAll,
    /// `api_keys.target_container_prefix`
    ApiKeysTargetContainerPrefix,
    /// `api_keys.target_label`
    ApiKeysTargetLabel,
    /// `api_keys.target_repository_prefix`
    ApiKeysTargetRepositoryPrefix,
    /// `api_keys.title`
    ApiKeysTitle,
    /// `api_keys.token_modal_desc`
    ApiKeysTokenModalDesc,
    /// `api_keys.token_modal_title`
    ApiKeysTokenModalTitle,
    /// `common.actions`
    CommonActions,
    /// `common.active`
    CommonActive,
    /// `common.add`
    CommonAdd,
    /// `common.close`
    CommonClose,
    /// `common.confirm`
    CommonConfirm,
    /// `common.delete`
    CommonDelete,
    /// `common.disabled`
    CommonDisabled,
    /// `common.optional`
    CommonOptional,
    /// `menu.api_keys`
    MenuApiKeys,
    /// `menu.sarif_sources`
    MenuSarifSources,
    /// `menu.teams`
    MenuTeams,
    /// `menu.users`
    MenuUsers,
    /// `roles.admin`
    RolesAdmin,
    /// `roles.auditor`
    RolesAuditor,
    /// `roles.ciso`
    RolesCiso,
    /// `roles.security_champion`
    RolesSecurityChampion,
    /// `roles.superuser`
    RolesSuperuser,
    /// `roles.user`
    RolesUser,
    /// `sarif_sources.aria_remove`
    SarifSourcesAriaRemove,
    /// `sarif_sources.col_declared`
    SarifSourcesColDeclared,
    /// `sarif_sources.col_key`
    SarifSourcesColKey,
    /// `sarif_sources.col_kinds`
    SarifSourcesColKinds,
    /// `sarif_sources.col_scope`
    SarifSourcesColScope,
    /// `sarif_sources.col_slug`
    SarifSourcesColSlug,
    /// `sarif_sources.col_state`
    SarifSourcesColState,
    /// `sarif_sources.col_tools`
    SarifSourcesColTools,
    /// `sarif_sources.declare_btn`
    SarifSourcesDeclareBtn,
    /// `sarif_sources.declared_notice`
    SarifSourcesDeclaredNotice,
    /// `sarif_sources.disable_btn`
    SarifSourcesDisableBtn,
    /// `sarif_sources.disabled`
    SarifSourcesDisabled,
    /// `sarif_sources.enable_btn`
    SarifSourcesEnableBtn,
    /// `sarif_sources.enabled`
    SarifSourcesEnabled,
    /// `sarif_sources.error_change`
    SarifSourcesErrorChange,
    /// `sarif_sources.error_declare`
    SarifSourcesErrorDeclare,
    /// `sarif_sources.error_load`
    SarifSourcesErrorLoad,
    /// `sarif_sources.field_name`
    SarifSourcesFieldName,
    /// `sarif_sources.header_declare`
    SarifSourcesHeaderDeclare,
    /// `sarif_sources.header_remove`
    SarifSourcesHeaderRemove,
    /// `sarif_sources.internal_only`
    SarifSourcesInternalOnly,
    /// `sarif_sources.key_hint`
    SarifSourcesKeyHint,
    /// `sarif_sources.key_placeholder`
    SarifSourcesKeyPlaceholder,
    /// `sarif_sources.key_revoked`
    SarifSourcesKeyRevoked,
    /// `sarif_sources.kind_coverage`
    SarifSourcesKindCoverage,
    /// `sarif_sources.kind_sarif`
    SarifSourcesKindSarif,
    /// `sarif_sources.kind_sbom`
    SarifSourcesKindSbom,
    /// `sarif_sources.kind_test_report`
    SarifSourcesKindTestReport,
    /// `sarif_sources.kinds_hint`
    SarifSourcesKindsHint,
    /// `sarif_sources.no_key`
    SarifSourcesNoKey,
    /// `sarif_sources.no_kind`
    SarifSourcesNoKind,
    /// `sarif_sources.none`
    SarifSourcesNone,
    /// `sarif_sources.remove_consequence`
    SarifSourcesRemoveConsequence,
    /// `sarif_sources.removed_notice`
    SarifSourcesRemovedNotice,
    /// `sarif_sources.scope_hint`
    SarifSourcesScopeHint,
    /// `sarif_sources.scope_placeholder`
    SarifSourcesScopePlaceholder,
    /// `sarif_sources.scope_project`
    SarifSourcesScopeProject,
    /// `sarif_sources.scope_project_named`
    SarifSourcesScopeProjectNamed,
    /// `sarif_sources.scope_repository`
    SarifSourcesScopeRepository,
    /// `sarif_sources.scope_repository_named`
    SarifSourcesScopeRepositoryNamed,
    /// `sarif_sources.slug_hint`
    SarifSourcesSlugHint,
    /// `sarif_sources.slug_placeholder`
    SarifSourcesSlugPlaceholder,
    /// `sarif_sources.subtitle`
    SarifSourcesSubtitle,
    /// `sarif_sources.title`
    SarifSourcesTitle,
    /// `sarif_sources.tools_hint`
    SarifSourcesToolsHint,
    /// `sarif_sources.tools_placeholder`
    SarifSourcesToolsPlaceholder,
    /// `sarif_sources.upload_hint`
    SarifSourcesUploadHint,
    /// `teams.access`
    TeamsAccess,
    /// `teams.aria_delete`
    TeamsAriaDelete,
    /// `teams.aria_rename`
    TeamsAriaRename,
    /// `teams.col_members`
    TeamsColMembers,
    /// `teams.col_notifications`
    TeamsColNotifications,
    /// `teams.col_targets`
    TeamsColTargets,
    /// `teams.col_team`
    TeamsColTeam,
    /// `teams.create_team`
    TeamsCreateTeam,
    /// `teams.delete_consequence_one`
    TeamsDeleteConsequenceOne,
    /// `teams.delete_consequence_other`
    TeamsDeleteConsequenceOther,
    /// `teams.delete_consequence_targets_one`
    TeamsDeleteConsequenceTargetsOne,
    /// `teams.delete_consequence_targets_other`
    TeamsDeleteConsequenceTargetsOther,
    /// `teams.delete_header`
    TeamsDeleteHeader,
    /// `teams.empty`
    TeamsEmpty,
    /// `teams.error_delete`
    TeamsErrorDelete,
    /// `teams.error_load`
    TeamsErrorLoad,
    /// `teams.error_read_members`
    TeamsErrorReadMembers,
    /// `teams.error_save`
    TeamsErrorSave,
    /// `teams.error_save_members`
    TeamsErrorSaveMembers,
    /// `teams.global_webhook`
    TeamsGlobalWebhook,
    /// `teams.grants_nothing`
    TeamsGrantsNothing,
    /// `teams.header_access`
    TeamsHeaderAccess,
    /// `teams.header_create`
    TeamsHeaderCreate,
    /// `teams.header_rename`
    TeamsHeaderRename,
    /// `teams.members_hint`
    TeamsMembersHint,
    /// `teams.nobody_yet`
    TeamsNobodyYet,
    /// `teams.own_channel`
    TeamsOwnChannel,
    /// `teams.subtitle`
    TeamsSubtitle,
    /// `teams.targets_hint`
    TeamsTargetsHint,
    /// `teams.title`
    TeamsTitle,
    /// `users.access_for`
    UsersAccessFor,
    /// `users.access_help`
    UsersAccessHelp,
    /// `users.access_none`
    UsersAccessNone,
    /// `users.access_read_failed`
    UsersAccessReadFailed,
    /// `users.access_role_global`
    UsersAccessRoleGlobal,
    /// `users.access_save_failed`
    UsersAccessSaveFailed,
    /// `users.add_user`
    UsersAddUser,
    /// `users.aria_delete`
    UsersAriaDelete,
    /// `users.aria_disable`
    UsersAriaDisable,
    /// `users.aria_edit_email`
    UsersAriaEditEmail,
    /// `users.aria_lift_requirement`
    UsersAriaLiftRequirement,
    /// `users.aria_reenable`
    UsersAriaReenable,
    /// `users.aria_reset_password`
    UsersAriaResetPassword,
    /// `users.aria_reset_second_factor`
    UsersAriaResetSecondFactor,
    /// `users.col_created`
    UsersColCreated,
    /// `users.col_sessions`
    UsersColSessions,
    /// `users.col_state`
    UsersColState,
    /// `users.create_header`
    UsersCreateHeader,
    /// `users.delete_consequence`
    UsersDeleteConsequence,
    /// `users.delete_header`
    UsersDeleteHeader,
    /// `users.display_name`
    UsersDisplayName,
    /// `users.email`
    UsersEmail,
    /// `users.email_change_hint`
    UsersEmailChangeHint,
    /// `users.email_header`
    UsersEmailHeader,
    /// `users.email_hint`
    UsersEmailHint,
    /// `users.email_managed_by_directory`
    UsersEmailManagedByDirectory,
    /// `users.empty`
    UsersEmpty,
    /// `users.error_create`
    UsersErrorCreate,
    /// `users.error_delete`
    UsersErrorDelete,
    /// `users.error_email`
    UsersErrorEmail,
    /// `users.error_lift`
    UsersErrorLift,
    /// `users.error_load`
    UsersErrorLoad,
    /// `users.error_operation`
    UsersErrorOperation,
    /// `users.error_reset`
    UsersErrorReset,
    /// `users.error_second_factor`
    UsersErrorSecondFactor,
    /// `users.initial_password`
    UsersInitialPassword,
    /// `users.initial_password_hint`
    UsersInitialPasswordHint,
    /// `users.lift`
    UsersLift,
    /// `users.lift_consequence`
    UsersLiftConsequence,
    /// `users.lift_header`
    UsersLiftHeader,
    /// `users.must_change_its_password`
    UsersMustChangeItsPassword,
    /// `users.reset`
    UsersReset,
    /// `users.reset_header`
    UsersResetHeader,
    /// `users.reset_hint`
    UsersResetHint,
    /// `users.reset_new_password_for`
    UsersResetNewPasswordFor,
    /// `users.role`
    UsersRole,
    /// `users.second_factor_consequence`
    UsersSecondFactorConsequence,
    /// `users.second_factor_header`
    UsersSecondFactorHeader,
    /// `users.second_factor_reset`
    UsersSecondFactorReset,
    /// `users.subtitle`
    UsersSubtitle,
    /// `users.target_image`
    UsersTargetImage,
    /// `users.target_project`
    UsersTargetProject,
    /// `users.target_repository`
    UsersTargetRepository,
    /// `users.title`
    UsersTitle,
    /// `users.username`
    UsersUsername,
    /// `users.you`
    UsersYou,
    /// `menu.containers`
    MenuContainers,
    /// `repositories.add_btn`
    RepositoriesAddBtn,
    /// `repositories.header_add`
    RepositoriesHeaderAdd,
    /// `repositories.header_edit`
    RepositoriesHeaderEdit,
    /// `repositories.url_hint`
    RepositoriesUrlHint,
    /// `repositories.url_carries_secret`
    RepositoriesUrlCarriesSecret,
    /// `repositories.name_label`
    RepositoriesNameLabel,
    /// `repositories.subpath_label`
    RepositoriesSubpathLabel,
    /// `repositories.subpath_hint_before`
    RepositoriesSubpathHintBefore,
    /// `repositories.agent_label`
    RepositoriesAgentLabel,
    /// `repositories.agent_hint`
    RepositoriesAgentHint,
    /// `repositories.target_tier`
    RepositoriesTargetTier,
    /// `repositories.tier_option_1`
    RepositoriesTierOption1,
    /// `repositories.tier_option_2`
    RepositoriesTierOption2,
    /// `repositories.tier_option_3`
    RepositoriesTierOption3,
    /// `repositories.tier_1_badge`
    RepositoriesTier1Badge,
    /// `repositories.tier_2_badge`
    RepositoriesTier2Badge,
    /// `repositories.tier_3_badge`
    RepositoriesTier3Badge,
    /// `repositories.credential_label`
    RepositoriesCredentialLabel,
    /// `repositories.credential_none`
    RepositoriesCredentialNone,
    /// `repositories.credential_ssh`
    RepositoriesCredentialSsh,
    /// `repositories.credential_https`
    RepositoriesCredentialHttps,
    /// `repositories.ssh_key_label`
    RepositoriesSshKeyLabel,
    /// `repositories.https_token_label`
    RepositoriesHttpsTokenLabel,
    /// `repositories.https_token_placeholder`
    RepositoriesHttpsTokenPlaceholder,
    /// `repositories.https_token_hint`
    RepositoriesHttpsTokenHint,
    /// `repositories.delete_confirm`
    RepositoriesDeleteConfirm,
    /// `repositories.error_add`
    RepositoriesErrorAdd,
    /// `repositories.error_save`
    RepositoriesErrorSave,
    /// `repositories.error_delete`
    RepositoriesErrorDelete,
    /// `repositories.error_scan`
    RepositoriesErrorScan,
    /// `repositories.scan_queued`
    RepositoriesScanQueued,
    /// `repositories.aria_edit`
    RepositoriesAriaEdit,
    /// `repositories.aria_delete`
    RepositoriesAriaDelete,
    /// `repositories.aria_scan`
    RepositoriesAriaScan,
    /// `repositories.outstanding`
    RepositoriesOutstanding,
    /// `repositories.nothing_outstanding`
    RepositoriesNothingOutstanding,
    /// `repositories.project`
    RepositoriesProject,
    /// `containers.title`
    ContainersTitle,
    /// `containers.add_btn`
    ContainersAddBtn,
    /// `containers.header_add`
    ContainersHeaderAdd,
    /// `containers.header_edit`
    ContainersHeaderEdit,
    /// `containers.empty`
    ContainersEmpty,
    /// `containers.load_failed`
    ContainersLoadFailed,
    /// `containers.save_failed`
    ContainersSaveFailed,
    /// `containers.add_failed`
    ContainersAddFailed,
    /// `containers.delete_failed`
    ContainersDeleteFailed,
    /// `containers.registry`
    ContainersRegistry,
    /// `containers.registry_hint`
    ContainersRegistryHint,
    /// `containers.image_name_label`
    ContainersImageNameLabel,
    /// `containers.tag`
    ContainersTag,
    /// `containers.tag_hint`
    ContainersTagHint,
    /// `containers.delete_header`
    ContainersDeleteHeader,
    /// `containers.scan_queued`
    ContainersScanQueued,
    /// `containers.aria_edit`
    ContainersAriaEdit,
    /// `containers.aria_delete`
    ContainersAriaDelete,
    /// `containers.aria_scan`
    ContainersAriaScan,
    /// `containers.scan_queue_failed`
    ContainersScanQueueFailed,
    /// `schedule.interval_label`
    ScheduleIntervalLabel,
    /// `schedule.interval_hint`
    ScheduleIntervalHint,
    /// `schedule.cron_label`
    ScheduleCronLabel,
    /// `schedule.cron_hint`
    ScheduleCronHint,
    /// `schedule.manual_only_label`
    ScheduleManualOnlyLabel,
    /// `schedule.label_manual`
    ScheduleLabelManual,
    /// `schedule.label_cron`
    ScheduleLabelCron,
    /// `schedule.every_minutes`
    ScheduleEveryMinutes,
    /// `schedule.label_default`
    ScheduleLabelDefault,
    /// `schedule.label_no_default`
    ScheduleLabelNoDefault,
    /// `schedule.cron_wins_warning`
    ScheduleCronWinsWarning,
    /// `repositories.https_token_none_for_host`
    RepositoriesHttpsTokenNoneForHost,
    /// `repositories.no_key_host_ssh`
    RepositoriesSshKeyNone,
    /// `repositories.delete_body_one`
    TargetsDeleteBodyOne,
    /// `repositories.delete_body_other`
    TargetsDeleteBodyOther,
    /// `menu.credentials` (this interface's)
    MenuCredentials,
    /// `ssh_keys.title`
    SshKeysTitle,
    /// `ssh_keys.subtitle`
    SshKeysSubtitle,
    /// `ssh_keys.add_key_btn`
    SshKeysAddKeyBtn,
    /// `ssh_keys.modal_title`
    SshKeysModalTitle,
    /// `ssh_keys.name_placeholder`
    SshKeysNamePlaceholder,
    /// `ssh_keys.private_key_label`
    SshKeysPrivateKeyLabel,
    /// `ssh_keys.private_key_hint`
    SshKeysPrivateKeyHint,
    /// `ssh_keys.private_key_placeholder`
    SshKeysPrivateKeyPlaceholder,
    /// `ssh_keys.public_key_label`
    SshKeysPublicKeyLabel,
    /// `ssh_keys.public_key_hint`
    SshKeysPublicKeyHint,
    /// `ssh_keys.generation_notice`
    SshKeysGenerationNotice,
    /// `ssh_keys.no_keys`
    SshKeysNoKeys,
    /// `ssh_keys.added`
    SshKeysAdded,
    /// `ssh_keys.encryption`
    SshKeysEncryption,
    /// `ssh_keys.repositories`
    SshKeysRepositories,
    /// `ssh_keys.aria_delete`
    SshKeysAriaDelete,
    /// this interface's
    SshKeysDeleteQuestion,
    /// `ssh_keys.delete_confirm`, said once nothing uses it
    SshKeysDeleteConsequence,
    /// `ssh_keys.error_load`
    SshKeysErrorLoad,
    /// `ssh_keys.error_add`
    SshKeysErrorAdd,
    /// `ssh_keys.error_delete`
    SshKeysErrorDelete,
    /// `ssh_keys.encryption_status.current`
    SshKeysEncryptionCurrent,
    /// `ssh_keys.encryption_status.rotate`
    SshKeysEncryptionRotate,
    /// `ssh_keys.encryption_status.unreadable`
    SshKeysEncryptionUnreadable,
    /// `ssh_keys.encryption_status.current_hint`
    SshKeysCurrentHint,
    /// `ssh_keys.encryption_status.previous_key_hint`
    SshKeysPreviousKeyHint,
    /// `ssh_keys.encryption_status.unreadable_hint`
    SshKeysUnreadableHint,
    /// this interface's
    CredentialsInUse,
    /// this interface's
    CredentialsAdded,
    /// `git_tokens.title`
    GitTokensTitle,
    /// `git_tokens.subtitle`
    GitTokensSubtitle,
    /// `git_tokens.add_btn`
    GitTokensAddBtn,
    /// `git_tokens.modal_title`
    GitTokensModalTitle,
    /// `git_tokens.name_placeholder`
    GitTokensNamePlaceholder,
    /// `git_tokens.host`
    GitTokensHost,
    /// `git_tokens.host_hint`
    GitTokensHostHint,
    /// `git_tokens.username`
    GitTokensUsername,
    /// `git_tokens.username_hint`
    GitTokensUsernameHint,
    /// `git_tokens.token`
    GitTokensToken,
    /// `git_tokens.token_hint`
    GitTokensTokenHint,
    /// `git_tokens.none`
    GitTokensNone,
    /// this interface's
    GitTokensDeleteQuestion,
    /// `git_tokens.delete_confirm`, said once nothing uses it
    GitTokensDeleteConsequence,
    /// `git_tokens.error_load`
    GitTokensErrorLoad,
    /// `git_tokens.error_add`
    GitTokensErrorAdd,
    /// `git_tokens.error_delete`
    GitTokensErrorDelete,
    /// `git_tokens.encryption_status.previous_key_hint`
    GitTokensPreviousKeyHint,
    /// `git_tokens.encryption_status.unreadable_hint`
    GitTokensUnreadableHint,
    /// this interface's
    FilingAria,
    /// this interface's
    FilingTitle,
    /// this interface's
    FilingCurrent,
    /// this interface's
    FilingNone,
    /// this interface's
    FilingChoose,
    /// this interface's
    FilingFileBtn,
    /// this interface's
    FilingRemoveBtn,
    /// this interface's
    FilingHint,
    /// this interface's
    FilingNoProjects,
    /// this interface's
    FilingError,
    /// this interface's
    FilingDone,
    /// this interface's
    FilingRemoved,
    // ---- solutions and projects
    /// `menu.solutions`
    MenuSolutions,
    /// `solutions.title`
    SolutionsTitle,
    /// `solutions.subtitle`
    SolutionsSubtitle,
    /// `solutions.new_solution`
    SolutionsNewSolution,
    /// `solutions.new_project`
    SolutionsNewProject,
    /// `solutions.repository_count`
    SolutionsRepositoryCount,
    /// `solutions.container_count`
    SolutionsContainerCount,
    /// `solutions.partial`
    SolutionsPartial,
    /// `solutions.no_open_issues`
    SolutionsNoOpenIssues,
    /// `solutions.empty`
    SolutionsEmpty,
    /// `solutions.empty_admin`
    SolutionsEmptyAdmin,
    /// `solutions.no_projects`
    SolutionsNoProjects,
    /// `solutions.no_repositories`
    SolutionsNoRepositories,
    /// `solutions.unfiled`
    SolutionsUnfiled,
    /// `solutions.unfiled_hint`
    SolutionsUnfiledHint,
    /// `solutions.unfiled_empty`
    SolutionsUnfiledEmpty,
    /// `solutions.aria_edit`
    SolutionsAriaEdit,
    /// `solutions.aria_delete`
    SolutionsAriaDelete,
    /// `solutions.aria_unfile`
    SolutionsAriaUnfile,
    /// `solutions.aria_file`
    SolutionsAriaFile,
    /// `solutions.file`
    SolutionsFile,
    /// `solutions.header_new_solution`
    SolutionsHeaderNewSolution,
    /// `solutions.header_edit_solution`
    SolutionsHeaderEditSolution,
    /// `solutions.header_new_project`
    SolutionsHeaderNewProject,
    /// `solutions.header_edit_project`
    SolutionsHeaderEditProject,
    /// `solutions.header_delete_solution`
    SolutionsHeaderDeleteSolution,
    /// `solutions.header_delete_project`
    SolutionsHeaderDeleteProject,
    /// `solutions.header_unfile`
    SolutionsHeaderUnfile,
    /// `solutions.delete_solution_consequence`
    SolutionsDeleteSolutionConsequence,
    /// `solutions.delete_project_consequence`
    SolutionsDeleteProjectConsequence,
    /// `solutions.unfile_consequence`
    SolutionsUnfileConsequence,
    /// `solutions.choose_project`
    SolutionsChooseProject,
    /// `solutions.file_consequence`
    SolutionsFileConsequence,
    /// `solutions.error_load`
    SolutionsErrorLoad,
    /// `solutions.error_save`
    SolutionsErrorSave,
    /// `solutions.error_change`
    SolutionsErrorChange,
    /// `solutions.move_project_btn`
    SolutionsMoveProjectBtn,
    /// `solutions.aria_move_project`
    SolutionsAriaMoveProject,
    /// `solutions.header_move_project`
    SolutionsHeaderMoveProject,
    /// `solutions.choose_solution`
    SolutionsChooseSolution,
    /// `solutions.move_project_new_name`
    SolutionsMoveProjectNewName,
    /// `solutions.move_project_consequence`
    SolutionsMoveProjectConsequence,
    /// this interface's
    SolutionsChecklistOpen,
    /// this interface's
    SolutionsLanguages,
    /// this interface's
    SolutionsLanguagesUnknown,
    /// this interface's
    SolutionsOpenIssues,
    /// `project.title`
    ProjectTitle,
    /// `project.in_solution`
    ProjectInSolution,
    /// `project.back`
    ProjectBack,
    /// `project.not_found`
    ProjectNotFound,
    /// `project.open_issues`
    ProjectOpenIssues,
    /// `project.components_title`
    ProjectComponentsTitle,
    /// `project.incomplete_one`
    ProjectIncompleteOne,
    /// `project.incomplete_other`
    ProjectIncompleteOther,
    /// `project.components_partial`
    ProjectComponentsPartial,
    /// `project.targets_title`
    ProjectTargetsTitle,
    /// `project.filter_label`
    ProjectFilterLabel,
    /// `project.component_count`
    ProjectComponentCount,
    /// `project.col_name`
    ProjectColName,
    /// `project.col_version`
    ProjectColVersion,
    /// `project.col_type`
    ProjectColType,
    /// `project.col_carriers`
    ProjectColCarriers,
    /// `project.no_components`
    ProjectNoComponents,
    /// `project.error_load`
    ProjectErrorLoad,
    /// `project.error_components`
    ProjectErrorComponents,
    /// `project.inventory_listed_one`
    ProjectInventoryListedOne,
    /// `project.inventory_listed_other`
    ProjectInventoryListedOther,
    /// `project.inventory_empty`
    ProjectInventoryEmpty,
    /// `project.inventory_absent`
    ProjectInventoryAbsent,
    /// `project.inventory_never_scanned`
    ProjectInventoryNeverScanned,
    /// this interface's
    ProjectScannedAt,
    /// this interface's
    ProjectSolutionUnreadable,
}

impl Text {
    #[must_use]
    pub const fn get(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::MenuCompliance, Lang::En) => "Compliance matrix",
            (Self::MenuCompliance, Lang::Fr) => "Conformité réglementaire",
            (Self::MenuSoa, Lang::En) => "Statement of applicability",
            (Self::MenuSoa, Lang::Fr) => "Déclaration d'applicabilité",
            (Self::ComplianceTitle, Lang::En) => "Regulatory Compliance & Security Posture",
            (Self::ComplianceTitle, Lang::Fr) => "Conformité réglementaire & Posture de sécurité",
            (Self::ComplianceSubtitle, Lang::En) => {
                "Continuous assessment against NIS 2, DORA, ISO/IEC 27001, PCI-DSS, and EU CRA standards"
            }
            (Self::ComplianceSubtitle, Lang::Fr) => {
                "Évaluation continue selon les référentiels NIS 2, DORA, ISO/IEC 27001, PCI-DSS et EU CRA"
            }
            (Self::ComplianceScope, Lang::En) => "What is being assessed",
            (Self::ComplianceScope, Lang::Fr) => "Périmètre d'évaluation",
            (Self::ComplianceGlobalView, Lang::En) => "Global view — the whole estate",
            (Self::ComplianceGlobalView, Lang::Fr) => "Vue globale — tout le parc",
            (Self::ComplianceErrorLoad, Lang::En) => "Failed to load the compliance summary.",
            (Self::ComplianceErrorLoad, Lang::Fr) => {
                "Échec du chargement de la synthèse de conformité."
            }
            (Self::ComplianceControlsBreakdown, Lang::En) => "Requirements & Controls Breakdown",
            (Self::ComplianceControlsBreakdown, Lang::Fr) => {
                "Détail des exigences et contrôles techniques"
            }
            (Self::ComplianceMatrixByTarget, Lang::En) => "Compliance by target",
            (Self::ComplianceMatrixByTarget, Lang::Fr) => {
                "Matrice de Conformité par Dépôt / Conteneur"
            }
            (Self::ComplianceMatrixByTargetHelp, Lang::En) => {
                "Each monitored target's compliance score and gate verdict, side by side."
            }
            (Self::ComplianceMatrixByTargetHelp, Lang::Fr) => {
                "Aperçu consolidé des scores de conformité et des portes de sécurité pour chaque cible suivie."
            }
            (Self::ComplianceMttrOverall, Lang::En) => "Mean Time to Remediate (MTTR)",
            (Self::ComplianceMttrOverall, Lang::Fr) => "Délai moyen de remédiation (MTTR)",
            (Self::ComplianceMttrDays, Lang::En) => "{{days}} d",
            (Self::ComplianceMttrDays, Lang::Fr) => "{{days}} j",
            (Self::ComplianceNotAvailable, Lang::En) => "N/A",
            (Self::ComplianceNotAvailable, Lang::Fr) => "N/D",
            (Self::ComplianceMttrResolved, Lang::En) => "{{count}} resolved",
            (Self::ComplianceMttrResolved, Lang::Fr) => "{{count}} résolus",
            (Self::ComplianceOverdueFindings, Lang::En) => "Overdue findings",
            (Self::ComplianceOverdueFindings, Lang::Fr) => "Constats en retard",
            (Self::ComplianceGatePassRate, Lang::En) => "Gate Compliance Rate",
            (Self::ComplianceGatePassRate, Lang::Fr) => "Taux de conformité Gate",
            (Self::ComplianceGatePassTargets, Lang::En) => "{{passing}}/{{total}} targets",
            (Self::ComplianceGatePassTargets, Lang::Fr) => "{{passing}}/{{total}} cibles",
            (Self::ComplianceCoverageFreshness, Lang::En) => "Coverage freshness",
            (Self::ComplianceCoverageFreshness, Lang::Fr) => "Fraîcheur de couverture",
            (Self::ComplianceCoverageFreshnessHelp, Lang::En) => {
                "targets observed within the window"
            }
            (Self::ComplianceCoverageFreshnessHelp, Lang::Fr) => "cibles observées dans la fenêtre",
            (Self::ComplianceOpenIssues, Lang::En) => "Open issues",
            (Self::ComplianceOpenIssues, Lang::Fr) => "Issues Ouvertes",
            (Self::ComplianceTarget, Lang::En) => "Target",
            (Self::ComplianceTarget, Lang::Fr) => "Cible",
            (Self::ComplianceGate, Lang::En) => "Gate",
            (Self::ComplianceGate, Lang::Fr) => "Porte de Sécurité",
            (Self::ComplianceGlobalScore, Lang::En) => "Overall score",
            (Self::ComplianceGlobalScore, Lang::Fr) => "Score Global",
            (Self::ComplianceGatePassed, Lang::En) => "Passed",
            (Self::ComplianceGatePassed, Lang::Fr) => "Réussie",
            (Self::ComplianceGateFailed, Lang::En) => "Failed",
            (Self::ComplianceGateFailed, Lang::Fr) => "Échouée",
            (Self::ComplianceGateScanning, Lang::En) => "Scanning",
            (Self::ComplianceGateScanning, Lang::Fr) => "Analyse en cours",
            (Self::ComplianceNeverObserved, Lang::En) => "never observed",
            (Self::ComplianceNeverObserved, Lang::Fr) => "jamais observée",
            (Self::ComplianceControlGuidance, Lang::En) => "Guidance:",
            (Self::ComplianceControlGuidance, Lang::Fr) => "Recommandation :",
            (Self::ComplianceColScore, Lang::En) => "Score",
            (Self::ComplianceColScore, Lang::Fr) => "Score",
            (Self::ComplianceInspect, Lang::En) => "Inspect",
            (Self::ComplianceInspect, Lang::Fr) => "Inspecter",
            (Self::SoaTitle, Lang::En) => "Statement of applicability",
            (Self::SoaTitle, Lang::Fr) => "Déclaration d'applicabilité",
            (Self::SoaSubtitle, Lang::En) => {
                "What the organisation claims about each control, set against what the estate measures. The useful artefact is neither half: it is the line where the two disagree."
            }
            (Self::SoaSubtitle, Lang::Fr) => {
                "Ce que l'organisme affirme de chaque contrôle, confronté à ce que le parc mesure. L'artefact utile n'est ni l'une ni l'autre : c'est la ligne où les deux divergent."
            }
            (Self::SoaLoadFailed, Lang::En) => "Could not load the statement of applicability.",
            (Self::SoaLoadFailed, Lang::Fr) => {
                "La déclaration d'applicabilité n'a pas pu être chargée."
            }
            (Self::SoaColumnControl, Lang::En) => "Control",
            (Self::SoaColumnControl, Lang::Fr) => "Contrôle",
            (Self::SoaColumnDeclared, Lang::En) => "Declared",
            (Self::SoaColumnDeclared, Lang::Fr) => "Déclaré",
            (Self::SoaColumnMeasured, Lang::En) => "Measured",
            (Self::SoaColumnMeasured, Lang::Fr) => "Mesuré",
            (Self::SoaColumnDivergence, Lang::En) => "Divergence",
            (Self::SoaColumnDivergence, Lang::Fr) => "Écart",
            (Self::SoaColumnOwner, Lang::En) => "Owner",
            (Self::SoaColumnOwner, Lang::Fr) => "Responsable",
            (Self::SoaColumnAction, Lang::En) => "Action",
            (Self::SoaColumnAction, Lang::Fr) => "Action",
            (Self::SoaDeclared, Lang::En) => "controls addressed",
            (Self::SoaDeclared, Lang::Fr) => "contrôles traités",
            (Self::SoaFindings, Lang::En) => "findings",
            (Self::SoaFindings, Lang::Fr) => "constats",
            (Self::SoaReviewsOverdue, Lang::En) => "reviews lapsed",
            (Self::SoaReviewsOverdue, Lang::Fr) => "revues périmées",
            (Self::SoaComplete, Lang::En) => "every control addressed",
            (Self::SoaComplete, Lang::Fr) => "chaque contrôle traité",
            (Self::SoaCompleteYes, Lang::En) => "Yes",
            (Self::SoaCompleteYes, Lang::Fr) => "Oui",
            (Self::SoaCompleteNo, Lang::En) => "No",
            (Self::SoaCompleteNo, Lang::Fr) => "Non",
            (Self::SoaNotDeclared, Lang::En) => "not declared",
            (Self::SoaNotDeclared, Lang::Fr) => "non déclaré",
            (Self::SoaReviewLapsed, Lang::En) => "review lapsed",
            (Self::SoaReviewLapsed, Lang::Fr) => "revue périmée",
            (Self::SoaOverdueTitle, Lang::En) => "Reviews overdue, across every framework",
            (Self::SoaOverdueTitle, Lang::Fr) => "Revues échues, tous référentiels confondus",
            (Self::SoaOverdueSince, Lang::En) => "due since",
            (Self::SoaOverdueSince, Lang::Fr) => "à revoir depuis le",
            (Self::SoaDeclare, Lang::En) => "Declare",
            (Self::SoaDeclare, Lang::Fr) => "Déclarer",
            (Self::SoaRevise, Lang::En) => "Revise",
            (Self::SoaRevise, Lang::Fr) => "Réviser",
            (Self::SoaDeclareFailed, Lang::En) => "The declaration was not recorded.",
            (Self::SoaDeclareFailed, Lang::Fr) => "La déclaration n'a pas été enregistrée.",
            (Self::SoaIncompleteNotice, Lang::En) => {
                "Clause 6.1.3 d asks for every Annex A control to be addressed — applicable or excluded. A control nobody has written a line for is a gap, not a blank."
            }
            (Self::SoaIncompleteNotice, Lang::Fr) => {
                "La clause 6.1.3 d demande que chaque contrôle de l'annexe A soit traité — applicable ou exclu. Un contrôle pour lequel personne n'a écrit de ligne est un manque, pas un blanc."
            }
            (Self::SoaApplicabilityApplicable, Lang::En) => "Applicable",
            (Self::SoaApplicabilityApplicable, Lang::Fr) => "Applicable",
            (Self::SoaApplicabilityExcluded, Lang::En) => "Excluded",
            (Self::SoaApplicabilityExcluded, Lang::Fr) => "Exclu",
            (Self::SoaImplementationImplemented, Lang::En) => "Implemented",
            (Self::SoaImplementationImplemented, Lang::Fr) => "En place",
            (Self::SoaImplementationPartiallyImplemented, Lang::En) => "Partially implemented",
            (Self::SoaImplementationPartiallyImplemented, Lang::Fr) => "Partiellement en place",
            (Self::SoaImplementationPlanned, Lang::En) => "Planned",
            (Self::SoaImplementationPlanned, Lang::Fr) => "Prévu",
            (Self::SoaImplementationNotImplemented, Lang::En) => "Not implemented",
            (Self::SoaImplementationNotImplemented, Lang::Fr) => "Pas en place",
            (Self::SoaEvidenceVectispire, Lang::En) => "Evidenced here",
            (Self::SoaEvidenceVectispire, Lang::Fr) => "Preuve ici",
            (Self::SoaEvidenceExternal, Lang::En) => "Evidenced elsewhere",
            (Self::SoaEvidenceExternal, Lang::Fr) => "Preuve ailleurs",
            (Self::SoaEvidenceBoth, Lang::En) => "Evidenced here and elsewhere",
            (Self::SoaEvidenceBoth, Lang::Fr) => "Preuve ici et ailleurs",
            (Self::SoaMeasuredCompliant, Lang::En) => "Compliant",
            (Self::SoaMeasuredCompliant, Lang::Fr) => "Conforme",
            (Self::SoaMeasuredPartial, Lang::En) => "Partial",
            (Self::SoaMeasuredPartial, Lang::Fr) => "Partiel",
            (Self::SoaMeasuredNonCompliant, Lang::En) => "Non-compliant",
            (Self::SoaMeasuredNonCompliant, Lang::Fr) => "Non conforme",
            (Self::SoaMeasuredNoData, Lang::En) => "No data",
            (Self::SoaMeasuredNoData, Lang::Fr) => "Aucune donnée",
            (Self::SoaDivergenceContradicted, Lang::En) => "Contradicted",
            (Self::SoaDivergenceContradicted, Lang::Fr) => "Contredit",
            (Self::SoaDivergenceExcludedWithoutJustification, Lang::En) => "Exclusion unargued",
            (Self::SoaDivergenceExcludedWithoutJustification, Lang::Fr) => {
                "Exclusion non argumentée"
            }
            (Self::SoaDivergenceUndeclared, Lang::En) => "Not addressed",
            (Self::SoaDivergenceUndeclared, Lang::Fr) => "Non traité",
            (Self::SoaDivergenceOverstated, Lang::En) => "Overstated",
            (Self::SoaDivergenceOverstated, Lang::Fr) => "Surévalué",
            (Self::SoaDivergenceUnevidenced, Lang::En) => "Not yet evidenced",
            (Self::SoaDivergenceUnevidenced, Lang::Fr) => "Pas encore étayé",
            (Self::SoaDivergenceUnderstated, Lang::En) => "Understated",
            (Self::SoaDivergenceUnderstated, Lang::Fr) => "Sous-évalué",
            (Self::SoaDivergenceNotMeasuredHere, Lang::En) => "Not measured here",
            (Self::SoaDivergenceNotMeasuredHere, Lang::Fr) => "Non mesuré ici",
            (Self::SoaDivergenceNotApplicable, Lang::En) => "Excluded",
            (Self::SoaDivergenceNotApplicable, Lang::Fr) => "Exclu",
            (Self::SoaDivergenceConsistent, Lang::En) => "Consistent",
            (Self::SoaDivergenceConsistent, Lang::Fr) => "Cohérent",
            (Self::SoaDialogTitle, Lang::En) => "Declare a control",
            (Self::SoaDialogTitle, Lang::Fr) => "Déclarer un contrôle",
            (Self::SoaDialogApplicability, Lang::En) => "Applicability",
            (Self::SoaDialogApplicability, Lang::Fr) => "Applicabilité",
            (Self::SoaDialogImplementation, Lang::En) => "Implementation",
            (Self::SoaDialogImplementation, Lang::Fr) => "Mise en œuvre",
            (Self::SoaDialogEvidenceSource, Lang::En) => "Where the evidence lives",
            (Self::SoaDialogEvidenceSource, Lang::Fr) => "Où vit la preuve",
            (Self::SoaDialogEvidenceHelp, Lang::En) => {
                "Vectispire measures a slice of each control, never the whole of it. A control evidenced elsewhere is not judged against what is measured here."
            }
            (Self::SoaDialogEvidenceHelp, Lang::Fr) => {
                "Vectispire mesure une tranche de chaque contrôle, jamais son entier. Un contrôle dont la preuve vit ailleurs n'est pas jugé contre ce qui est mesuré ici."
            }
            (Self::SoaDialogExternalEvidence, Lang::En) => "Name the document, register or review",
            (Self::SoaDialogExternalEvidence, Lang::Fr) => {
                "Nommez le document, le registre ou la revue"
            }
            (Self::SoaDialogJustification, Lang::En) => "Justification",
            (Self::SoaDialogJustification, Lang::Fr) => "Justification",
            (Self::SoaDialogJustificationRequired, Lang::En) => {
                "Required: clause 6.1.3 d does not accept an unargued exclusion."
            }
            (Self::SoaDialogJustificationRequired, Lang::Fr) => {
                "Obligatoire : la clause 6.1.3 d n'accepte pas une exclusion non argumentée."
            }
            (Self::SoaDialogOwner, Lang::En) => "Owner",
            (Self::SoaDialogOwner, Lang::Fr) => "Responsable",
            (Self::SoaDialogReviewDue, Lang::En) => "Review due",
            (Self::SoaDialogReviewDue, Lang::Fr) => "Revue due le",
            (Self::SoaDialogRecord, Lang::En) => "Record the declaration",
            (Self::SoaDialogRecord, Lang::Fr) => "Enregistrer la déclaration",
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
            (Self::AuthMinLengthMsg, Lang::En) => {
                "At least 12 characters; not one of the most common passwords, nor your username or the product's name with only digits or symbols added."
            }
            (Self::AuthMinLengthMsg, Lang::Fr) => {
                "Au moins 12 caractères ; pas l'un des mots de passe les plus courants, ni votre nom d'utilisateur ou le nom du produit avec seulement des chiffres ou des symboles ajoutés."
            }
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
            (Self::IssuesSuppressedInSource, Lang::En) => {
                "Suppressed in source — still open until someone triages it"
            }
            (Self::IssuesSuppressedInSource, Lang::Fr) => {
                "Supprimé dans le code source — reste ouvert jusqu'à ce que quelqu'un le trie"
            }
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
            (Self::AdminFederated, Lang::En) => "Signs in through the identity provider",
            (Self::AdminFederated, Lang::Fr) => "Se connecte par le fournisseur d'identité",
            (Self::AdminOtherGrants, Lang::En) => "Projects and other grants",
            (Self::AdminOtherGrants, Lang::Fr) => "Projets et autres accès",
            (Self::AdminProjectId, Lang::En) => "Project id",
            (Self::AdminProjectId, Lang::Fr) => "Identifiant du projet",
            (Self::AdminScimManaged, Lang::En) => "Written by the SCIM directory",
            (Self::AdminScimManaged, Lang::Fr) => "Écrit par l'annuaire SCIM",
            (Self::AdminSecondFactorEnrolled, Lang::En) => "Second factor enrolled",
            (Self::AdminSecondFactorEnrolled, Lang::Fr) => "Second facteur enrôlé",
            (Self::ApiKeysAriaRevoke, Lang::En) => "Revoke {{name}}",
            (Self::ApiKeysAriaRevoke, Lang::Fr) => "Révoquer {{name}}",
            (Self::ApiKeysDeleteConfirm, Lang::En) => {
                "Are you sure you want to revoke this API key?"
            }
            (Self::ApiKeysDeleteConfirm, Lang::Fr) => {
                "Êtes-vous sûr de vouloir révoquer cette clé API ?"
            }
            (Self::ApiKeysErrorIssue, Lang::En) => "Could not issue this key.",
            (Self::ApiKeysErrorIssue, Lang::Fr) => "Impossible d'émettre cette clé.",
            (Self::ApiKeysErrorLoad, Lang::En) => "Could not load the key list.",
            (Self::ApiKeysErrorLoad, Lang::Fr) => "Impossible de charger la liste des clés.",
            (Self::ApiKeysErrorRevoke, Lang::En) => "The revocation failed.",
            (Self::ApiKeysErrorRevoke, Lang::Fr) => "La révocation a échoué.",
            (Self::ApiKeysExpiration, Lang::En) => "Expiration",
            (Self::ApiKeysExpiration, Lang::Fr) => "Expiration",
            (Self::ApiKeysExpiredBadge, Lang::En) => "Expired",
            (Self::ApiKeysExpiredBadge, Lang::Fr) => "Expirée",
            (Self::ApiKeysExpiresLabel, Lang::En) => "Expires in (days)",
            (Self::ApiKeysExpiresLabel, Lang::Fr) => "Expire dans (jours)",
            (Self::ApiKeysIssueBtn, Lang::En) => "Issue a key",
            (Self::ApiKeysIssueBtn, Lang::Fr) => "Émettre une clé",
            (Self::ApiKeysLastUsed, Lang::En) => "Last used",
            (Self::ApiKeysLastUsed, Lang::Fr) => "Dernière utilisation",
            (Self::ApiKeysModalTitle, Lang::En) => "Issue an API key",
            (Self::ApiKeysModalTitle, Lang::Fr) => "Émettre une clé API",
            (Self::ApiKeysName, Lang::En) => "Name",
            (Self::ApiKeysName, Lang::Fr) => "Nom",
            (Self::ApiKeysNameLabel, Lang::En) => "Name",
            (Self::ApiKeysNameLabel, Lang::Fr) => "Nom",
            (Self::ApiKeysNamePlaceholder, Lang::En) => "ci-gitlab-runner",
            (Self::ApiKeysNamePlaceholder, Lang::Fr) => "ci-gitlab-runner",
            (Self::ApiKeysNever, Lang::En) => "Never",
            (Self::ApiKeysNever, Lang::Fr) => "Jamais",
            (Self::ApiKeysNoKeys, Lang::En) => "No API key issued yet.",
            (Self::ApiKeysNoKeys, Lang::Fr) => "Aucune clé API émise pour le moment.",
            (Self::ApiKeysNoOwner, Lang::En) => "No account — inactive",
            (Self::ApiKeysNoOwner, Lang::Fr) => "Aucun compte — inactive",
            (Self::ApiKeysOwner, Lang::En) => "Acts for",
            (Self::ApiKeysOwner, Lang::Fr) => "Agit pour",
            (Self::ApiKeysPrefix, Lang::En) => "Prefix",
            (Self::ApiKeysPrefix, Lang::Fr) => "Préfixe",
            (Self::ApiKeysScopes, Lang::En) => "Scopes",
            (Self::ApiKeysScopes, Lang::Fr) => "Portées (Scopes)",
            (Self::ApiKeysScopesLabel, Lang::En) => "Scopes",
            (Self::ApiKeysScopesLabel, Lang::Fr) => "Permissions",
            (Self::ApiKeysScopesListAgent, Lang::En) => "Agent",
            (Self::ApiKeysScopesListAgent, Lang::Fr) => "Agent",
            (Self::ApiKeysScopesListAgentHint, Lang::En) => {
                "Claim and run scans. This scope executes code: grant it only to an agent."
            }
            (Self::ApiKeysScopesListAgentHint, Lang::Fr) => {
                "Réclamer et exécuter des scans. Cette portée exécute du code : ne l'accordez qu'à un agent."
            }
            (Self::ApiKeysScopesListExport, Lang::En) => "Export",
            (Self::ApiKeysScopesListExport, Lang::Fr) => "Export",
            (Self::ApiKeysScopesListExportHint, Lang::En) => "Retrieve SARIF, OpenVEX, SBOM.",
            (Self::ApiKeysScopesListExportHint, Lang::Fr) => "Récupérer SARIF, OpenVEX, SBOM.",
            (Self::ApiKeysScopesListRead, Lang::En) => "Read",
            (Self::ApiKeysScopesListRead, Lang::Fr) => "Lecture",
            (Self::ApiKeysScopesListReadHint, Lang::En) => "View findings, scans and reports.",
            (Self::ApiKeysScopesListReadHint, Lang::Fr) => {
                "Consulter les constats, les scans et les rapports."
            }
            (Self::ApiKeysScopesListReportImport, Lang::En) => "Report import",
            (Self::ApiKeysScopesListReportImport, Lang::Fr) => "Import de rapports",
            (Self::ApiKeysScopesListReportImportHint, Lang::En) => {
                "Deposit an internal pipeline's coverage or test report, or its build's SBOM, for a repository — a figure or a component a checklist reads, never a finding. Never granted by default, and not enough on its own: the platform governor must also declare this key as a source delivering coverage, test reports or SBOMs, bound to one project or repository. Issue it from an account that can act — not an auditor."
            }
            (Self::ApiKeysScopesListReportImportHint, Lang::Fr) => {
                "Déposer le rapport de couverture ou de tests d'un pipeline interne, ou le SBOM de son build, pour un dépôt — un chiffre ou un composant qu'une checklist lit, jamais un constat. Jamais accordé par défaut, et insuffisant seul : le gouverneur de la plateforme doit aussi déclarer cette clé comme source livrant de la couverture, des rapports de tests ou des SBOM, liée à un projet ou à un dépôt. Émettez-la depuis un compte qui peut agir — pas un auditeur."
            }
            (Self::ApiKeysScopesListSarifImport, Lang::En) => "SARIF import",
            (Self::ApiKeysScopesListSarifImport, Lang::Fr) => "Import SARIF",
            (Self::ApiKeysScopesListSarifImportHint, Lang::En) => {
                "Deposit an internal tool's SARIF report into a repository's backlog. Never granted by default, and not enough on its own: the platform governor must also declare this key as a SARIF source, bound to one project or repository. Issue it from an account that can act — not an auditor."
            }
            (Self::ApiKeysScopesListSarifImportHint, Lang::Fr) => {
                "Déposer le rapport SARIF d'un outil interne dans le backlog d'un dépôt. Jamais accordé par défaut, et insuffisant seul : le gouverneur de la plateforme doit aussi déclarer cette clé comme source SARIF, liée à un projet ou à un dépôt. Émettez-la depuis un compte qui peut agir — pas un auditeur."
            }
            (Self::ApiKeysScopesListScan, Lang::En) => "Trigger a scan",
            (Self::ApiKeysScopesListScan, Lang::Fr) => "Déclencher un scan",
            (Self::ApiKeysScopesListScanHint, Lang::En) => "Queue a scan on an existing target.",
            (Self::ApiKeysScopesListScanHint, Lang::Fr) => {
                "Mettre en file un scan sur une cible existante."
            }
            (Self::ApiKeysSubtitle, Lang::En) => "The keys that authenticate automated calls.",
            (Self::ApiKeysSubtitle, Lang::Fr) => {
                "Jetons d'authentification programmatique pour pipelines CI/CD et scanners externes."
            }
            (Self::ApiKeysTarget, Lang::En) => "Target",
            (Self::ApiKeysTarget, Lang::Fr) => "Cible",
            (Self::ApiKeysTargetAll, Lang::En) => "All targets",
            (Self::ApiKeysTargetAll, Lang::Fr) => "Toutes les cibles",
            (Self::ApiKeysTargetContainerPrefix, Lang::En) => "Container",
            (Self::ApiKeysTargetContainerPrefix, Lang::Fr) => "Conteneur",
            (Self::ApiKeysTargetLabel, Lang::En) => "Target restriction (optional)",
            (Self::ApiKeysTargetLabel, Lang::Fr) => "Restriction de cible (optionnel)",
            (Self::ApiKeysTargetRepositoryPrefix, Lang::En) => "Repository",
            (Self::ApiKeysTargetRepositoryPrefix, Lang::Fr) => "Dépôt",
            (Self::ApiKeysTitle, Lang::En) => "API keys",
            (Self::ApiKeysTitle, Lang::Fr) => "Clés API",
            (Self::ApiKeysTokenModalDesc, Lang::En) => {
                "Save this token now. For security reasons, it cannot be viewed again."
            }
            (Self::ApiKeysTokenModalDesc, Lang::Fr) => {
                "Conservez précieusement ce jeton. Pour des raisons de sécurité, il ne pourra plus jamais être affiché."
            }
            (Self::ApiKeysTokenModalTitle, Lang::En) => "API Key Created",
            (Self::ApiKeysTokenModalTitle, Lang::Fr) => "Clé API générée",
            (Self::CommonActions, Lang::En) => "Actions",
            (Self::CommonActions, Lang::Fr) => "Actions",
            (Self::CommonActive, Lang::En) => "Active",
            (Self::CommonActive, Lang::Fr) => "Actif",
            (Self::CommonAdd, Lang::En) => "Add",
            (Self::CommonAdd, Lang::Fr) => "Ajouter",
            (Self::CommonClose, Lang::En) => "Close",
            (Self::CommonClose, Lang::Fr) => "Fermer",
            (Self::CommonConfirm, Lang::En) => "Confirm",
            (Self::CommonConfirm, Lang::Fr) => "Confirmer",
            (Self::CommonDelete, Lang::En) => "Delete",
            (Self::CommonDelete, Lang::Fr) => "Supprimer",
            (Self::CommonDisabled, Lang::En) => "Disabled",
            (Self::CommonDisabled, Lang::Fr) => "Désactivé",
            (Self::CommonOptional, Lang::En) => "optional",
            (Self::CommonOptional, Lang::Fr) => "optionnel",
            (Self::MenuApiKeys, Lang::En) => "API keys",
            (Self::MenuApiKeys, Lang::Fr) => "Clés API",
            (Self::MenuSarifSources, Lang::En) => "Declared sources",
            (Self::MenuSarifSources, Lang::Fr) => "Sources déclarées",
            (Self::MenuTeams, Lang::En) => "Teams",
            (Self::MenuTeams, Lang::Fr) => "Équipes",
            (Self::MenuUsers, Lang::En) => "Users",
            (Self::MenuUsers, Lang::Fr) => "Utilisateurs",
            (Self::RolesAdmin, Lang::En) => "Administrator",
            (Self::RolesAdmin, Lang::Fr) => "Administrateur",
            (Self::RolesAuditor, Lang::En) => "Auditor (read-only)",
            (Self::RolesAuditor, Lang::Fr) => "Auditeur (lecture seule)",
            (Self::RolesCiso, Lang::En) => "CISO / Security Lead",
            (Self::RolesCiso, Lang::Fr) => "Responsable Sécurité / CISO",
            (Self::RolesSecurityChampion, Lang::En) => "Security Champion",
            (Self::RolesSecurityChampion, Lang::Fr) => "Référent sécurité",
            (Self::RolesSuperuser, Lang::En) => "Superuser",
            (Self::RolesSuperuser, Lang::Fr) => "Super-administrateur",
            (Self::RolesUser, Lang::En) => "User",
            (Self::RolesUser, Lang::Fr) => "Utilisateur",
            (Self::SarifSourcesAriaRemove, Lang::En) => "Remove source {{slug}}",
            (Self::SarifSourcesAriaRemove, Lang::Fr) => "Retirer la source {{slug}}",
            (Self::SarifSourcesColDeclared, Lang::En) => "Declared",
            (Self::SarifSourcesColDeclared, Lang::Fr) => "Déclarée",
            (Self::SarifSourcesColKey, Lang::En) => "Integration key",
            (Self::SarifSourcesColKey, Lang::Fr) => "Clé d'intégration",
            (Self::SarifSourcesColKinds, Lang::En) => "Delivers",
            (Self::SarifSourcesColKinds, Lang::Fr) => "Livre",
            (Self::SarifSourcesColScope, Lang::En) => "Scope",
            (Self::SarifSourcesColScope, Lang::Fr) => "Portée",
            (Self::SarifSourcesColSlug, Lang::En) => "Slug",
            (Self::SarifSourcesColSlug, Lang::Fr) => "Identifiant",
            (Self::SarifSourcesColState, Lang::En) => "State",
            (Self::SarifSourcesColState, Lang::Fr) => "État",
            (Self::SarifSourcesColTools, Lang::En) => "Tools",
            (Self::SarifSourcesColTools, Lang::Fr) => "Outils",
            (Self::SarifSourcesDeclareBtn, Lang::En) => "Declare a source",
            (Self::SarifSourcesDeclareBtn, Lang::Fr) => "Déclarer une source",
            (Self::SarifSourcesDeclaredNotice, Lang::En) => "{{slug}} declared.",
            (Self::SarifSourcesDeclaredNotice, Lang::Fr) => "{{slug}} déclarée.",
            (Self::SarifSourcesDisableBtn, Lang::En) => "Disable",
            (Self::SarifSourcesDisableBtn, Lang::Fr) => "Désactiver",
            (Self::SarifSourcesDisabled, Lang::En) => "Disabled",
            (Self::SarifSourcesDisabled, Lang::Fr) => "Désactivée",
            (Self::SarifSourcesEnableBtn, Lang::En) => "Enable",
            (Self::SarifSourcesEnableBtn, Lang::Fr) => "Activer",
            (Self::SarifSourcesEnabled, Lang::En) => "Enabled",
            (Self::SarifSourcesEnabled, Lang::Fr) => "Activée",
            (Self::SarifSourcesErrorChange, Lang::En) => "The source could not be changed.",
            (Self::SarifSourcesErrorChange, Lang::Fr) => "La source n'a pas pu être modifiée.",
            (Self::SarifSourcesErrorDeclare, Lang::En) => "The source could not be declared.",
            (Self::SarifSourcesErrorDeclare, Lang::Fr) => "La source n'a pas pu être déclarée.",
            (Self::SarifSourcesErrorLoad, Lang::En) => "Could not load the declared sources.",
            (Self::SarifSourcesErrorLoad, Lang::Fr) => {
                "Impossible de charger les sources déclarées."
            }
            (Self::SarifSourcesFieldName, Lang::En) => "Name",
            (Self::SarifSourcesFieldName, Lang::Fr) => "Nom",
            (Self::SarifSourcesHeaderDeclare, Lang::En) => "Declare a source",
            (Self::SarifSourcesHeaderDeclare, Lang::Fr) => "Déclarer une source",
            (Self::SarifSourcesHeaderRemove, Lang::En) => "Remove the source",
            (Self::SarifSourcesHeaderRemove, Lang::Fr) => "Retirer la source",
            (Self::SarifSourcesInternalOnly, Lang::En) => {
                "Declare only a producer inside the organisation, which already has the code. For SARIF, the tool list is compared with each run's tool.driver.name: a report from any other tool is refused."
            }
            (Self::SarifSourcesInternalOnly, Lang::Fr) => {
                "Ne déclarez qu'un producteur interne à l'organisation, qui a déjà le code. Pour le SARIF, la liste d'outils est comparée au tool.driver.name de chaque run : un rapport d'un autre outil est refusé."
            }
            (Self::SarifSourcesKeyHint, Lang::En) => {
                "One key, one source: the key names the source when it uploads."
            }
            (Self::SarifSourcesKeyHint, Lang::Fr) => {
                "Une clé, une source : la clé désigne la source lorsqu'elle envoie."
            }
            (Self::SarifSourcesKeyPlaceholder, Lang::En) => {
                "Choose a key holding the scopes the chosen kinds need"
            }
            (Self::SarifSourcesKeyPlaceholder, Lang::Fr) => {
                "Choisir une clé portant les portées des types choisis"
            }
            (Self::SarifSourcesKeyRevoked, Lang::En) => "Key revoked",
            (Self::SarifSourcesKeyRevoked, Lang::Fr) => "Clé révoquée",
            (Self::SarifSourcesKindCoverage, Lang::En) => "Coverage",
            (Self::SarifSourcesKindCoverage, Lang::Fr) => "Couverture",
            (Self::SarifSourcesKindSarif, Lang::En) => "SARIF",
            (Self::SarifSourcesKindSarif, Lang::Fr) => "SARIF",
            (Self::SarifSourcesKindSbom, Lang::En) => "Build SBOMs",
            (Self::SarifSourcesKindSbom, Lang::Fr) => "SBOM de build",
            (Self::SarifSourcesKindTestReport, Lang::En) => "Test reports",
            (Self::SarifSourcesKindTestReport, Lang::Fr) => "Rapports de tests",
            (Self::SarifSourcesKindsHint, Lang::En) => {
                "SARIF needs a key holding sarif_import and the tools it may deliver; coverage, test reports and build SBOMs need report_import — figures and components a checklist and the inventory read, never findings."
            }
            (Self::SarifSourcesKindsHint, Lang::Fr) => {
                "Le SARIF exige une clé portant sarif_import et les outils qu'elle peut livrer ; la couverture, les rapports de tests et les SBOM de build exigent report_import — des chiffres et des composants que lisent une checklist et l'inventaire, jamais des constats."
            }
            (Self::SarifSourcesNoKey, Lang::En) => {
                "No usable key holds the scopes the chosen kinds need — sarif_import for SARIF, report_import for coverage, test reports and build SBOMs. Issue one on the API keys screen, from an account that can act."
            }
            (Self::SarifSourcesNoKey, Lang::Fr) => {
                "Aucune clé utilisable ne porte les portées qu'exigent les types choisis — sarif_import pour le SARIF, report_import pour la couverture, les rapports de tests et les SBOM de build. Émettez-en une sur l'écran des clés d'API, depuis un compte qui peut agir."
            }
            (Self::SarifSourcesNoKind, Lang::En) => "Choose at least one kind of report.",
            (Self::SarifSourcesNoKind, Lang::Fr) => "Choisissez au moins un type de rapport.",
            (Self::SarifSourcesNone, Lang::En) => "No source declared.",
            (Self::SarifSourcesNone, Lang::Fr) => "Aucune source déclarée.",
            (Self::SarifSourcesRemoveConsequence, Lang::En) => {
                "{{slug}} will no longer be able to import. What it imported stays — issues, coverage and test reports — and keeps {{slug}} as its source."
            }
            (Self::SarifSourcesRemoveConsequence, Lang::Fr) => {
                "{{slug}} ne pourra plus importer. Ce qu'elle a importé reste — constats, couverture et rapports de tests — et garde {{slug}} comme source."
            }
            (Self::SarifSourcesRemovedNotice, Lang::En) => "{{slug}} removed.",
            (Self::SarifSourcesRemovedNotice, Lang::Fr) => "{{slug}} retirée.",
            (Self::SarifSourcesScopeHint, Lang::En) => {
                "Exactly one scope — a project or a repository, never the whole estate."
            }
            (Self::SarifSourcesScopeHint, Lang::Fr) => {
                "Exactement une portée — un projet ou un dépôt, jamais tout le parc."
            }
            (Self::SarifSourcesScopePlaceholder, Lang::En) => "Choose",
            (Self::SarifSourcesScopePlaceholder, Lang::Fr) => "Choisir",
            (Self::SarifSourcesScopeProject, Lang::En) => "Project",
            (Self::SarifSourcesScopeProject, Lang::Fr) => "Projet",
            (Self::SarifSourcesScopeProjectNamed, Lang::En) => "Project {{name}}",
            (Self::SarifSourcesScopeProjectNamed, Lang::Fr) => "Projet {{name}}",
            (Self::SarifSourcesScopeRepository, Lang::En) => "Repository",
            (Self::SarifSourcesScopeRepository, Lang::Fr) => "Dépôt",
            (Self::SarifSourcesScopeRepositoryNamed, Lang::En) => "Repository {{name}}",
            (Self::SarifSourcesScopeRepositoryNamed, Lang::Fr) => "Dépôt {{name}}",
            (Self::SarifSourcesSlugHint, Lang::En) => {
                "Part of every imported issue's identity: name the producer, not the key. Declaring the same slug again with a new key continues the same backlog."
            }
            (Self::SarifSourcesSlugHint, Lang::Fr) => {
                "Fait partie de l'identité de chaque issue importée : nommez le producteur, pas la clé. Redéclarer le même identifiant avec une nouvelle clé prolonge le même backlog."
            }
            (Self::SarifSourcesSlugPlaceholder, Lang::En) => "payments-ci",
            (Self::SarifSourcesSlugPlaceholder, Lang::Fr) => "payments-ci",
            (Self::SarifSourcesSubtitle, Lang::En) => {
                "The internal tools allowed to deposit reports for a repository — SARIF into its backlog, coverage and test reports as figures a checklist reads. An on-premise SonarQube, your own CI; never a hosted service outside the organisation. Only the platform governor declares one."
            }
            (Self::SarifSourcesSubtitle, Lang::Fr) => {
                "Les outils internes autorisés à déposer des rapports pour un dépôt — du SARIF dans son backlog, de la couverture et des rapports de tests comme chiffres qu'une checklist lit. Un SonarQube sur site, votre propre CI ; jamais un service hébergé hors de l'organisation. Seul le gouverneur de la plateforme en déclare une."
            }
            (Self::SarifSourcesTitle, Lang::En) => "Declared sources",
            (Self::SarifSourcesTitle, Lang::Fr) => "Sources déclarées",
            (Self::SarifSourcesToolsHint, Lang::En) => {
                "Separated by commas, compared without regard to case."
            }
            (Self::SarifSourcesToolsHint, Lang::Fr) => {
                "Séparés par des virgules, comparés sans tenir compte de la casse."
            }
            (Self::SarifSourcesToolsPlaceholder, Lang::En) => "Semgrep OSS, SonarQube",
            (Self::SarifSourcesToolsPlaceholder, Lang::Fr) => "Semgrep OSS, SonarQube",
            (Self::SarifSourcesUploadHint, Lang::En) => {
                "A source uploads with its key — SARIF to POST /api/v1/repositories/{id}/sarif-imports, coverage to …/coverage-imports, test reports to …/test-report-imports; a session cannot import."
            }
            (Self::SarifSourcesUploadHint, Lang::Fr) => {
                "Une source dépose avec sa clé — le SARIF par POST /api/v1/repositories/{id}/sarif-imports, la couverture par …/coverage-imports, les rapports de tests par …/test-report-imports ; une session ne peut pas importer."
            }
            (Self::TeamsAccess, Lang::En) => "Access",
            (Self::TeamsAccess, Lang::Fr) => "Accès",
            (Self::TeamsAriaDelete, Lang::En) => "Delete {{name}}",
            (Self::TeamsAriaDelete, Lang::Fr) => "Supprimer {{name}}",
            (Self::TeamsAriaRename, Lang::En) => "Rename {{name}}",
            (Self::TeamsAriaRename, Lang::Fr) => "Renommer {{name}}",
            (Self::TeamsColMembers, Lang::En) => "Members",
            (Self::TeamsColMembers, Lang::Fr) => "Membres",
            (Self::TeamsColNotifications, Lang::En) => "Notifications",
            (Self::TeamsColNotifications, Lang::Fr) => "Notifications",
            (Self::TeamsColTargets, Lang::En) => "Targets",
            (Self::TeamsColTargets, Lang::Fr) => "Cibles",
            (Self::TeamsColTeam, Lang::En) => "Team",
            (Self::TeamsColTeam, Lang::Fr) => "Équipe",
            (Self::TeamsCreateTeam, Lang::En) => "Create Team",
            (Self::TeamsCreateTeam, Lang::Fr) => "Créer une équipe",
            (Self::TeamsDeleteConsequenceOne, Lang::En) => {
                "and its access go together: its {{count}} member immediately loses {{targets}}, unless something else grants that access."
            }
            (Self::TeamsDeleteConsequenceOne, Lang::Fr) => {
                "et ses accès disparaissent ensemble : {{count}} membre perd immédiatement l'accès {{targets}}, sauf si autre chose le lui accorde."
            }
            (Self::TeamsDeleteConsequenceOther, Lang::En) => {
                "and its access go together: its {{count}} members immediately lose {{targets}}, unless something else grants that access."
            }
            (Self::TeamsDeleteConsequenceOther, Lang::Fr) => {
                "et ses accès disparaissent ensemble : ses {{count}} membres perdent immédiatement l'accès {{targets}}, sauf si autre chose le leur accorde."
            }
            (Self::TeamsDeleteConsequenceTargetsOne, Lang::En) => "the {{count}} target it owned",
            (Self::TeamsDeleteConsequenceTargetsOne, Lang::Fr) => {
                "à {{count}} cible qu'elle possédait"
            }
            (Self::TeamsDeleteConsequenceTargetsOther, Lang::En) => {
                "the {{count}} targets it owned"
            }
            (Self::TeamsDeleteConsequenceTargetsOther, Lang::Fr) => {
                "aux {{count}} cibles qu'elle possédait"
            }
            (Self::TeamsDeleteHeader, Lang::En) => "Delete this team?",
            (Self::TeamsDeleteHeader, Lang::Fr) => "Supprimer cette équipe ?",
            (Self::TeamsEmpty, Lang::En) => {
                "No team yet. Until a target belongs to one, visibility is decided account by account."
            }
            (Self::TeamsEmpty, Lang::Fr) => {
                "Aucune équipe pour l'instant. Tant qu'une cible n'appartient à aucune, la visibilité se décide compte par compte."
            }
            (Self::TeamsErrorDelete, Lang::En) => "Could not delete the team.",
            (Self::TeamsErrorDelete, Lang::Fr) => "Impossible de supprimer l'équipe.",
            (Self::TeamsErrorLoad, Lang::En) => "Could not load the teams.",
            (Self::TeamsErrorLoad, Lang::Fr) => "Impossible de charger les équipes.",
            (Self::TeamsErrorReadMembers, Lang::En) => "Could not read the current membership.",
            (Self::TeamsErrorReadMembers, Lang::Fr) => "Impossible de lire les membres actuels.",
            (Self::TeamsErrorSave, Lang::En) => "Could not save the team.",
            (Self::TeamsErrorSave, Lang::Fr) => "Impossible d'enregistrer l'équipe.",
            (Self::TeamsErrorSaveMembers, Lang::En) => "Could not save the membership.",
            (Self::TeamsErrorSaveMembers, Lang::Fr) => "Impossible d'enregistrer les membres.",
            (Self::TeamsGlobalWebhook, Lang::En) => "global webhook",
            (Self::TeamsGlobalWebhook, Lang::Fr) => "webhook global",
            (Self::TeamsGrantsNothing, Lang::En) => "grants nothing",
            (Self::TeamsGrantsNothing, Lang::Fr) => "n'accorde rien",
            (Self::TeamsHeaderAccess, Lang::En) => "Access — {{name}}",
            (Self::TeamsHeaderAccess, Lang::Fr) => "Accès — {{name}}",
            (Self::TeamsHeaderCreate, Lang::En) => "Create a team",
            (Self::TeamsHeaderCreate, Lang::Fr) => "Créer une équipe",
            (Self::TeamsHeaderRename, Lang::En) => "Rename the team",
            (Self::TeamsHeaderRename, Lang::Fr) => "Renommer l'équipe",
            (Self::TeamsMembersHint, Lang::En) => {
                "An administrator is never restricted, so adding one changes nothing for them."
            }
            (Self::TeamsMembersHint, Lang::Fr) => {
                "Un administrateur n'est jamais restreint : l'ajouter ne change rien pour lui."
            }
            (Self::TeamsNobodyYet, Lang::En) => "Nobody yet",
            (Self::TeamsNobodyYet, Lang::Fr) => "Personne pour l'instant",
            (Self::TeamsOwnChannel, Lang::En) => "own channel",
            (Self::TeamsOwnChannel, Lang::Fr) => "canal propre",
            (Self::TeamsSubtitle, Lang::En) => {
                "Group monitored targets and delegate visibility by team."
            }
            (Self::TeamsSubtitle, Lang::Fr) => {
                "Regrouper les cibles surveillées et déléguer la visibilité par équipe."
            }
            (Self::TeamsTargetsHint, Lang::En) => {
                "Every member sees each of these, and only administrators can change the list. A project covers the repositories filed in it at the time of each request, those filed later included."
            }
            (Self::TeamsTargetsHint, Lang::Fr) => {
                "Chaque membre voit chacune de ces cibles, et seuls les administrateurs peuvent modifier la liste. Un projet couvre les dépôts qui y sont rangés au moment de chaque requête, y compris ceux rangés plus tard."
            }
            (Self::TeamsTitle, Lang::En) => "Teams & Target Assignment",
            (Self::TeamsTitle, Lang::Fr) => "Équipes & Attribution des cibles",
            (Self::UsersAccessFor, Lang::En) => "Visibility of",
            (Self::UsersAccessFor, Lang::Fr) => "Visibilité de",
            (Self::UsersAccessHelp, Lang::En) => {
                "This account sees these targets, plus those of its teams — the two sets add up. No target ticked means it sees nothing. A project covers the repositories filed in it at the time of each request, those filed later included."
            }
            (Self::UsersAccessHelp, Lang::Fr) => {
                "Ce compte voit ces cibles, plus celles de ses équipes — les deux ensembles s'additionnent. Aucune cible cochée veut dire qu'il ne voit rien. Un projet couvre les dépôts qui y sont rangés au moment de chaque requête, y compris ceux rangés plus tard."
            }
            (Self::UsersAccessNone, Lang::En) => "None",
            (Self::UsersAccessNone, Lang::Fr) => "Aucune",
            (Self::UsersAccessReadFailed, Lang::En) => {
                "This account's current targets could not be read."
            }
            (Self::UsersAccessReadFailed, Lang::Fr) => {
                "Les cibles actuelles de ce compte n'ont pas pu être lues."
            }
            (Self::UsersAccessRoleGlobal, Lang::En) => {
                "This role sees the whole estate without any assignment — the counterpart of its right to read governance. Ticking targets here will change nothing for it."
            }
            (Self::UsersAccessRoleGlobal, Lang::Fr) => {
                "Ce rôle voit tout le parc sans affectation — c'est la contrepartie de son droit de lire la gouvernance. Cocher des cibles ici ne changera rien pour lui."
            }
            (Self::UsersAccessSaveFailed, Lang::En) => "The targets could not be saved.",
            (Self::UsersAccessSaveFailed, Lang::Fr) => "Les cibles n'ont pas pu être enregistrées.",
            (Self::UsersAddUser, Lang::En) => "Create User Account",
            (Self::UsersAddUser, Lang::Fr) => "Créer un utilisateur",
            (Self::UsersAriaDelete, Lang::En) => "Delete {{name}}",
            (Self::UsersAriaDelete, Lang::Fr) => "Supprimer {{name}}",
            (Self::UsersAriaDisable, Lang::En) => "Disable {{name}}",
            (Self::UsersAriaDisable, Lang::Fr) => "Désactiver {{name}}",
            (Self::UsersAriaEditEmail, Lang::En) => "Change the e-mail address of {{name}}",
            (Self::UsersAriaEditEmail, Lang::Fr) => "Modifier l’adresse e-mail de {{name}}",
            (Self::UsersAriaLiftRequirement, Lang::En) => {
                "Lift the password-change requirement of {{name}}"
            }
            (Self::UsersAriaLiftRequirement, Lang::Fr) => {
                "Lever l'obligation de changer de mot de passe de {{name}}"
            }
            (Self::UsersAriaReenable, Lang::En) => "Re-enable {{name}}",
            (Self::UsersAriaReenable, Lang::Fr) => "Réactiver {{name}}",
            (Self::UsersAriaResetPassword, Lang::En) => "Reset the password of {{name}}",
            (Self::UsersAriaResetPassword, Lang::Fr) => "Réinitialiser le mot de passe de {{name}}",
            (Self::UsersAriaResetSecondFactor, Lang::En) => "Reset the second factor of {{name}}",
            (Self::UsersAriaResetSecondFactor, Lang::Fr) => {
                "Réinitialiser le second facteur de {{name}}"
            }
            (Self::UsersColCreated, Lang::En) => "Created",
            (Self::UsersColCreated, Lang::Fr) => "Créé le",
            (Self::UsersColSessions, Lang::En) => "Sessions",
            (Self::UsersColSessions, Lang::Fr) => "Sessions",
            (Self::UsersColState, Lang::En) => "State",
            (Self::UsersColState, Lang::Fr) => "État",
            (Self::UsersCreateHeader, Lang::En) => "Create an account",
            (Self::UsersCreateHeader, Lang::Fr) => "Créer un compte",
            (Self::UsersDeleteConsequence, Lang::En) => {
                "and its sessions will be deleted. This is permanent."
            }
            (Self::UsersDeleteConsequence, Lang::Fr) => {
                "et ses sessions seront supprimées. C'est définitif."
            }
            (Self::UsersDeleteHeader, Lang::En) => "Delete this account?",
            (Self::UsersDeleteHeader, Lang::Fr) => "Supprimer ce compte ?",
            (Self::UsersDisplayName, Lang::En) => "Display name",
            (Self::UsersDisplayName, Lang::Fr) => "Nom affiché",
            (Self::UsersEmail, Lang::En) => "E-mail address",
            (Self::UsersEmail, Lang::Fr) => "Adresse e-mail",
            (Self::UsersEmailChangeHint, Lang::En) => {
                "Where checklist contact reminders are mailed. Leave it empty to clear it."
            }
            (Self::UsersEmailChangeHint, Lang::Fr) => {
                "L’adresse où sont envoyés les rappels aux contacts des checklists. Laissez le champ vide pour l’effacer."
            }
            (Self::UsersEmailHeader, Lang::En) => "Change the e-mail address",
            (Self::UsersEmailHeader, Lang::Fr) => "Modifier l’adresse e-mail",
            (Self::UsersEmailHint, Lang::En) => "Where checklist contact reminders are mailed.",
            (Self::UsersEmailHint, Lang::Fr) => {
                "L’adresse où sont envoyés les rappels aux contacts des checklists."
            }
            (Self::UsersEmailManagedByDirectory, Lang::En) => {
                "The SCIM directory writes this account and would replace its address at its next synchronisation: change it in the directory."
            }
            (Self::UsersEmailManagedByDirectory, Lang::Fr) => {
                "L’annuaire SCIM écrit ce compte et remplacerait son adresse à sa prochaine synchronisation : modifiez-la dans l’annuaire."
            }
            (Self::UsersEmpty, Lang::En) => "No account.",
            (Self::UsersEmpty, Lang::Fr) => "Aucun compte.",
            (Self::UsersErrorCreate, Lang::En) => "Could not create this account.",
            (Self::UsersErrorCreate, Lang::Fr) => "Impossible de créer ce compte.",
            (Self::UsersErrorDelete, Lang::En) => "The deletion failed.",
            (Self::UsersErrorDelete, Lang::Fr) => "La suppression a échoué.",
            (Self::UsersErrorEmail, Lang::En) => "The e-mail address could not be saved.",
            (Self::UsersErrorEmail, Lang::Fr) => "L’adresse e-mail n’a pas pu être enregistrée.",
            (Self::UsersErrorLift, Lang::En) => "The requirement could not be lifted.",
            (Self::UsersErrorLift, Lang::Fr) => "L'obligation n'a pas pu être levée.",
            (Self::UsersErrorLoad, Lang::En) => "Could not load the account list.",
            (Self::UsersErrorLoad, Lang::Fr) => "Impossible de charger la liste des comptes.",
            (Self::UsersErrorOperation, Lang::En) => "The operation failed.",
            (Self::UsersErrorOperation, Lang::Fr) => "L'opération a échoué.",
            (Self::UsersErrorReset, Lang::En) => "The reset failed.",
            (Self::UsersErrorReset, Lang::Fr) => "La réinitialisation a échoué.",
            (Self::UsersErrorSecondFactor, Lang::En) => "The second factor could not be reset.",
            (Self::UsersErrorSecondFactor, Lang::Fr) => {
                "Le second facteur n'a pas pu être réinitialisé."
            }
            (Self::UsersInitialPassword, Lang::En) => "Initial password",
            (Self::UsersInitialPassword, Lang::Fr) => "Mot de passe initial",
            (Self::UsersInitialPasswordHint, Lang::En) => {
                "At least 12 characters; not one of the most common passwords, nor the username or the product's name with only digits or symbols added. Shown because you have to pass it on: it stands in for a one-time pass, and the account will have to change it at first sign-in."
            }
            (Self::UsersInitialPasswordHint, Lang::Fr) => {
                "Au moins 12 caractères ; pas l'un des mots de passe les plus courants, ni le nom d'utilisateur ou le nom du produit avec seulement des chiffres ou des symboles ajoutés. Affiché parce que vous devez le transmettre : il tient lieu de code à usage unique, et le compte devra le changer à sa première connexion."
            }
            (Self::UsersLift, Lang::En) => "Lift",
            (Self::UsersLift, Lang::Fr) => "Lever",
            (Self::UsersLiftConsequence, Lang::En) => {
                "{{name}} signs in through the identity provider: the password it was given stops working, and its open sessions close — it signs in again through the provider. The audit log records who lifted it."
            }
            (Self::UsersLiftConsequence, Lang::Fr) => {
                "{{name}} se connecte par le fournisseur d'identité : le mot de passe qu'il a reçu cesse de fonctionner et ses sessions ouvertes se ferment — il se reconnecte par le fournisseur. Le journal d'audit enregistre qui l'a levée."
            }
            (Self::UsersLiftHeader, Lang::En) => "Lift the password-change requirement?",
            (Self::UsersLiftHeader, Lang::Fr) => "Lever l'obligation de changer de mot de passe ?",
            (Self::UsersMustChangeItsPassword, Lang::En) => "Must change its password",
            (Self::UsersMustChangeItsPassword, Lang::Fr) => "Doit changer son mot de passe",
            (Self::UsersReset, Lang::En) => "Reset",
            (Self::UsersReset, Lang::Fr) => "Réinitialiser",
            (Self::UsersResetHeader, Lang::En) => "Reset the password",
            (Self::UsersResetHeader, Lang::Fr) => "Réinitialiser le mot de passe",
            (Self::UsersResetHint, Lang::En) => {
                "The account will have to change it at its next sign-in."
            }
            (Self::UsersResetHint, Lang::Fr) => {
                "Le compte devra le changer à sa prochaine connexion."
            }
            (Self::UsersResetNewPasswordFor, Lang::En) => "New password for",
            (Self::UsersResetNewPasswordFor, Lang::Fr) => "Nouveau mot de passe pour",
            (Self::UsersRole, Lang::En) => "Role",
            (Self::UsersRole, Lang::Fr) => "Rôle",
            (Self::UsersSecondFactorConsequence, Lang::En) => {
                "{{name}} signs in with its password alone until it enrols a new second factor, and its open sessions close. Its API keys stay: if the account may be compromised, reset its password too. The audit log records who reset it."
            }
            (Self::UsersSecondFactorConsequence, Lang::Fr) => {
                "{{name}} se connecte avec son seul mot de passe jusqu'à ce qu'il enrôle un nouveau second facteur, et ses sessions ouvertes se ferment. Ses clés d'API restent : si le compte a pu être compromis, réinitialisez aussi son mot de passe. Le journal d'audit consigne qui l'a réinitialisé."
            }
            (Self::UsersSecondFactorHeader, Lang::En) => "Reset the second factor?",
            (Self::UsersSecondFactorHeader, Lang::Fr) => "Réinitialiser le second facteur ?",
            (Self::UsersSecondFactorReset, Lang::En) => "Reset",
            (Self::UsersSecondFactorReset, Lang::Fr) => "Réinitialiser",
            (Self::UsersSubtitle, Lang::En) => "Manage user accounts, RBAC roles and permissions.",
            (Self::UsersSubtitle, Lang::Fr) => {
                "Gestion des comptes d'accès, rôles RBAC et autorisations."
            }
            (Self::UsersTargetImage, Lang::En) => "Image",
            (Self::UsersTargetImage, Lang::Fr) => "Image",
            (Self::UsersTargetProject, Lang::En) => "Project",
            (Self::UsersTargetProject, Lang::Fr) => "Projet",
            (Self::UsersTargetRepository, Lang::En) => "Repository",
            (Self::UsersTargetRepository, Lang::Fr) => "Dépôt",
            (Self::UsersTitle, Lang::En) => "User Management",
            (Self::UsersTitle, Lang::Fr) => "Gestion des utilisateurs",
            (Self::UsersUsername, Lang::En) => "Username",
            (Self::UsersUsername, Lang::Fr) => "Nom d'utilisateur",
            (Self::UsersYou, Lang::En) => "you",
            (Self::UsersYou, Lang::Fr) => "vous",
            (Self::MenuContainers, Lang::En) => "Containers",
            (Self::MenuContainers, Lang::Fr) => "Conteneurs",
            (Self::RepositoriesAddBtn, Lang::En) => "Add Repository",
            (Self::RepositoriesAddBtn, Lang::Fr) => "Ajouter un dépôt",
            (Self::RepositoriesHeaderAdd, Lang::En) => "Add a repository",
            (Self::RepositoriesHeaderAdd, Lang::Fr) => "Ajouter un dépôt",
            (Self::RepositoriesHeaderEdit, Lang::En) => "Edit this repository",
            (Self::RepositoriesHeaderEdit, Lang::Fr) => "Modifier ce dépôt",
            (Self::RepositoriesUrlHint, Lang::En) => "https://…, ssh://… or git@host:path",
            (Self::RepositoriesUrlHint, Lang::Fr) => "https://…, ssh://… ou git@hôte:chemin",
            (Self::RepositoriesUrlCarriesSecret, Lang::En) => {
                "This URL carries a password or token. A new repository with credentials in its URL is refused: create an HTTPS token for this host and use the URL without them."
            }
            (Self::RepositoriesUrlCarriesSecret, Lang::Fr) => {
                "Cette URL contient un mot de passe ou un jeton. Un nouveau dépôt dont l’URL porte des identifiants est refusé : créez un jeton HTTPS pour cet hôte et utilisez l’URL sans eux."
            }
            (Self::RepositoriesNameLabel, Lang::En) => "Display name",
            (Self::RepositoriesNameLabel, Lang::Fr) => "Nom affiché",
            (Self::RepositoriesSubpathLabel, Lang::En) => "Sub-path",
            (Self::RepositoriesSubpathLabel, Lang::Fr) => "Sous-chemin",
            (Self::RepositoriesSubpathHintBefore, Lang::En) => {
                "The directory to analyse, when only part of the repository is a project. Leave empty for the whole thing."
            }
            (Self::RepositoriesSubpathHintBefore, Lang::Fr) => {
                "Le répertoire à analyser, quand seule une partie du dépôt est un projet. Laissez vide pour l'ensemble."
            }
            (Self::RepositoriesAgentLabel, Lang::En) => "Required agent",
            (Self::RepositoriesAgentLabel, Lang::Fr) => "Agent requis",
            (Self::RepositoriesAgentHint, Lang::En) => {
                "The label an agent must carry to scan this target — and therefore to receive its deployment key. Left empty, any agent may take it."
            }
            (Self::RepositoriesAgentHint, Lang::Fr) => {
                "L'étiquette qu'un agent doit porter pour analyser cette cible — et donc pour recevoir sa clé de déploiement. Laissée vide, n'importe quel agent peut la prendre."
            }
            (Self::RepositoriesTargetTier, Lang::En) => "Business Criticality Tier",
            (Self::RepositoriesTargetTier, Lang::Fr) => "Palier de criticité métier",
            (Self::RepositoriesTierOption1, Lang::En) => {
                "🔴 Tier 1 — Mission Critical (SLA: Critical 3d | High 14d)"
            }
            (Self::RepositoriesTierOption1, Lang::Fr) => {
                "🔴 Palier 1 — Vital (SLA : critique 3 j | élevée 14 j)"
            }
            (Self::RepositoriesTierOption2, Lang::En) => {
                "🟡 Tier 2 — Business Operational (SLA: Critical 14d | High 30d)"
            }
            (Self::RepositoriesTierOption2, Lang::Fr) => {
                "🟡 Palier 2 — Opérationnel (SLA : critique 14 j | élevée 30 j)"
            }
            (Self::RepositoriesTierOption3, Lang::En) => {
                "🟢 Tier 3 — Internal / Lab (SLA: Critical 30d | High 60d)"
            }
            (Self::RepositoriesTierOption3, Lang::Fr) => {
                "🟢 Palier 3 — Interne / labo (SLA : critique 30 j | élevée 60 j)"
            }
            (Self::RepositoriesTier1Badge, Lang::En) => "Tier 1 · Mission Critical",
            (Self::RepositoriesTier1Badge, Lang::Fr) => "Palier 1 · Vital",
            (Self::RepositoriesTier2Badge, Lang::En) => "Tier 2 · Operational",
            (Self::RepositoriesTier2Badge, Lang::Fr) => "Palier 2 · Opérationnel",
            (Self::RepositoriesTier3Badge, Lang::En) => "Tier 3 · Internal",
            (Self::RepositoriesTier3Badge, Lang::Fr) => "Palier 3 · Interne",
            (Self::RepositoriesCredentialLabel, Lang::En) => "Clone credential",
            (Self::RepositoriesCredentialLabel, Lang::Fr) => "Identifiant de clonage",
            (Self::RepositoriesCredentialNone, Lang::En) => {
                "None — public repository, or this machine’s own configuration"
            }
            (Self::RepositoriesCredentialNone, Lang::Fr) => {
                "Aucun — dépôt public, ou configuration propre à cette machine"
            }
            (Self::RepositoriesCredentialSsh, Lang::En) => "SSH key",
            (Self::RepositoriesCredentialSsh, Lang::Fr) => "Clé SSH",
            (Self::RepositoriesCredentialHttps, Lang::En) => "HTTPS token",
            (Self::RepositoriesCredentialHttps, Lang::Fr) => "Jeton HTTPS",
            (Self::RepositoriesSshKeyLabel, Lang::En) => "Deployment key",
            (Self::RepositoriesSshKeyLabel, Lang::Fr) => "Clé de déploiement",
            (Self::RepositoriesHttpsTokenLabel, Lang::En) => "HTTPS token",
            (Self::RepositoriesHttpsTokenLabel, Lang::Fr) => "Jeton HTTPS",
            (Self::RepositoriesHttpsTokenPlaceholder, Lang::En) => "Choose a token",
            (Self::RepositoriesHttpsTokenPlaceholder, Lang::Fr) => "Choisir un jeton",
            (Self::RepositoriesHttpsTokenHint, Lang::En) => {
                "Only the tokens bound to this URL’s host are offered: a token is never sent to another host."
            }
            (Self::RepositoriesHttpsTokenHint, Lang::Fr) => {
                "Seuls les jetons liés à l’hôte de cette URL sont proposés : un jeton n’est jamais envoyé à un autre hôte."
            }
            (Self::RepositoriesDeleteConfirm, Lang::En) => "Delete this repository?",
            (Self::RepositoriesDeleteConfirm, Lang::Fr) => "Supprimer ce dépôt ?",
            (Self::RepositoriesErrorAdd, Lang::En) => "Could not add this repository.",
            (Self::RepositoriesErrorAdd, Lang::Fr) => "Impossible d'ajouter ce dépôt.",
            (Self::RepositoriesErrorSave, Lang::En) => "Could not save this repository.",
            (Self::RepositoriesErrorSave, Lang::Fr) => "Impossible d'enregistrer ce dépôt.",
            (Self::RepositoriesErrorDelete, Lang::En) => "The deletion failed.",
            (Self::RepositoriesErrorDelete, Lang::Fr) => "La suppression a échoué.",
            (Self::RepositoriesErrorScan, Lang::En) => "Could not queue this scan.",
            (Self::RepositoriesErrorScan, Lang::Fr) => {
                "Impossible de mettre cette analyse en file."
            }
            (Self::RepositoriesScanQueued, Lang::En) => {
                "Scan queued for {{name}}. It will start as soon as a worker is available."
            }
            (Self::RepositoriesScanQueued, Lang::Fr) => {
                "Analyse mise en file pour {{name}}. Elle démarrera dès qu'un worker sera disponible."
            }
            (Self::RepositoriesAriaEdit, Lang::En) => "Edit {{name}}",
            (Self::RepositoriesAriaEdit, Lang::Fr) => "Modifier {{name}}",
            (Self::RepositoriesAriaDelete, Lang::En) => "Delete {{name}}",
            (Self::RepositoriesAriaDelete, Lang::Fr) => "Supprimer {{name}}",
            (Self::RepositoriesAriaScan, Lang::En) => "Run a scan of {{name}}",
            (Self::RepositoriesAriaScan, Lang::Fr) => "Lancer un scan de {{name}}",
            (Self::RepositoriesOutstanding, Lang::En) => "{{count}} outstanding",
            (Self::RepositoriesOutstanding, Lang::Fr) => "{{count}} en cours",
            (Self::RepositoriesNothingOutstanding, Lang::En) => "nothing outstanding",
            (Self::RepositoriesNothingOutstanding, Lang::Fr) => "rien en cours",
            (Self::RepositoriesProject, Lang::En) => "Project:",
            (Self::RepositoriesProject, Lang::Fr) => "Projet :",
            (Self::ContainersTitle, Lang::En) => "Container Images",
            (Self::ContainersTitle, Lang::Fr) => "Images Conteneurs",
            (Self::ContainersAddBtn, Lang::En) => "Add Container Image",
            (Self::ContainersAddBtn, Lang::Fr) => "Ajouter un conteneur",
            (Self::ContainersHeaderAdd, Lang::En) => "Add an image",
            (Self::ContainersHeaderAdd, Lang::Fr) => "Ajouter une image",
            (Self::ContainersHeaderEdit, Lang::En) => "Edit this image",
            (Self::ContainersHeaderEdit, Lang::Fr) => "Modifier cette image",
            (Self::ContainersEmpty, Lang::En) => "No monitored image.",
            (Self::ContainersEmpty, Lang::Fr) => "Aucune image surveillée.",
            (Self::ContainersLoadFailed, Lang::En) => "Could not load the container list.",
            (Self::ContainersLoadFailed, Lang::Fr) => {
                "Impossible de charger la liste des conteneurs."
            }
            (Self::ContainersSaveFailed, Lang::En) => "Could not save this image.",
            (Self::ContainersSaveFailed, Lang::Fr) => "Impossible d’enregistrer cette image.",
            (Self::ContainersAddFailed, Lang::En) => "Could not add this image.",
            (Self::ContainersAddFailed, Lang::Fr) => "Impossible d’ajouter cette image.",
            (Self::ContainersDeleteFailed, Lang::En) => "The deletion failed.",
            (Self::ContainersDeleteFailed, Lang::Fr) => "La suppression a échoué.",
            (Self::ContainersRegistry, Lang::En) => "Registry",
            (Self::ContainersRegistry, Lang::Fr) => "Registre",
            (Self::ContainersRegistryHint, Lang::En) => "Empty for the default registry.",
            (Self::ContainersRegistryHint, Lang::Fr) => "Vide pour le registre par défaut.",
            (Self::ContainersImageNameLabel, Lang::En) => "Image name",
            (Self::ContainersImageNameLabel, Lang::Fr) => "Nom de l'image",
            (Self::ContainersTag, Lang::En) => "Tag",
            (Self::ContainersTag, Lang::Fr) => "Tag",
            (Self::ContainersTagHint, Lang::En) => {
                "A tag, or a \"sha256:…\" digest to pin the version that gets scanned."
            }
            (Self::ContainersTagHint, Lang::Fr) => {
                "Un tag, ou un condensé « sha256:… » pour figer la version analysée."
            }
            (Self::ContainersDeleteHeader, Lang::En) => "Delete this image?",
            (Self::ContainersDeleteHeader, Lang::Fr) => "Supprimer cette image ?",
            (Self::ContainersScanQueued, Lang::En) => {
                "Scan queued for {{reference}}. It will start as soon as a worker is available."
            }
            (Self::ContainersScanQueued, Lang::Fr) => {
                "Analyse mise en file pour {{reference}}. Elle démarrera dès qu’un worker sera disponible."
            }
            (Self::ContainersAriaEdit, Lang::En) => "Edit {{name}}",
            (Self::ContainersAriaEdit, Lang::Fr) => "Modifier {{name}}",
            (Self::ContainersAriaDelete, Lang::En) => "Delete {{name}}",
            (Self::ContainersAriaDelete, Lang::Fr) => "Supprimer {{name}}",
            (Self::ContainersAriaScan, Lang::En) => "Run a scan of {{name}}",
            (Self::ContainersAriaScan, Lang::Fr) => "Lancer un scan de {{name}}",
            (Self::ContainersScanQueueFailed, Lang::En) => "Could not queue this scan.",
            (Self::ContainersScanQueueFailed, Lang::Fr) => {
                "Impossible de mettre cette analyse en file."
            }
            (Self::ScheduleIntervalLabel, Lang::En) => "Interval between scans (minutes)",
            (Self::ScheduleIntervalLabel, Lang::Fr) => "Intervalle entre deux scans (minutes)",
            (Self::ScheduleIntervalHint, Lang::En) => {
                "Counted from the last scheduled round, so it drifts: use a cron expression when the hour matters. Zero or empty: the installation's default."
            }
            (Self::ScheduleIntervalHint, Lang::Fr) => {
                "Compté à partir du dernier passage programmé, il dérive : préférez une expression cron si l'heure compte. Zéro ou vide : le défaut de l'installation."
            }
            (Self::ScheduleCronLabel, Lang::En) => "Cron expression",
            (Self::ScheduleCronLabel, Lang::Fr) => "Expression cron",
            (Self::ScheduleCronHint, Lang::En) => {
                "Five fields — minute, hour, day of month, month, day of week. 0 2 * * * is every day at 02:00, 0 */6 * * * every six hours. The server refuses an expression it cannot read, so a mistake here is reported rather than saved."
            }
            (Self::ScheduleCronHint, Lang::Fr) => {
                "Cinq champs — minute, heure, jour du mois, mois, jour de la semaine. 0 2 * * * correspond à chaque jour à 02h00, 0 */6 * * * toutes les 6 heures. Les erreurs sont signalées immédiatement."
            }
            (Self::ScheduleManualOnlyLabel, Lang::En) => "Manual only — never rescan automatically",
            (Self::ScheduleManualOnlyLabel, Lang::Fr) => {
                "Manuel uniquement — jamais de réanalyse automatique"
            }
            (Self::ScheduleLabelManual, Lang::En) => "manual only",
            (Self::ScheduleLabelManual, Lang::Fr) => "manuel uniquement",
            (Self::ScheduleLabelCron, Lang::En) => "cron {{cron}}",
            (Self::ScheduleLabelCron, Lang::Fr) => "cron {{cron}}",
            (Self::ScheduleEveryMinutes, Lang::En) => "every {{n}} min",
            (Self::ScheduleEveryMinutes, Lang::Fr) => "toutes les {{n}} min",
            (Self::ScheduleLabelDefault, Lang::En) => "{{every}} (default)",
            (Self::ScheduleLabelDefault, Lang::Fr) => "{{every}} (par défaut)",
            (Self::ScheduleLabelNoDefault, Lang::En) => "not rescanned (no default)",
            (Self::ScheduleLabelNoDefault, Lang::Fr) => "pas de réanalyse (aucun défaut)",
            (Self::ScheduleCronWinsWarning, Lang::En) => {
                "Both are set: the cron schedule wins and the interval is ignored."
            }
            (Self::ScheduleCronWinsWarning, Lang::Fr) => {
                "Les deux sont renseignés : la planification cron l'emporte, l'intervalle est ignoré."
            }
            (Self::RepositoriesHttpsTokenNoneForHost, Lang::En) => {
                "No HTTPS token is bound to {{host}}. Declare one for this host first."
            }
            (Self::RepositoriesHttpsTokenNoneForHost, Lang::Fr) => {
                "Aucun jeton HTTPS n’est lié à {{host}}. Déclarez-en d’abord un pour cet hôte."
            }
            (Self::RepositoriesSshKeyNone, Lang::En) => {
                "No key — use this machine’s own SSH configuration"
            }
            (Self::RepositoriesSshKeyNone, Lang::Fr) => {
                "Aucune clé — utiliser la configuration SSH de cette machine"
            }
            (Self::TargetsDeleteBodyOne, Lang::En) => {
                "{{name}} and its whole history — scans, findings and {{count}} outstanding issue — will be deleted, with the grants and the API keys restricted to it. This is permanent."
            }
            (Self::TargetsDeleteBodyOne, Lang::Fr) => {
                "{{name}} et tout son historique — analyses, constats et {{count}} constat en cours — seront supprimés, avec les accès et les clés d’API qui lui sont restreints. C'est définitif."
            }
            (Self::TargetsDeleteBodyOther, Lang::En) => {
                "{{name}} and its whole history — scans, findings and {{count}} outstanding issues — will be deleted, with the grants and the API keys restricted to it. This is permanent."
            }
            (Self::TargetsDeleteBodyOther, Lang::Fr) => {
                "{{name}} et tout son historique — analyses, constats et {{count}} constats en cours — seront supprimés, avec les accès et les clés d’API qui lui sont restreints. C'est définitif."
            }
            (Self::MenuCredentials, Lang::En) => "Clone credentials",
            (Self::MenuCredentials, Lang::Fr) => "Identifiants de clonage",
            (Self::SshKeysTitle, Lang::En) => "SSH keys",
            (Self::SshKeysTitle, Lang::Fr) => "Clés SSH",
            (Self::SshKeysSubtitle, Lang::En) => {
                "The deployment keys used to clone private repositories."
            }
            (Self::SshKeysSubtitle, Lang::Fr) => {
                "Clés de déploiement chiffrées utilisées pour cloner les dépôts Git privés."
            }
            (Self::SshKeysAddKeyBtn, Lang::En) => "Add a key",
            (Self::SshKeysAddKeyBtn, Lang::Fr) => "Ajouter une clé",
            (Self::SshKeysModalTitle, Lang::En) => "Add an SSH key",
            (Self::SshKeysModalTitle, Lang::Fr) => "Ajouter une clé SSH",
            (Self::SshKeysNamePlaceholder, Lang::En) => "deploy-github",
            (Self::SshKeysNamePlaceholder, Lang::Fr) => "deploy-github",
            (Self::SshKeysPrivateKeyLabel, Lang::En) => "Private key (OpenSSH format)",
            (Self::SshKeysPrivateKeyLabel, Lang::Fr) => "Clé privée (Format OpenSSH)",
            (Self::SshKeysPrivateKeyHint, Lang::En) => {
                "Encrypted with AES-256-GCM before writing to the database, under ENCRYPTION_KEY. The clear key is never stored and never returned over this API."
            }
            (Self::SshKeysPrivateKeyHint, Lang::Fr) => {
                "Chiffrée en AES-256-GCM avant écriture en base avec ENCRYPTION_KEY. La clé en clair n'est jamais stockée ni retournée par l'API."
            }
            (Self::SshKeysPrivateKeyPlaceholder, Lang::En) => "-----BEGIN OPENSSH PRIVATE KEY-----",
            (Self::SshKeysPrivateKeyPlaceholder, Lang::Fr) => "-----BEGIN OPENSSH PRIVATE KEY-----",
            (Self::SshKeysPublicKeyLabel, Lang::En) => "Public key",
            (Self::SshKeysPublicKeyLabel, Lang::Fr) => "Clé publique",
            (Self::SshKeysPublicKeyHint, Lang::En) => {
                "Optional, but recommended: it allows Vectispire to display the key's fingerprint without having to decrypt its private half."
            }
            (Self::SshKeysPublicKeyHint, Lang::Fr) => {
                "Optionnelle mais recommandée : permet à Vectispire d'afficher l'empreinte sans avoir à déchiffrer la partie privée."
            }
            (Self::SshKeysGenerationNotice, Lang::En) => {
                "Generating a pair from the interface is not ported yet. Generate one with ssh-keygen -t ed25519, then paste the private half here."
            }
            (Self::SshKeysGenerationNotice, Lang::Fr) => {
                "La génération de biclé depuis l'interface n'est pas encore portée. Générez-en une avec ssh-keygen -t ed25519, puis collez la clé privée ici."
            }
            (Self::SshKeysNoKeys, Lang::En) => "No key registered.",
            (Self::SshKeysNoKeys, Lang::Fr) => "Aucune clé enregistrée.",
            (Self::SshKeysAdded, Lang::En) => "Added",
            (Self::SshKeysAdded, Lang::Fr) => "Ajoutée le",
            (Self::SshKeysEncryption, Lang::En) => "Encryption",
            (Self::SshKeysEncryption, Lang::Fr) => "Chiffrement",
            (Self::SshKeysRepositories, Lang::En) => "Repositories",
            (Self::SshKeysRepositories, Lang::Fr) => "Dépôts",
            (Self::SshKeysAriaDelete, Lang::En) => "Delete {{name}}",
            (Self::SshKeysAriaDelete, Lang::Fr) => "Supprimer {{name}}",
            (Self::SshKeysDeleteQuestion, Lang::En) => "Delete the SSH key {{name}}?",
            (Self::SshKeysDeleteQuestion, Lang::Fr) => "Supprimer la clé SSH {{name}} ?",
            (Self::SshKeysDeleteConsequence, Lang::En) => {
                "No repository uses it. Its encrypted private half is deleted and cannot be recovered."
            }
            (Self::SshKeysDeleteConsequence, Lang::Fr) => {
                "Aucun dépôt ne l'utilise. Sa partie privée chiffrée est supprimée et ne peut pas être récupérée."
            }
            (Self::SshKeysErrorLoad, Lang::En) => "Could not load the key list.",
            (Self::SshKeysErrorLoad, Lang::Fr) => "Impossible de charger la liste des clés.",
            (Self::SshKeysErrorAdd, Lang::En) => "Could not add this key.",
            (Self::SshKeysErrorAdd, Lang::Fr) => "Impossible d'ajouter cette clé.",
            (Self::SshKeysErrorDelete, Lang::En) => "The deletion failed.",
            (Self::SshKeysErrorDelete, Lang::Fr) => "La suppression a échoué.",
            (Self::SshKeysEncryptionCurrent, Lang::En) => "OK",
            (Self::SshKeysEncryptionCurrent, Lang::Fr) => "OK",
            (Self::SshKeysEncryptionRotate, Lang::En) => "Rotate",
            (Self::SshKeysEncryptionRotate, Lang::Fr) => "À faire tourner",
            (Self::SshKeysEncryptionUnreadable, Lang::En) => "Unreadable",
            (Self::SshKeysEncryptionUnreadable, Lang::Fr) => "Illisible",
            (Self::SshKeysCurrentHint, Lang::En) => "Encrypted with the current encryption key.",
            (Self::SshKeysCurrentHint, Lang::Fr) => "Chiffrée avec la clé de chiffrement actuelle.",
            (Self::SshKeysPreviousKeyHint, Lang::En) => {
                "Encrypted with a previous encryption key. Add it again to move it under ENCRYPTION_KEY, move the repositories to the new key, and delete this one — and if it dates from the default key published in the repository, its private half is public: generate a new pair."
            }
            (Self::SshKeysPreviousKeyHint, Lang::Fr) => {
                "Chiffrée avec une clé de chiffrement précédente. Ajoutez-la à nouveau pour la passer sous ENCRYPTION_KEY, déplacez les dépôts vers la nouvelle et supprimez celle-ci — et si elle date de la clé par défaut publiée dans le dépôt, sa moitié privée est publique : générez une nouvelle paire."
            }
            (Self::SshKeysUnreadableHint, Lang::En) => {
                "No configured key decrypts this value: the next clone that needs it will fail. Add the previous key to VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, or replace this SSH key."
            }
            (Self::SshKeysUnreadableHint, Lang::Fr) => {
                "Aucune clé configurée ne déchiffre cette valeur : le prochain clone qui en a besoin échouera. Ajoutez la clé précédente à VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, ou remplacez cette clé SSH."
            }
            (Self::CredentialsInUse, Lang::En) => {
                "Used by {{count}} repository(ies): detach it from them before deleting it."
            }
            (Self::CredentialsInUse, Lang::Fr) => {
                "Utilisé par {{count}} dépôt(s) : détachez-le de ces dépôts avant de le supprimer."
            }
            (Self::CredentialsAdded, Lang::En) => {
                "{{name}} added. Its secret is stored encrypted and will not be shown again."
            }
            (Self::CredentialsAdded, Lang::Fr) => {
                "{{name}} ajouté. Son secret est stocké chiffré et ne sera plus jamais affiché."
            }
            (Self::GitTokensTitle, Lang::En) => "HTTPS tokens",
            (Self::GitTokensTitle, Lang::Fr) => "Jetons HTTPS",
            (Self::GitTokensSubtitle, Lang::En) => {
                "Access tokens repositories clone with over HTTPS. Each is bound to one host and is sent to no other."
            }
            (Self::GitTokensSubtitle, Lang::Fr) => {
                "Les jetons d’accès avec lesquels les dépôts sont clonés en HTTPS. Chacun est lié à un hôte et n’est envoyé à aucun autre."
            }
            (Self::GitTokensAddBtn, Lang::En) => "Add a token",
            (Self::GitTokensAddBtn, Lang::Fr) => "Ajouter un jeton",
            (Self::GitTokensModalTitle, Lang::En) => "Add an HTTPS token",
            (Self::GitTokensModalTitle, Lang::Fr) => "Ajouter un jeton HTTPS",
            (Self::GitTokensNamePlaceholder, Lang::En) => "gitlab-ci-read",
            (Self::GitTokensNamePlaceholder, Lang::Fr) => "gitlab-ci-lecture",
            (Self::GitTokensHost, Lang::En) => "Host",
            (Self::GitTokensHost, Lang::Fr) => "Hôte",
            (Self::GitTokensHostHint, Lang::En) => {
                "The bare host name, as in the repository URL: gitlab.example.com — no scheme, port or path. The token is only ever sent to this host."
            }
            (Self::GitTokensHostHint, Lang::Fr) => {
                "Le nom d’hôte seul, tel qu’il figure dans l’URL du dépôt : gitlab.example.com — sans schéma, port ni chemin. Le jeton n’est jamais envoyé qu’à cet hôte."
            }
            (Self::GitTokensUsername, Lang::En) => "Username",
            (Self::GitTokensUsername, Lang::Fr) => "Nom d’utilisateur",
            (Self::GitTokensUsernameHint, Lang::En) => {
                "Some providers expect a particular username with a token (Bitbucket, some GitLab setups). Left empty, the provider default is used."
            }
            (Self::GitTokensUsernameHint, Lang::Fr) => {
                "Certains hébergeurs attendent un nom d’utilisateur précis avec un jeton (Bitbucket, certaines installations GitLab). Laissé vide, celui par défaut de l’hébergeur est utilisé."
            }
            (Self::GitTokensToken, Lang::En) => "Token",
            (Self::GitTokensToken, Lang::Fr) => "Jeton",
            (Self::GitTokensTokenHint, Lang::En) => {
                "A read-only token is enough to clone. It is stored encrypted and never shown again."
            }
            (Self::GitTokensTokenHint, Lang::Fr) => {
                "Un jeton en lecture seule suffit pour cloner. Il est stocké chiffré et n’est plus jamais affiché."
            }
            (Self::GitTokensNone, Lang::En) => "No HTTPS token yet.",
            (Self::GitTokensNone, Lang::Fr) => "Aucun jeton HTTPS pour l’instant.",
            (Self::GitTokensDeleteQuestion, Lang::En) => "Delete the HTTPS token {{name}}?",
            (Self::GitTokensDeleteQuestion, Lang::Fr) => "Supprimer le jeton HTTPS {{name}} ?",
            (Self::GitTokensDeleteConsequence, Lang::En) => {
                "No repository uses it. The encrypted token is deleted and cannot be recovered; revoke it at its forge too."
            }
            (Self::GitTokensDeleteConsequence, Lang::Fr) => {
                "Aucun dépôt ne l’utilise. Le jeton chiffré est supprimé et ne peut pas être récupéré ; révoquez-le aussi chez son hébergeur."
            }
            (Self::GitTokensErrorLoad, Lang::En) => "Could not load the HTTPS tokens.",
            (Self::GitTokensErrorLoad, Lang::Fr) => "Impossible de charger les jetons HTTPS.",
            (Self::GitTokensErrorAdd, Lang::En) => "Could not add the token.",
            (Self::GitTokensErrorAdd, Lang::Fr) => "Impossible d’ajouter le jeton.",
            (Self::GitTokensErrorDelete, Lang::En) => "Could not delete the token.",
            (Self::GitTokensErrorDelete, Lang::Fr) => "Impossible de supprimer le jeton.",
            (Self::GitTokensPreviousKeyHint, Lang::En) => {
                "Encrypted with a previous encryption key. Add it again to move it under ENCRYPTION_KEY, then delete this one."
            }
            (Self::GitTokensPreviousKeyHint, Lang::Fr) => {
                "Chiffré avec une clé de chiffrement précédente. Ajoutez-le à nouveau pour le placer sous ENCRYPTION_KEY, puis supprimez celui-ci."
            }
            (Self::GitTokensUnreadableHint, Lang::En) => {
                "No configured key decrypts this token: the next clone that needs it will fail. Add the previous key to VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, or replace this token."
            }
            (Self::GitTokensUnreadableHint, Lang::Fr) => {
                "Aucune clé configurée ne déchiffre ce jeton : le prochain clonage qui en a besoin échouera. Ajoutez l’ancienne clé à VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, ou remplacez ce jeton."
            }
            (Self::FilingAria, Lang::En) => "File {{name}} into a project",
            (Self::FilingAria, Lang::Fr) => "Classer {{name}} dans un projet",
            (Self::FilingTitle, Lang::En) => "Project of {{name}}",
            (Self::FilingTitle, Lang::Fr) => "Projet de {{name}}",
            (Self::FilingCurrent, Lang::En) => "Filed in {{project}}.",
            (Self::FilingCurrent, Lang::Fr) => "Classé dans {{project}}.",
            (Self::FilingNone, Lang::En) => "In no project.",
            (Self::FilingNone, Lang::Fr) => "Dans aucun projet.",
            (Self::FilingChoose, Lang::En) => "Project",
            (Self::FilingChoose, Lang::Fr) => "Projet",
            (Self::FilingFileBtn, Lang::En) => "File here",
            (Self::FilingFileBtn, Lang::Fr) => "Classer ici",
            (Self::FilingRemoveBtn, Lang::En) => "Remove from {{project}}",
            (Self::FilingRemoveBtn, Lang::Fr) => "Retirer de {{project}}",
            (Self::FilingHint, Lang::En) => {
                "Whoever holds a project's grant sees what is filed in it: filing, moving or removing a target changes who sees it, at once."
            }
            (Self::FilingHint, Lang::Fr) => {
                "Qui détient l’accès à un projet voit ce qui y est classé : classer, déplacer ou retirer une cible change aussitôt qui la voit."
            }
            (Self::FilingNoProjects, Lang::En) => "No project exists yet.",
            (Self::FilingNoProjects, Lang::Fr) => "Aucun projet n’existe encore.",
            (Self::FilingError, Lang::En) => "The filing failed.",
            (Self::FilingError, Lang::Fr) => "Le classement a échoué.",
            (Self::FilingDone, Lang::En) => "{{name}} filed into {{project}}.",
            (Self::FilingDone, Lang::Fr) => "{{name}} classé dans {{project}}.",
            (Self::FilingRemoved, Lang::En) => "{{name}} removed from its project.",
            (Self::FilingRemoved, Lang::Fr) => "{{name}} retiré de son projet.",
            // ---- solutions and projects
            (Self::MenuSolutions, Lang::En) => "Solutions & projects",
            (Self::MenuSolutions, Lang::Fr) => "Solutions et projets",
            (Self::SolutionsTitle, Lang::En) => "Solutions & projects",
            (Self::SolutionsTitle, Lang::Fr) => "Solutions et projets",
            (Self::SolutionsSubtitle, Lang::En) => {
                "Which repositories and images make up which product. Figures cover only what you may see."
            }
            (Self::SolutionsSubtitle, Lang::Fr) => {
                "Quels dépôts et quelles images composent quel produit. Les chiffres ne couvrent que ce que vous pouvez voir."
            }
            (Self::SolutionsNewSolution, Lang::En) => "New solution",
            (Self::SolutionsNewSolution, Lang::Fr) => "Nouvelle solution",
            (Self::SolutionsNewProject, Lang::En) => "New project",
            (Self::SolutionsNewProject, Lang::Fr) => "Nouveau projet",
            (Self::SolutionsRepositoryCount, Lang::En) => "Repositories: {{count}}",
            (Self::SolutionsRepositoryCount, Lang::Fr) => "Dépôts : {{count}}",
            (Self::SolutionsContainerCount, Lang::En) => "Images: {{count}}",
            (Self::SolutionsContainerCount, Lang::Fr) => "Images : {{count}}",
            (Self::SolutionsPartial, Lang::En) => {
                "Partially visible: {{count}} repositories and {{images}} images you can see"
            }
            (Self::SolutionsPartial, Lang::Fr) => {
                "Visible en partie : {{count}} dépôts et {{images}} images que vous pouvez voir"
            }
            (Self::SolutionsNoOpenIssues, Lang::En) => "No open issues",
            (Self::SolutionsNoOpenIssues, Lang::Fr) => "Aucun constat ouvert",
            (Self::SolutionsEmpty, Lang::En) => "No solution is visible to you yet.",
            (Self::SolutionsEmpty, Lang::Fr) => "Aucune solution ne vous est encore visible.",
            (Self::SolutionsEmptyAdmin, Lang::En) => {
                "No solution yet. Create one, then add projects to it and file repositories and images into them."
            }
            (Self::SolutionsEmptyAdmin, Lang::Fr) => {
                "Aucune solution pour l'instant. Créez-en une, ajoutez-y des projets, puis rangez-y les dépôts et les images."
            }
            (Self::SolutionsNoProjects, Lang::En) => "No project in this solution yet.",
            (Self::SolutionsNoProjects, Lang::Fr) => {
                "Aucun projet dans cette solution pour l'instant."
            }
            (Self::SolutionsNoRepositories, Lang::En) => {
                "No repository or image filed in this project."
            }
            (Self::SolutionsNoRepositories, Lang::Fr) => {
                "Aucun dépôt ni aucune image rangés dans ce projet."
            }
            (Self::SolutionsUnfiled, Lang::En) => "No project",
            (Self::SolutionsUnfiled, Lang::Fr) => "Sans projet",
            (Self::SolutionsUnfiledHint, Lang::En) => {
                "Repositories and images not filed in any project. Nothing is inferred: an administrator files them."
            }
            (Self::SolutionsUnfiledHint, Lang::Fr) => {
                "Les dépôts et images rangés dans aucun projet. Rien n'est déduit : un administrateur les range."
            }
            (Self::SolutionsUnfiledEmpty, Lang::En) => {
                "Every repository and image you can see is filed in a project."
            }
            (Self::SolutionsUnfiledEmpty, Lang::Fr) => {
                "Tous les dépôts et images que vous voyez sont rangés dans un projet."
            }
            (Self::SolutionsAriaEdit, Lang::En) => "Rename or describe {{name}}",
            (Self::SolutionsAriaEdit, Lang::Fr) => "Renommer ou décrire {{name}}",
            (Self::SolutionsAriaDelete, Lang::En) => "Delete {{name}}",
            (Self::SolutionsAriaDelete, Lang::Fr) => "Supprimer {{name}}",
            (Self::SolutionsAriaUnfile, Lang::En) => "Remove {{name}} from its project",
            (Self::SolutionsAriaUnfile, Lang::Fr) => "Retirer {{name}} de son projet",
            (Self::SolutionsAriaFile, Lang::En) => "File {{name}} into a project",
            (Self::SolutionsAriaFile, Lang::Fr) => "Ranger {{name}} dans un projet",
            (Self::SolutionsFile, Lang::En) => "File into project",
            (Self::SolutionsFile, Lang::Fr) => "Ranger dans un projet",
            (Self::SolutionsHeaderNewSolution, Lang::En) => "New solution",
            (Self::SolutionsHeaderNewSolution, Lang::Fr) => "Nouvelle solution",
            (Self::SolutionsHeaderEditSolution, Lang::En) => "Edit solution",
            (Self::SolutionsHeaderEditSolution, Lang::Fr) => "Modifier la solution",
            (Self::SolutionsHeaderNewProject, Lang::En) => "New project in {{solution}}",
            (Self::SolutionsHeaderNewProject, Lang::Fr) => "Nouveau projet dans {{solution}}",
            (Self::SolutionsHeaderEditProject, Lang::En) => "Edit project",
            (Self::SolutionsHeaderEditProject, Lang::Fr) => "Modifier le projet",
            (Self::SolutionsHeaderDeleteSolution, Lang::En) => "Delete solution",
            (Self::SolutionsHeaderDeleteSolution, Lang::Fr) => "Supprimer la solution",
            (Self::SolutionsHeaderDeleteProject, Lang::En) => "Delete project",
            (Self::SolutionsHeaderDeleteProject, Lang::Fr) => "Supprimer le projet",
            (Self::SolutionsHeaderUnfile, Lang::En) => "Remove from project",
            (Self::SolutionsHeaderUnfile, Lang::Fr) => "Retirer du projet",
            (Self::SolutionsDeleteSolutionConsequence, Lang::En) => {
                "Delete the solution {{name}}? This is refused while it still holds projects: move them to another solution or delete them first."
            }
            (Self::SolutionsDeleteSolutionConsequence, Lang::Fr) => {
                "Supprimer la solution {{name}} ? C'est refusé tant qu'elle contient des projets : déplacez-les vers une autre solution ou supprimez-les d'abord."
            }
            (Self::SolutionsDeleteProjectConsequence, Lang::En) => {
                "Delete the project {{name}}? Its {{count}} repositories and {{images}} images return to “no project”, and every grant naming this project is revoked: the accounts and teams that saw them through it stop seeing them. No repository, image or finding is deleted."
            }
            (Self::SolutionsDeleteProjectConsequence, Lang::Fr) => {
                "Supprimer le projet {{name}} ? Ses {{count}} dépôts et {{images}} images reviennent à « sans projet », et toute attribution qui nomme ce projet est révoquée : les comptes et équipes qui les voyaient par elle cessent de les voir. Aucun dépôt, aucune image ni aucun constat n'est supprimé."
            }
            (Self::SolutionsUnfileConsequence, Lang::En) => {
                "Return {{target}} to “no project”? Accounts and teams that see it only through a grant on {{project}} stop seeing it."
            }
            (Self::SolutionsUnfileConsequence, Lang::Fr) => {
                "Renvoyer {{target}} à « sans projet » ? Les comptes et équipes qui ne le voient que par une attribution sur {{project}} cessent de le voir."
            }
            (Self::SolutionsChooseProject, Lang::En) => "Choose a project",
            (Self::SolutionsChooseProject, Lang::Fr) => "Choisir un projet",
            (Self::SolutionsFileConsequence, Lang::En) => {
                "Filing {{target}} into {{to}} is an access change: every account and team granted {{to}} will see it."
            }
            (Self::SolutionsFileConsequence, Lang::Fr) => {
                "Ranger {{target}} dans {{to}} change des accès : tout compte et toute équipe titulaires d'une attribution sur {{to}} le verront."
            }
            (Self::SolutionsErrorLoad, Lang::En) => "The solutions could not be loaded.",
            (Self::SolutionsErrorLoad, Lang::Fr) => "Les solutions n'ont pas pu être chargées.",
            (Self::SolutionsErrorSave, Lang::En) => "The change could not be saved.",
            (Self::SolutionsErrorSave, Lang::Fr) => "La modification n'a pas pu être enregistrée.",
            (Self::SolutionsErrorChange, Lang::En) => "The change was not applied.",
            (Self::SolutionsErrorChange, Lang::Fr) => "La modification n'a pas été appliquée.",
            (Self::SolutionsMoveProjectBtn, Lang::En) => "Move to…",
            (Self::SolutionsMoveProjectBtn, Lang::Fr) => "Déplacer vers…",
            (Self::SolutionsAriaMoveProject, Lang::En) => "Move {{name}} to another solution",
            (Self::SolutionsAriaMoveProject, Lang::Fr) => {
                "Déplacer {{name}} vers une autre solution"
            }
            (Self::SolutionsHeaderMoveProject, Lang::En) => "Move {{name}}",
            (Self::SolutionsHeaderMoveProject, Lang::Fr) => "Déplacer {{name}}",
            (Self::SolutionsChooseSolution, Lang::En) => "Choose a solution",
            (Self::SolutionsChooseSolution, Lang::Fr) => "Choisir une solution",
            (Self::SolutionsMoveProjectNewName, Lang::En) => "New name",
            (Self::SolutionsMoveProjectNewName, Lang::Fr) => "Nouveau nom",
            (Self::SolutionsMoveProjectConsequence, Lang::En) => {
                "Everything {{project}} holds goes with it: its repositories, images, grants, checklists, plugins and SARIF sources. Nobody gains or loses sight of anything."
            }
            (Self::SolutionsMoveProjectConsequence, Lang::Fr) => {
                "Tout ce que contient {{project}} le suit : ses dépôts, images, attributions, checklists, plugins et sources SARIF. Personne ne gagne ni ne perd la vue sur quoi que ce soit."
            }
            (Self::SolutionsChecklistOpen, Lang::En) => "Its security checklist is open to you.",
            (Self::SolutionsChecklistOpen, Lang::Fr) => {
                "Sa checklist de sécurité vous est ouverte."
            }
            (Self::SolutionsLanguages, Lang::En) => "Languages: {{languages}}",
            (Self::SolutionsLanguages, Lang::Fr) => "Langages : {{languages}}",
            (Self::SolutionsLanguagesUnknown, Lang::En) => {
                "Languages unknown for {{count}} repositories (never scanned, or no census)."
            }
            (Self::SolutionsLanguagesUnknown, Lang::Fr) => {
                "Langages inconnus pour {{count}} dépôts (jamais analysés, ou sans recensement)."
            }
            (Self::SolutionsOpenIssues, Lang::En) => "Open issues: {{count}}",
            (Self::SolutionsOpenIssues, Lang::Fr) => "Constats ouverts : {{count}}",
            (Self::ProjectTitle, Lang::En) => "Project",
            (Self::ProjectTitle, Lang::Fr) => "Projet",
            (Self::ProjectInSolution, Lang::En) => "In the solution {{solution}}",
            (Self::ProjectInSolution, Lang::Fr) => "Dans la solution {{solution}}",
            (Self::ProjectBack, Lang::En) => "Back to solutions",
            (Self::ProjectBack, Lang::Fr) => "Retour aux solutions",
            (Self::ProjectNotFound, Lang::En) => {
                "This project does not exist, or you see none of its repositories and images."
            }
            (Self::ProjectNotFound, Lang::Fr) => {
                "Ce projet n’existe pas, ou vous ne voyez aucun de ses dépôts ni de ses images."
            }
            (Self::ProjectOpenIssues, Lang::En) => "Open issues: {{count}}",
            (Self::ProjectOpenIssues, Lang::Fr) => "Constats ouverts : {{count}}",
            (Self::ProjectComponentsTitle, Lang::En) => "Components",
            (Self::ProjectComponentsTitle, Lang::Fr) => "Composants",
            (Self::ProjectIncompleteOne, Lang::En) => {
                "Incomplete list: {{count}} target listed no components — never scanned, or scanned without an SBOM. What it carries is not below."
            }
            (Self::ProjectIncompleteOne, Lang::Fr) => {
                "Liste incomplète : {{count}} cible n’a listé aucun composant — jamais analysée, ou analysée sans SBOM. Ce qu’elle contient n’est pas ci-dessous."
            }
            (Self::ProjectIncompleteOther, Lang::En) => {
                "Incomplete list: {{count}} targets listed no components — never scanned, or scanned without an SBOM. What they carry is not below."
            }
            (Self::ProjectIncompleteOther, Lang::Fr) => {
                "Liste incomplète : {{count}} cibles n’ont listé aucun composant — jamais analysées, ou analysées sans SBOM. Ce qu’elles contiennent n’est pas ci-dessous."
            }
            (Self::ProjectComponentsPartial, Lang::En) => {
                "Only the repositories and images you can see are listed."
            }
            (Self::ProjectComponentsPartial, Lang::Fr) => {
                "Seuls les dépôts et images que vous voyez sont listés."
            }
            (Self::ProjectTargetsTitle, Lang::En) => "Inventory by target",
            (Self::ProjectTargetsTitle, Lang::Fr) => "Inventaire par cible",
            (Self::ProjectFilterLabel, Lang::En) => "Filter by name",
            (Self::ProjectFilterLabel, Lang::Fr) => "Filtrer par nom",
            (Self::ProjectComponentCount, Lang::En) => "{{shown}} of {{total}}",
            (Self::ProjectComponentCount, Lang::Fr) => "{{shown}} sur {{total}}",
            (Self::ProjectColName, Lang::En) => "Component",
            (Self::ProjectColName, Lang::Fr) => "Composant",
            (Self::ProjectColVersion, Lang::En) => "Version",
            (Self::ProjectColVersion, Lang::Fr) => "Version",
            (Self::ProjectColType, Lang::En) => "Type",
            (Self::ProjectColType, Lang::Fr) => "Type",
            (Self::ProjectColCarriers, Lang::En) => "Carried by",
            (Self::ProjectColCarriers, Lang::Fr) => "Porté par",
            (Self::ProjectNoComponents, Lang::En) => "No component.",
            (Self::ProjectNoComponents, Lang::Fr) => "Aucun composant.",
            (Self::ProjectErrorLoad, Lang::En) => "The project could not be loaded.",
            (Self::ProjectErrorLoad, Lang::Fr) => "Le projet n’a pas pu être chargé.",
            (Self::ProjectErrorComponents, Lang::En) => {
                "The project’s components could not be loaded."
            }
            (Self::ProjectErrorComponents, Lang::Fr) => {
                "Les composants du projet n’ont pas pu être chargés."
            }
            (Self::ProjectInventoryListedOne, Lang::En) => "{{count}} component",
            (Self::ProjectInventoryListedOne, Lang::Fr) => "{{count}} composant",
            (Self::ProjectInventoryListedOther, Lang::En) => "{{count}} components",
            (Self::ProjectInventoryListedOther, Lang::Fr) => "{{count}} composants",
            (Self::ProjectInventoryEmpty, Lang::En) => "No component in its SBOM",
            (Self::ProjectInventoryEmpty, Lang::Fr) => "Aucun composant dans son SBOM",
            (Self::ProjectInventoryAbsent, Lang::En) => "No SBOM",
            (Self::ProjectInventoryAbsent, Lang::Fr) => "Pas de SBOM",
            (Self::ProjectInventoryNeverScanned, Lang::En) => "Never scanned",
            (Self::ProjectInventoryNeverScanned, Lang::Fr) => "Jamais analysée",
            (Self::ProjectScannedAt, Lang::En) => "scanned {{at}}",
            (Self::ProjectScannedAt, Lang::Fr) => "analysée le {{at}}",
            (Self::ProjectSolutionUnreadable, Lang::En) => "its solution could not be read",
            (Self::ProjectSolutionUnreadable, Lang::Fr) => "sa solution n'a pas pu être lue",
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
        "forge-discovery-in-progress" => {
            "Une découverte de cette connexion est déjà en attente ou en cours : c'est celle-là qu'il faut suivre."
        }
        "forge-discovery-not-selectable" => {
            "Les dépôts se choisissent dans une découverte terminée, ou partielle — pas dans celle-ci."
        }
        "forge-discovery-superseded" => {
            "Une découverte plus récente de cette connexion s'est terminée depuis : choisissez dans celle-là."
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
        "password-required" => "Un mot de passe est requis.",
        "password-too-short" => "Le mot de passe doit compter au moins 12 caractères.",
        "password-unchanged" => "Le nouveau mot de passe est identique à l'ancien.",
        "password-too-common" => {
            "Ce mot de passe fait partie des mots de passe les plus courants, les premiers qu'un attaquant essaie : choisissez-en un autre."
        }
        "password-built-on-username" => {
            "Ce mot de passe est le nom d'utilisateur du compte avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre."
        }
        "password-built-on-brand" => {
            "Ce mot de passe est le nom de cette installation avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre."
        }
        "password-built-on-product" => {
            "Ce mot de passe est le nom du produit, Vectispire, avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre."
        }
        "import-refused" => "Import refusé — le serveur précise : {{detail}}",
        "not-found" => "Introuvable — ou hors de ce que vous pouvez voir.",
        "no-such-route" => "Rien n'est servi à cette adresse.",
        "method-not-allowed" => "Cette route n'accepte pas cette méthode.",
        "not-acceptable" => "Cette route ne peut pas répondre dans le format demandé.",
        "unsupported-media-type" => "Cette route ne lit pas un corps dans ce format.",
        "conflict" => "L'état actuel refuse cette action — le serveur précise : {{detail}}",
        "target-already-registered" => {
            "Ce dépôt est déjà une cible, sur la même branche et le même sous-chemin — le serveur précise : {{detail}}"
        }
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
        "own-account-request" => {
            "Vous avez déposé cette demande : la double validation exige qu'un autre administrateur l'approuve."
        }
        "password-known-to-administrator" => {
            "Ce compte ne peut pas recevoir un rôle qui approuve par cette demande : un administrateur qui la dépose ou l'approuve a créé ce compte ou réinitialisé son mot de passe récemment, et peut le connaître. Le serveur précise : {{detail}}"
        }
        "issue-changed-meanwhile" => {
            "Le constat a changé pendant l'enregistrement de cette décision — une analyse ou une autre personne l'a modifié avant. Rien n'a été enregistré : rechargez le constat et reprenez la décision."
        }
        "triage-approval-differs" => {
            "Cette demande ne peut être accordée que telle qu'elle a été demandée. Accordez-la, ou refusez-la (en cours d'examen ou affecté) puis enregistrez votre propre décision. Le serveur précise : {{detail}}"
        }
        "rule-set-activation-loses-issues" => {
            "Ce changement résoudrait des constats ouverts à la prochaine analyse, avec leur triage, et le nombre accepté n'est pas le leur — relisez l'impact et recommencez. Le serveur précise : {{detail}}"
        }
        "report-plugin-id-taken" => {
            "Cet identifiant de plugin de rapport est déjà pris : un identifiant n'est jamais réutilisé."
        }
        "report-plugin-not-pending" => "Ce manifeste n'attend pas d'approbation.",
        "report-plugin-four-eyes" => {
            "Double validation : vous avez enregistré ce manifeste, quelqu'un d'autre doit l'approuver."
        }
        "report-plugin-withdrawn" => {
            "Ce manifeste a été retiré : il ne s'exécute plus jamais, et une image corrigée est un nouveau manifeste."
        }
        "report-plugin-not-approved" => {
            "Ce plugin de rapport n'a pas de manifeste approuvé : il ne peut pas être activé."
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
        // A refused password is named in French by its code, never by echoing the English detail.
        for code in [
            "password-required",
            "password-too-short",
            "password-unchanged",
            "password-too-common",
            "password-built-on-username",
            "password-built-on-brand",
            "password-built-on-product",
        ] {
            let french = problem(Lang::Fr, Some(code), "English detail", &[]);
            assert!(french.contains("mot de passe"), "{code}: {french}");
            assert!(!french.contains("English detail"), "{code}");
        }
        // Four-eyes refuses an approver who filed the request in its own words, never as a bare conflict.
        let own = problem(
            Lang::Fr,
            Some("own-account-request"),
            "You filed this request…",
            &[],
        );
        assert!(own.contains("double validation"));
        assert_eq!(
            problem(
                Lang::En,
                Some("own-account-request"),
                "You filed this request…",
                &[]
            ),
            "You filed this request…"
        );
        assert_eq!(
            fill("{{a}} and {{b}}", &[("a", "1"), ("b", "2")]),
            "1 and 2"
        );
    }
}
