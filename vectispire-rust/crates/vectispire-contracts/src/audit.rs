//! The wire side of the domain's `audit`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::audit`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// Stored as written, upper case: the column already holds these spellings.
    pub enum AuditOperation {
        LoginSuccess => "LOGIN_SUCCESS",
        LoginFailure => "LOGIN_FAILURE",
        LoginBlocked => "LOGIN_BLOCKED",
        PasswordChanged => "PASSWORD_CHANGED",
        /// A person ended one of their own sessions, or every other one, from the sessions screen.
        SessionEnded => "SESSION_ENDED",
        UserCreated => "USER_CREATED",
        UserUpdated => "USER_UPDATED",
        UserPasswordReset => "USER_PASSWORD_RESET",
        UserDeleted => "USER_DELETED",
        AccountRequestFiled => "ACCOUNT_REQUEST_FILED",
        AccountRequestApproved => "ACCOUNT_REQUEST_APPROVED",
        AccountRequestRejected => "ACCOUNT_REQUEST_REJECTED",
        ApiKeyCreated => "API_KEY_CREATED",
        ApiKeyDeleted => "API_KEY_DELETED",
        SettingUpdated => "SETTING_UPDATED",
        /// A save of the settings catalogue refused, nothing written — the keys it named and the refusal,
        /// never a value: a refused credential or webhook URL is still a secret.
        SettingRefused => "SETTING_REFUSED",
        IssueTriaged => "ISSUE_TRIAGED",
        ScanTriggered => "SCAN_TRIGGERED",
        AiReviewRequested => "AI_REVIEW_REQUESTED",
        ReportExported => "REPORT_EXPORTED",
        TicketCreated => "TICKET_CREATED",
        TicketLinked => "TICKET_LINKED",
        TicketClosed => "TICKET_CLOSED",
        TicketSynced => "TICKET_SYNCED",
        TriageContradictedByTracker => "TRIAGE_CONTRADICTED_BY_TRACKER",
        GatePolicyUpdated => "GATE_POLICY_UPDATED",
        ControlDeclared => "CONTROL_DECLARED",
        /// A project's OWASP ASVS 5.0 target verification level was changed.
        AsvsLevelUpdated => "ASVS_LEVEL_UPDATED",
        /// A person recorded or revised an OWASP ASVS 5.0 decision on a project.
        AsvsRequirementDecided => "ASVS_REQUIREMENT_DECIDED",
        CertifiedScopeChanged => "CERTIFIED_SCOPE_CHANGED",
        ThreatIntelSynced => "THREAT_INTEL_SYNCED",
        TeamUpdated => "TEAM_UPDATED",
        TeamAccessChanged => "TEAM_ACCESS_CHANGED",
        SolutionUpdated => "SOLUTION_UPDATED",
        ProjectUpdated => "PROJECT_UPDATED",
        ProjectRepositoriesChanged => "PROJECT_REPOSITORIES_CHANGED",
        ProjectContainersChanged => "PROJECT_CONTAINERS_CHANGED",
        AccessDenied => "ACCESS_DENIED",
        AgentCredentialSent => "AGENT_CREDENTIAL_SENT",
        ScanAttemptsRepaired => "SCAN_ATTEMPTS_REPAIRED",
        AgentResultSubmitted => "AGENT_RESULT_SUBMITTED",
        AgentScanFailed => "AGENT_SCAN_FAILED",
        AgentResultRefused => "AGENT_RESULT_REFUSED",
        AgentSigningKeyPinned => "AGENT_SIGNING_KEY_PINNED",
        AgentSealingKeyAccepted => "AGENT_SEALING_KEY_ACCEPTED",
        AgentSealingKeyRefused => "AGENT_SEALING_KEY_REFUSED",
        AgentSealingKeyReset => "AGENT_SEALING_KEY_RESET",
        BadgePublished => "BADGE_PUBLISHED",
        RuleSetUploaded => "RULE_SET_UPLOADED",
        RuleSetActivated => "RULE_SET_ACTIVATED",
        RuleSetDeactivated => "RULE_SET_DEACTIVATED",
        AgentCreated => "AGENT_CREATED",
        AgentUpdated => "AGENT_UPDATED",
        AgentDeleted => "AGENT_DELETED",
        PostureDigestSent => "POSTURE_DIGEST_SENT",
        PluginRegistered => "PLUGIN_REGISTERED",
        PluginUpdated => "PLUGIN_UPDATED",
        PluginEnabledChanged => "PLUGIN_ENABLED_CHANGED",
        PluginActivated => "PLUGIN_ACTIVATED",
        PluginDeactivated => "PLUGIN_DEACTIVATED",
        PluginSignatureWaived => "PLUGIN_SIGNATURE_WAIVED",
        PluginSignatureWaiverRevoked => "PLUGIN_SIGNATURE_WAIVER_REVOKED",
        SarifSourceChanged => "SARIF_SOURCE_CHANGED",
        SarifImported => "SARIF_IMPORTED",
        SarifImportRefused => "SARIF_IMPORT_REFUSED",
        CoverageImported => "COVERAGE_IMPORTED",
        TestReportImported => "TEST_REPORT_IMPORTED",
        BuildSbomImported => "BUILD_SBOM_IMPORTED",
        ReportImportRefused => "REPORT_IMPORT_REFUSED",
        ChecklistTemplateImported => "CHECKLIST_TEMPLATE_IMPORTED",
        ChecklistTemplateLayoutConfirmed => "CHECKLIST_TEMPLATE_LAYOUT_CONFIRMED",
        ChecklistTemplateItemsPaired => "CHECKLIST_TEMPLATE_ITEMS_PAIRED",
        ChecklistTemplateEvidenceSet => "CHECKLIST_TEMPLATE_EVIDENCE_SET",
        ChecklistTemplateRulesBound => "CHECKLIST_TEMPLATE_RULES_BOUND",
        ChecklistTemplateDerived => "CHECKLIST_TEMPLATE_DERIVED",
        ChecklistTemplatePublished => "CHECKLIST_TEMPLATE_PUBLISHED",
        ChecklistTemplateRetired => "CHECKLIST_TEMPLATE_RETIRED",
        ChecklistOpened => "CHECKLIST_OPENED",
        ChecklistMovedToVersion => "CHECKLIST_MOVED_TO_VERSION",
        ChecklistAnswered => "CHECKLIST_ANSWERED",
        ChecklistEvidenceAdded => "CHECKLIST_EVIDENCE_ADDED",
        ChecklistEvidenceWithdrawn => "CHECKLIST_EVIDENCE_WITHDRAWN",
        ChecklistSubmitted => "CHECKLIST_SUBMITTED",
        ChecklistReturned => "CHECKLIST_RETURNED",
        ChecklistSignedOff => "CHECKLIST_SIGNED_OFF",
        ChecklistSignOffRefused => "CHECKLIST_SIGN_OFF_REFUSED",
        ChecklistReopened => "CHECKLIST_REOPENED",
        ChecklistExported => "CHECKLIST_EXPORTED",
        /// A person asked a model to suggest answers to chapters of a revision (decision 0051 §8).
        ChecklistSuggestionsRequested => "CHECKLIST_SUGGESTIONS_REQUESTED",
        /// A request ended, with each chapter's outcome — nobody's act.
        ChecklistSuggestionsCompleted => "CHECKLIST_SUGGESTIONS_COMPLETED",
        /// A person dismissed a model's suggestion.
        ChecklistSuggestionDismissed => "CHECKLIST_SUGGESTION_DISMISSED",
        /// A model exchange — source code — was downloaded, by a named reader.
        ChecklistSuggestionExchangeExported => "CHECKLIST_SUGGESTION_EXCHANGE_EXPORTED",
        /// A revision's bundle — document, evidence, measurements, optionally its exchanges — downloaded.
        ChecklistBundleExported => "CHECKLIST_BUNDLE_EXPORTED",
        /// A project's scans asked, or no longer asked, to read excerpts for a model.
        ChecklistExcerptsChanged => "CHECKLIST_EXCERPTS_CHANGED",
        ProjectExported => "PROJECT_EXPORTED",
        /// A scan's evidence bundle — each scanner's provenance and raw output, secret values removed on the
        /// executor, one signed manifest (decision 0049 §4) — left the platform.
        ScanEvidenceExported => "SCAN_EVIDENCE_EXPORTED",
        ReportPluginRegistered => "REPORT_PLUGIN_REGISTERED",
        ReportPluginUpdated => "REPORT_PLUGIN_UPDATED",
        ReportPluginApproved => "REPORT_PLUGIN_APPROVED",
        ReportPluginEnabledChanged => "REPORT_PLUGIN_ENABLED_CHANGED",
        ReportPluginActivated => "REPORT_PLUGIN_ACTIVATED",
        ReportPluginDeactivated => "REPORT_PLUGIN_DEACTIVATED",
        ReportPluginWithdrawn => "REPORT_PLUGIN_WITHDRAWN",
        ForgeConnectionChanged => "FORGE_CONNECTION_CHANGED",
        ForgeConnectionRefused => "FORGE_CONNECTION_REFUSED",
        ForgeDiscoveryRequested => "FORGE_DISCOVERY_REQUESTED",
        ForgeImportApplied => "FORGE_IMPORT_APPLIED",
        ReportRequested => "REPORT_REQUESTED",
        ReportProduced => "REPORT_PRODUCED",
        ReportFailed => "REPORT_FAILED",
        ReportRefused => "REPORT_REFUSED",
        ReportDownloaded => "REPORT_DOWNLOADED",
        IntegrationTokenExpiring => "INTEGRATION_TOKEN_EXPIRING",
        IntegrationTokenStopped => "INTEGRATION_TOKEN_STOPPED",
        IntegrationTokenRestored => "INTEGRATION_TOKEN_RESTORED",
        ChecklistContactChanged => "CHECKLIST_CONTACT_CHANGED",
        ChecklistReminderSent => "CHECKLIST_REMINDER_SENT",
        IntegrationEnabledChanged => "INTEGRATION_ENABLED_CHANGED",
        /// A standing triage rule was proposed (decision 0050 §3), under the rule's id. It waits for a second
        /// person, or — where its proposer may settle alone and it is not about secrets — it is active at once,
        /// which the entry says and the SIEM hears.
        TriageRuleProposed => "TRIAGE_RULE_PROPOSED",
        /// A second person granted a standing triage rule as proposed: it is active from this entry on.
        TriageRuleApproved => "TRIAGE_RULE_APPROVED",
        /// A standing triage rule waiting for approval was turned down by an approver, or withdrawn by its
        /// proposer.
        TriageRuleRefused => "TRIAGE_RULE_REFUSED",
        /// A person stopped a standing triage rule: it decides nothing new, and its issues keep their decision.
        TriageRuleRetired => "TRIAGE_RULE_RETIRED",
        /// A person withdrew a standing triage rule: it decides nothing new, and its issues went back under
        /// review.
        TriageRuleRevoked => "TRIAGE_RULE_REVOKED",
        /// A standing triage rule reached its review date and stopped applying; written by the maintenance
        /// turn, with no actor.
        TriageRuleLapsed => "TRIAGE_RULE_LAPSED",
        /// A scan or an import created issues a standing triage rule settled: one entry per scan and rule, with
        /// the count. No actor: nobody looked at those issues.
        TriageRuleApplied => "TRIAGE_RULE_APPLIED",
        /// Triage decisions reached their review date and came back under review — written by the maintenance
        /// turn, with no actor, one entry per turn that expired any, naming the issues (lot I §4). Each issue's
        /// history holds its own expiry.
        IssueTriageExpired => "ISSUE_TRIAGE_EXPIRED",
        /// An audit dossier for a period — exceptions and their decisions, the triage decisions, the audit trail
        /// and its verification, coverage and scanner versions, one signed manifest — left the platform.
        AuditDossierExported => "AUDIT_DOSSIER_EXPORTED",
        /// An uploaded file the antivirus found malware in, refused with nothing stored
        /// (`vectispire_server::antivirus`).
        UploadInfected => "UPLOAD_INFECTED",
        /// A detached change stopped at its bound (`vectispire_server::pipeline::Cut`): it may be partly applied,
        /// and its own entry may be missing — this one says so.
        RequestCut => "REQUEST_CUT",
        /// Discovered API endpoints and contracts were purged (for one repository or the whole platform).
        AttackSurfaceCleared => "ATTACK_SURFACE_CLEARED",
    }
}
