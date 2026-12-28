//! The catalogue of events — Java's `SecurityEventType`.
//!
//! **The signature identifier is a data contract** (decision 0025): a SOC's rules are written on it.
//! `VECTI-SEC-001` and `004` were declared and never emitted, and stay out of circulation. **The wire
//! name is the Java constant's name**: it is what a queued row's `eventType` holds.

use crate::audit::AuditOperation;
use crate::issue::Severity;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Only what is actually emitted is listed: a catalogue of alarms that cannot fire reads as coverage.
    pub enum SecurityEventType {
        CriticalKevDetected => "CRITICAL_KEV_DETECTED",
        SecurityGateFailed => "SECURITY_GATE_FAILED",
        TriageSettled => "TRIAGE_SETTLED",
        MfaBackupCodeUsed => "MFA_BACKUP_CODE_USED",
        SignInThrottled => "SIGN_IN_THROTTLED",
        MfaFailureCeiling => "MFA_FAILURE_CEILING",
        BearerTokenThrottled => "BEARER_TOKEN_THROTTLED",
        AccountChanged => "ACCOUNT_CHANGED",
        AccessGrantChanged => "ACCESS_GRANT_CHANGED",
        ApiKeyIssued => "API_KEY_ISSUED",
        ApiKeyRevoked => "API_KEY_REVOKED",
        AgentChanged => "AGENT_CHANGED",
        AgentResultRefused => "AGENT_RESULT_REFUSED",
        TriageApproved => "TRIAGE_APPROVED",
        TriageRefused => "TRIAGE_REFUSED",
        AuditChainBroken => "AUDIT_CHAIN_BROKEN",
        SecuritySettingChanged => "SECURITY_SETTING_CHANGED",
        AgentSealingKeyRefused => "AGENT_SEALING_KEY_REFUSED",
        PluginChanged => "PLUGIN_CHANGED",
        SarifSourceChanged => "SARIF_SOURCE_CHANGED",
        SarifImportRefused => "SARIF_IMPORT_REFUSED",
        ChecklistTemplateChanged => "CHECKLIST_TEMPLATE_CHANGED",
        ChecklistSignedOff => "CHECKLIST_SIGNED_OFF",
        ChecklistSignOffRefused => "CHECKLIST_SIGN_OFF_REFUSED",
        ReportImportRefused => "REPORT_IMPORT_REFUSED",
        SiemExportStopped => "SIEM_EXPORT_STOPPED",
        SecretLeakDetected => "SECRET_LEAK_DETECTED",
        SlaBreached => "SLA_BREACHED",
        ReportPluginChanged => "REPORT_PLUGIN_CHANGED",
        ProjectExported => "PROJECT_EXPORTED",
        ReportPluginRefused => "REPORT_PLUGIN_REFUSED",
        ForgeConnectionChanged => "FORGE_CONNECTION_CHANGED",
        ForgeImportApplied => "FORGE_IMPORT_APPLIED",
        ForgeConnectionRefused => "FORGE_CONNECTION_REFUSED",
        TrackerContradictsTriage => "TRACKER_CONTRADICTS_TRIAGE",
        IntegrationTokenExpiring => "INTEGRATION_TOKEN_EXPIRING",
        IntegrationTokenStopped => "INTEGRATION_TOKEN_STOPPED",
        IntegrationTokenRestored => "INTEGRATION_TOKEN_RESTORED",
        /// A scan's evidence bundle downloaded (decision 0049 §4): Java's `VECTI-SEC-041`.
        ScanEvidenceExported => "SCAN_EVIDENCE_EXPORTED",
        /// A standing triage rule began to apply (decision 0050 §4): approved by a second person, or activated
        /// by its proposer where one person may settle alone. From then on it settles, without anybody looking,
        /// the findings it matches that no scan has created yet — which is why a SOC hears of it before the
        /// first one. Each application is a `VECTI-SEC-005` of its own, once per scan and rule, with its count.
        TriageRuleActivated => "TRIAGE_RULE_ACTIVATED",
        /// A standing triage rule stopped applying by a person's gesture: retired — its issues keep their
        /// decision — or revoked — its issues back under review at once. A lapse is audited, not signalled:
        /// nothing was decided.
        TriageRuleEnded => "TRIAGE_RULE_ENDED",
        /// An uploaded file refused because the antivirus found malware in it: somebody holding a credential
        /// tried to put it where others download or read it.
        MalwareUploadRefused => "MALWARE_UPLOAD_REFUSED",
        /// The connection test: sent whatever the severity filter says, since it tests the filter's
        /// destination.
        PingTest => "PING_TEST",
    }
}

wire_enum! {
    /// The CEF `outcome` — a property of the type, so a SOC never sees `failure`, `failed` and `FAIL`
    /// for one thing.
    pub enum Outcome {
        Success => "success",
        Failure => "failure",
        Detected => "detected",
    }
}

/// A type whose severity is fixed was given an issue's — Java's `IllegalStateException`: a SOC's rules
/// were written against that severity, and an emitter is not where it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} has a fixed CEF severity")]
pub struct FixedSeverity(pub SecurityEventType);

impl SecurityEventType {
    /// `VECTI-SEC-0xx`: the CEF signature identifier, a SOC's contract.
    #[must_use]
    pub const fn signature_id(self) -> &'static str {
        self.properties().0
    }

    /// The CEF `Name`.
    #[must_use]
    pub const fn description(self) -> &'static str {
        self.properties().1
    }

    /// The type's own severity — every event's, unless the type [follows the
    /// issue](Self::follows_issue_severity).
    #[must_use]
    pub const fn cef_severity(self) -> u8 {
        self.properties().2
    }

    #[must_use]
    pub const fn outcome(self) -> Outcome {
        self.properties().3
    }

    /// Whether an event takes its severity from the issue it reports on ([`cef_severity_of`]): the
    /// remediation-deadline breach alone. At a fixed 6 it sat under the factory minimum, so no breach,
    /// a critical one's included, ever reached a SOC out of the box.
    #[must_use]
    pub const fn follows_issue_severity(self) -> bool {
        matches!(self, Self::SlaBreached)
    }

    const fn properties(self) -> (&'static str, &'static str, u8, Outcome) {
        use Outcome::{Detected, Failure, Success};
        match self {
            Self::CriticalKevDetected => (
                "VECTI-SEC-002",
                "Actively exploited vulnerability (KEV) detected",
                10,
                Detected,
            ),
            Self::SecurityGateFailed => {
                ("VECTI-SEC-003", "Security gate refused a build", 7, Failure)
            }
            Self::TriageSettled => ("VECTI-SEC-005", "Finding settled by triage", 5, Success),
            Self::MfaBackupCodeUsed => ("VECTI-SEC-006", "MFA backup code consumed", 6, Success),
            Self::SignInThrottled => (
                "VECTI-SEC-007",
                "Sign-in failure ceiling reached",
                7,
                Failure,
            ),
            Self::MfaFailureCeiling => ("VECTI-SEC-008", "MFA failure ceiling reached", 7, Failure),
            Self::BearerTokenThrottled => (
                "VECTI-SEC-009",
                "Bearer token failure ceiling reached",
                7,
                Failure,
            ),
            Self::AccountChanged => (
                "VECTI-SEC-010",
                "Account privileges or credentials changed",
                6,
                Success,
            ),
            Self::AccessGrantChanged => ("VECTI-SEC-011", "Team access grant changed", 6, Success),
            Self::ApiKeyIssued => ("VECTI-SEC-012", "API key issued", 5, Success),
            Self::ApiKeyRevoked => ("VECTI-SEC-013", "API key revoked", 4, Success),
            Self::AgentChanged => (
                "VECTI-SEC-014",
                "Agent declared or its credentials changed",
                6,
                Success,
            ),
            Self::AgentResultRefused => (
                "VECTI-SEC-015",
                "Agent result refused: attestation did not verify",
                8,
                Failure,
            ),
            Self::TriageApproved => (
                "VECTI-SEC-016",
                "Four-eyes triage request approved",
                5,
                Success,
            ),
            Self::TriageRefused => (
                "VECTI-SEC-017",
                "Four-eyes triage request refused",
                4,
                Failure,
            ),
            Self::AuditChainBroken => (
                "VECTI-SEC-018",
                "Audit log integrity verification failed",
                10,
                Failure,
            ),
            Self::SecuritySettingChanged => (
                "VECTI-SEC-019",
                "Security-relevant setting changed",
                6,
                Success,
            ),
            Self::AgentSealingKeyRefused => (
                "VECTI-SEC-020",
                "Agent sealing key refused: signature or generation did not verify",
                8,
                Failure,
            ),
            Self::PluginChanged => (
                "VECTI-SEC-021",
                "Analysis plugin registered, changed or activated",
                6,
                Success,
            ),
            Self::SarifSourceChanged => (
                "VECTI-SEC-022",
                "SARIF import source declared or changed",
                6,
                Success,
            ),
            Self::SarifImportRefused => (
                "VECTI-SEC-023",
                "SARIF import refused: undeclared source, scope or tool",
                5,
                Failure,
            ),
            Self::ChecklistTemplateChanged => (
                "VECTI-SEC-024",
                "Checklist template version published or retired",
                6,
                Success,
            ),
            Self::ChecklistSignedOff => ("VECTI-SEC-025", "Checklist signed off", 5, Success),
            Self::ChecklistSignOffRefused => (
                "VECTI-SEC-026",
                "Checklist sign-off refused or returned",
                5,
                Failure,
            ),
            Self::ReportImportRefused => (
                "VECTI-SEC-027",
                "Report import refused: undeclared source, kind or scope",
                5,
                Failure,
            ),
            Self::SiemExportStopped => (
                "VECTI-SEC-028",
                "SIEM export switched off or redirected",
                7,
                Success,
            ),
            Self::SecretLeakDetected => {
                ("VECTI-SEC-029", "Secret leaked in source code", 8, Detected)
            }
            Self::SlaBreached => ("VECTI-SEC-030", "Remediation deadline passed", 6, Detected),
            Self::ReportPluginChanged => (
                "VECTI-SEC-031",
                "Report plugin registered, changed, approved, activated or withdrawn",
                6,
                Success,
            ),
            Self::ProjectExported => (
                "VECTI-SEC-032",
                "Project export left the platform",
                4,
                Success,
            ),
            Self::ReportPluginRefused => (
                "VECTI-SEC-033",
                "Report plugin refused, or its output refused",
                6,
                Failure,
            ),
            Self::ForgeConnectionChanged => (
                "VECTI-SEC-034",
                "Forge connection created, its token or trust replaced, or deleted",
                6,
                Success,
            ),
            Self::ForgeImportApplied => (
                "VECTI-SEC-035",
                "Repositories imported from a forge",
                5,
                Success,
            ),
            Self::ForgeConnectionRefused => (
                "VECTI-SEC-036",
                "Forge connection refused: blocked destination, write scope, or a credential presented to another host",
                5,
                Failure,
            ),
            Self::TrackerContradictsTriage => (
                "VECTI-SEC-037",
                "A tracker contradicts a settled triage decision",
                4,
                Detected,
            ),
            Self::IntegrationTokenExpiring => (
                "VECTI-SEC-038",
                "Integration token expires soon",
                4,
                Detected,
            ),
            Self::IntegrationTokenStopped => (
                "VECTI-SEC-039",
                "Integration token stopped working: expired or refused",
                7,
                Failure,
            ),
            Self::IntegrationTokenRestored => (
                "VECTI-SEC-040",
                "Integration token working again",
                2,
                Success,
            ),
            Self::ScanEvidenceExported => (
                "VECTI-SEC-041",
                "Scan evidence left the platform",
                4,
                Success,
            ),
            Self::TriageRuleActivated => (
                "VECTI-SEC-042",
                "Standing triage rule activated",
                6,
                Success,
            ),
            Self::TriageRuleEnded => (
                "VECTI-SEC-043",
                "Standing triage rule retired or revoked",
                4,
                Success,
            ),
            // Rust's own event, after Java's last (`VECTI-SEC-043`): 041 is Java's scan evidence, and a SOC
            // that read a Java installation's feed keeps its rules.
            Self::MalwareUploadRefused => (
                "VECTI-SEC-044",
                "Uploaded file refused: the antivirus detected malware",
                8,
                Detected,
            ),
            Self::PingTest => ("VECTI-SEC-999", "SIEM connector health check", 1, Success),
        }
    }
}

/// An issue's severity as the CEF severity of an event about it — the one place it is decided. Inside
/// the CEF band of the same name and below its top: 9–10 is kept for what is exploited or broken now.
#[must_use]
pub const fn cef_severity_of(issue: Severity) -> u8 {
    match issue {
        Severity::Critical => 8,
        Severity::High => 7,
        Severity::Medium => 5,
        Severity::Low | Severity::Negligible | Severity::Unknown => 3,
    }
}

/// The event an audit entry signals **on its own**, when its operation says enough. The ambiguous ones
/// — `LOGIN_BLOCKED` is the throttle and also "password sign-in is off", `SETTING_UPDATED` the four-eyes
/// switch and also a branch name — answer `None`: their writers name the event. **No wildcard**: an
/// operation added later has to be placed here, on one side or the other, by whoever adds it.
#[must_use]
pub const fn signalled_by(operation: AuditOperation) -> Option<SecurityEventType> {
    use AuditOperation as Op;
    use SecurityEventType as Event;
    match operation {
        Op::UserCreated
        | Op::UserUpdated
        | Op::UserDeleted
        | Op::UserPasswordReset
        | Op::PasswordChanged
        // A person ending their other sessions is the gesture of one who suspects a stolen session.
        | Op::SessionEnded
        | Op::AccountRequestFiled
        | Op::AccountRequestApproved
        | Op::AccountRequestRejected => Some(Event::AccountChanged),
        // Filing or moving a repository or an image moves it in or out of every project grant at once
        // (decision 0023): who may see it changes, with no grant row touched.
        Op::TeamAccessChanged | Op::ProjectRepositoriesChanged | Op::ProjectContainersChanged => {
            Some(Event::AccessGrantChanged)
        }
        Op::ApiKeyCreated => Some(Event::ApiKeyIssued),
        Op::ApiKeyDeleted => Some(Event::ApiKeyRevoked),
        Op::AgentCreated
        | Op::AgentUpdated
        | Op::AgentDeleted
        | Op::AgentSigningKeyPinned
        | Op::AgentSealingKeyReset => Some(Event::AgentChanged),
        Op::AgentResultRefused => Some(Event::AgentResultRefused),
        Op::AgentSealingKeyRefused => Some(Event::AgentSealingKeyRefused),
        // A disabled SIEM transport is a SOC's own feed being cut (decision 0040 §4).
        Op::GatePolicyUpdated | Op::IntegrationEnabledChanged => Some(Event::SecuritySettingChanged),
        Op::PluginRegistered
        | Op::PluginUpdated
        | Op::PluginEnabledChanged
        | Op::PluginActivated
        | Op::PluginDeactivated
        | Op::PluginSignatureWaived
        | Op::PluginSignatureWaiverRevoked => Some(Event::PluginChanged),
        Op::SarifSourceChanged => Some(Event::SarifSourceChanged),
        Op::SarifImportRefused => Some(Event::SarifImportRefused),
        Op::ReportImportRefused => Some(Event::ReportImportRefused),
        Op::ProjectExported => Some(Event::ProjectExported),
        Op::ScanEvidenceExported => Some(Event::ScanEvidenceExported),
        Op::ReportRefused => Some(Event::ReportPluginRefused),
        Op::ForgeConnectionRefused => Some(Event::ForgeConnectionRefused),
        Op::TriageContradictedByTracker => Some(Event::TrackerContradictsTriage),
        Op::IntegrationTokenExpiring => Some(Event::IntegrationTokenExpiring),
        Op::IntegrationTokenStopped => Some(Event::IntegrationTokenStopped),
        Op::IntegrationTokenRestored => Some(Event::IntegrationTokenRestored),
        Op::UploadInfected => Some(Event::MalwareUploadRefused),
        // A rule granted is the activation; a rule a person stopped or withdrew is its end, either verb.
        Op::TriageRuleApproved => Some(Event::TriageRuleActivated),
        Op::TriageRuleRetired | Op::TriageRuleRevoked => Some(Event::TriageRuleEnded),
        Op::ReportPluginRegistered
        | Op::ReportPluginUpdated
        | Op::ReportPluginApproved
        | Op::ReportPluginEnabledChanged
        | Op::ReportPluginActivated
        | Op::ReportPluginDeactivated
        | Op::ReportPluginWithdrawn => Some(Event::ReportPluginChanged),
        Op::ChecklistTemplatePublished => Some(Event::ChecklistTemplateChanged),
        Op::ChecklistSignedOff => Some(Event::ChecklistSignedOff),
        // Returned is refused by another name: what was submitted for signature did not get it.
        Op::ChecklistSignOffRefused | Op::ChecklistReturned => Some(Event::ChecklistSignOffRefused),
        Op::LoginSuccess
        | Op::LoginFailure
        | Op::LoginBlocked
        | Op::SettingUpdated
        // A refused save changed nothing; one that decides what the deployment protects would be signalled
        // when it is accepted, as `SETTING_UPDATED`.
        | Op::SettingRefused
        | Op::IssueTriaged
        // A review date passing decides nothing; the dossier is read by auditors, not attackers' tooling.
        | Op::IssueTriageExpired
        | Op::AuditDossierExported
        | Op::ScanTriggered
        | Op::AiReviewRequested
        | Op::ReportExported
        | Op::TicketCreated
        | Op::TicketLinked
        | Op::TicketClosed
        | Op::TicketSynced
        | Op::ControlDeclared
        | Op::TeamUpdated
        | Op::AccessDenied
        | Op::CertifiedScopeChanged
        | Op::ThreatIntelSynced
        | Op::AgentCredentialSent
        | Op::AgentResultSubmitted
        | Op::BadgePublished
        | Op::AgentScanFailed
        | Op::ScanAttemptsRepaired
        // Every restart of every agent: the refusal is the event, the rotation is routine.
        | Op::AgentSealingKeyAccepted
        | Op::RuleSetUploaded
        | Op::RuleSetActivated
        | Op::RuleSetDeactivated
        | Op::PostureDigestSent
        | Op::SolutionUpdated
        | Op::ProjectUpdated
        | Op::SarifImported
        | Op::CoverageImported
        | Op::TestReportImported
        | Op::BuildSbomImported
        | Op::ChecklistTemplateImported
        | Op::ChecklistTemplateLayoutConfirmed
        | Op::ChecklistTemplateItemsPaired
        | Op::ChecklistTemplateEvidenceSet
        | Op::ChecklistTemplateRulesBound
        | Op::ChecklistTemplateDerived
        | Op::ChecklistTemplateRetired
        | Op::ChecklistOpened
        | Op::ChecklistMovedToVersion
        | Op::ChecklistAnswered
        | Op::ChecklistEvidenceAdded
        | Op::ChecklistEvidenceWithdrawn
        | Op::ChecklistSubmitted
        | Op::ChecklistReopened
        | Op::ChecklistExported
        | Op::ForgeConnectionChanged
        | Op::ForgeImportApplied
        | Op::ReportRequested
        | Op::ReportProduced
        | Op::ReportFailed
        | Op::ForgeDiscoveryRequested
        | Op::ReportDownloaded
        | Op::ChecklistContactChanged
        | Op::ChecklistReminderSent
        // Suggestions are work, and code leaving for a public model is already governed by the audited
        // acknowledgement (decision 0051 §8): no SIEM event.
        | Op::ChecklistSuggestionsRequested
        | Op::ChecklistSuggestionsCompleted
        | Op::ChecklistSuggestionDismissed
        | Op::ChecklistSuggestionExchangeExported
        | Op::ChecklistBundleExported
        | Op::ChecklistExcerptsChanged
        // Dedicated OWASP ASVS project assessments are governance declarations, not SIEM alerts.
        | Op::AsvsLevelUpdated
        | Op::AsvsRequirementDecided
        // A proposal settles nothing until it is active; its writer names VECTI-SEC-042 when one person may
        // activate it alone and it did. A refusal or a lapse decides nothing.
        | Op::TriageRuleProposed
        | Op::TriageRuleRefused
        | Op::TriageRuleLapsed
        // A rule's application is signalled in the scan's own transaction, as VECTI-SEC-005 with its count,
        // before this entry is even written: mapping it here would send it twice.
        | Op::TriageRuleApplied
        // A defect of this process, said at error level in its log; the entry is for whoever reads the trail
        // past the change it may stand for.
        | Op::RequestCut
        // Clearing discovered API inventory is recorded in the audit trail; the next scan repopulates it.
        | Op::AttackSurfaceCleared => None,
    }
}

/// The catalogue as a SOC sees it: identifiers in their order, the wire names a queued row is read back
/// by, and the severity and outcome each type carries — a SOC's rules and the export's minimum are
/// written against those, so a changed figure is a broken contract, not a refactoring.
#[cfg(test)]
mod tests {
    use super::*;

    fn number(event_type: SecurityEventType) -> u16 {
        event_type
            .signature_id()
            .strip_prefix("VECTI-SEC-")
            .filter(|digits| digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|digits| digits.parse().ok())
            .unwrap_or_else(|| panic!("{}", event_type.signature_id()))
    }

    #[test]
    fn identifiers_rise_in_the_catalogues_order_and_the_test_comes_last() {
        let numbers: Vec<u16> = SecurityEventType::ALL.iter().map(|t| number(*t)).collect();
        assert!(
            numbers.windows(2).all(|pair| pair[0] < pair[1]),
            "{numbers:?}"
        );
        assert_eq!(numbers.first(), Some(&2));
        assert_eq!(
            SecurityEventType::ALL.last(),
            Some(&SecurityEventType::PingTest)
        );
        assert_eq!(numbers.last(), Some(&999));
        // A new type takes the next number: none skipped but the two retired ones, below the test's.
        let issued: Vec<u16> = numbers[..numbers.len() - 1].to_vec();
        let expected: Vec<u16> = (2..=44).filter(|n| *n != 4).collect();
        assert_eq!(issued, expected);
    }

    #[test]
    fn each_type_is_read_back_from_its_wire_name_and_nothing_else() {
        for event_type in SecurityEventType::ALL {
            assert_eq!(
                SecurityEventType::from_wire(event_type.wire_name()),
                Some(*event_type)
            );
            assert_eq!(
                SecurityEventType::from_wire(&event_type.wire_name().to_lowercase()),
                None,
                "{event_type:?}: a queued row is read as written"
            );
        }
        for unknown in ["", "VECTI-SEC-002", "CriticalKevDetected", "PING_TEST "] {
            assert_eq!(SecurityEventType::from_wire(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn the_severity_and_outcome_of_each_type_are_frozen() {
        use Outcome::{Detected as D, Failure as F, Success as S};
        #[rustfmt::skip]
        let expected = [
            (2, 10, D), (3, 7, F), (5, 5, S), (6, 6, S), (7, 7, F), (8, 7, F), (9, 7, F),
            (10, 6, S), (11, 6, S), (12, 5, S), (13, 4, S), (14, 6, S), (15, 8, F), (16, 5, S),
            (17, 4, F), (18, 10, F), (19, 6, S), (20, 8, F), (21, 6, S), (22, 6, S), (23, 5, F),
            (24, 6, S), (25, 5, S), (26, 5, F), (27, 5, F), (28, 7, S), (29, 8, D), (30, 6, D),
            (31, 6, S), (32, 4, S), (33, 6, F), (34, 6, S), (35, 5, S), (36, 5, F), (37, 4, D),
            (38, 4, D), (39, 7, F), (40, 2, S), (41, 4, S), (42, 6, S), (43, 4, S), (44, 8, D),
            (999, 1, S),
        ];
        let actual: Vec<(u16, u8, Outcome)> = SecurityEventType::ALL
            .iter()
            .map(|t| (number(*t), t.cef_severity(), t.outcome()))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn the_outcomes_are_three_lower_case_words() {
        assert_eq!(
            Outcome::ALL
                .iter()
                .map(|o| o.wire_name())
                .collect::<Vec<_>>(),
            ["success", "failure", "detected"]
        );
    }
}
