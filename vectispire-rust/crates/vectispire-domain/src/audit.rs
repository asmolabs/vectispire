//! The audit log's operations and its hash chain — Java's `AuditOperation` and `AuditChain`.
//!
//! Each entry hashes its predecessor's hash with its own content. Deleting or editing a row breaks
//! the chain at that point; [`verify_chain`] says where. Concurrent writers of several instances
//! may legitimately start branches (several roots), never fork one: the storage takes the chain's
//! row lock before reading the head.

use std::collections::HashSet;
use vectispire_kernel::digest::{canonical_instant, sha256_fields};
use vectispire_kernel::instant::Instant;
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
        ProjectExported => "PROJECT_EXPORTED",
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
        /// An uploaded file the antivirus found malware in, refused with nothing stored
        /// (`vectispire_server::antivirus`).
        UploadInfected => "UPLOAD_INFECTED",
        /// A detached change stopped at its bound (`vectispire_server::pipeline::Cut`): it may be partly applied,
        /// and its own entry may be missing — this one says so.
        RequestCut => "REQUEST_CUT",
    }
}

/// What the hash covers, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub previous_hash: Option<String>,
    /// As the database returns it; canonicalised here, never by the caller.
    pub timestamp: Option<Instant>,
    pub operation_type: String,
    pub resource_id: Option<String>,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiableEntry {
    pub id: String,
    /// `None` or empty for a row written before the chain existed.
    pub entry_hash: Option<String>,
    pub entry: Entry,
}

impl VerifiableEntry {
    fn hash(&self) -> Option<&str> {
        self.entry_hash.as_deref().filter(|h| !h.is_empty())
    }
}

/// The outcome of a verification: the first break found, and how many rows predate the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub broken: Option<String>,
    pub unverifiable: usize,
}

#[must_use]
pub fn compute_entry_hash(entry: &Entry) -> String {
    let timestamp = entry.timestamp.map(canonical_instant);
    sha256_fields([
        entry.previous_hash.as_deref(),
        timestamp.as_deref(),
        Some(entry.operation_type.as_str()),
        entry.resource_id.as_deref(),
        entry.user_id.as_deref(),
        entry.ip_address.as_deref(),
        entry.user_agent.as_deref(),
        entry.description.as_deref(),
    ])
}

/// Checks every hash and every link.
///
/// A row without a hash is legitimate only if it is dated *strictly before* the oldest chained
/// entry — a row from before the switchover. One dated after means a row inserted or rewritten
/// by hand. A predecessor that no longer exists means an entry was deleted.
#[must_use]
pub fn verify_chain(entries: &[VerifiableEntry]) -> Verification {
    let chained: Vec<&VerifiableEntry> = entries.iter().filter(|e| e.hash().is_some()).collect();
    let unverifiable = entries.len() - chained.len();
    let known: HashSet<&str> = chained.iter().filter_map(|e| e.hash()).collect();
    let broken = |reason: String| Verification {
        broken: Some(reason),
        unverifiable,
    };

    if let Some(oldest) = chained.iter().filter_map(|e| e.entry.timestamp).min() {
        let late_unhashed = entries
            .iter()
            .find(|e| e.hash().is_none() && e.entry.timestamp.is_some_and(|at| at > oldest));
        if let Some(entry) = late_unhashed {
            return broken(format!(
                "Entry {} has no hash although the chaining had started: the row was inserted or modified.",
                entry.id
            ));
        }
    }

    for entry in &chained {
        if entry.hash() != Some(compute_entry_hash(&entry.entry).as_str()) {
            return broken(format!(
                "Entry {}: its own content no longer matches its hash.",
                entry.id
            ));
        }
        // A `None` predecessor is a root: one per branch, one branch per instance that wrote at
        // the same moment as another.
        if let Some(previous) = entry.entry.previous_hash.as_deref()
            && !known.contains(previous)
        {
            return broken(format!(
                "Entry {}: its predecessor \"{previous}\" has vanished from the log — an earlier entry was deleted.",
                entry.id
            ));
        }
    }
    Verification {
        broken: None,
        unverifiable,
    }
}

/// Re-links entries in the order given, each onto the previous one's new hash — the repair an
/// administrator runs after an accepted break, never something done silently.
#[must_use]
pub fn rebuild_chain(entries: &[VerifiableEntry]) -> Vec<VerifiableEntry> {
    let mut previous: Option<String> = None;
    entries
        .iter()
        .map(|source| {
            let entry = Entry {
                previous_hash: previous.take(),
                ..source.entry.clone()
            };
            let hash = compute_entry_hash(&entry);
            previous = Some(hash.clone());
            VerifiableEntry {
                id: source.id.clone(),
                entry_hash: Some(hash),
                entry,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: u8) -> Instant {
        Instant::utc(2026, 1, 1, 0, 0, second).expect("valid")
    }

    fn entry(second: u8, description: &str) -> VerifiableEntry {
        VerifiableEntry {
            id: format!("e{second}"),
            entry_hash: None,
            entry: Entry {
                previous_hash: None,
                timestamp: Some(at(second)),
                operation_type: AuditOperation::LoginSuccess.wire_name().to_owned(),
                resource_id: Some("1".into()),
                user_id: Some("alice".into()),
                ip_address: None,
                user_agent: None,
                description: Some(description.into()),
            },
        }
    }

    #[test]
    fn a_rebuilt_chain_verifies() {
        let chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        assert_eq!(
            verify_chain(&chain),
            Verification {
                broken: None,
                unverifiable: 0
            }
        );
    }

    #[test]
    fn an_edit_and_a_deletion_are_caught() {
        let mut chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        let mut edited = chain.clone();
        edited[1].entry.description = Some("B".into());
        assert!(
            verify_chain(&edited)
                .broken
                .is_some_and(|b| b.contains("e2"))
        );
        chain.remove(1);
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("vanished"))
        );
    }

    #[test]
    fn rows_before_the_chain_are_unverifiable_and_rows_after_are_breaks() {
        let mut rows = vec![entry(0, "old")];
        rows.extend(rebuild_chain(&[entry(1, "a"), entry(2, "b")]));
        assert_eq!(
            verify_chain(&rows),
            Verification {
                broken: None,
                unverifiable: 1
            }
        );
        rows.push(entry(5, "forged"));
        assert!(verify_chain(&rows).broken.is_some_and(|b| b.contains("e5")));
    }

    #[test]
    fn the_hash_is_the_java_formula() {
        let e = &entry(1, "a").entry;
        let expected = vectispire_kernel::digest::sha256_hex(
            "\u{0}2026-01-01T00:00:01.000Z\u{0}LOGIN_SUCCESS\u{0}1\u{0}alice\u{0}\u{0}\u{0}a",
        );
        assert_eq!(compute_entry_hash(e), expected);
    }
}
