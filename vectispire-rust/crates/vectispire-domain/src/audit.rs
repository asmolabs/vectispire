//! The audit log's operations and its hash chain — Java's `AuditOperation` and `AuditChain`.
//!
//! Each entry hashes its predecessor's hash with its own content. Deleting or editing a row breaks
//! the chain at that point; [`verify_chain`] says where. Concurrent writers of several instances
//! may legitimately start branches (several roots), never fork one: the storage takes the chain's
//! row lock before reading the head.

use std::collections::{HashMap, HashSet};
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
    }
}

/// The operation of the entry an erasure is recorded by: the account's deletion. Every entry pseudonymised
/// names it (`t_audit_log.erased_by`), and [`verify_chain`] accepts an erased entry only when it does — an
/// erasure that no chained entry announces is a tampering.
pub const ERASURE_OPERATION: AuditOperation = AuditOperation::UserDeleted;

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
    /// The id of the entry recording the erasure that pseudonymised this one (`t_audit_log.erased_by`,
    /// the domain's `erasure` module); `None` for an entry as written.
    pub erased_by: Option<String>,
}

impl VerifiableEntry {
    fn hash(&self) -> Option<&str> {
        self.entry_hash.as_deref().filter(|h| !h.is_empty())
    }

    fn erasure(&self) -> Option<&str> {
        self.erased_by
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
    }
}

/// The outcome of a verification: the first break found, how many rows predate the chain, and how many
/// chained entries were pseudonymised by an erasure — linked, but their content no longer provable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub broken: Option<String>,
    /// The id of the entry the break was found at — what the offline verifier reports as the first broken
    /// link; `None` when the chain holds.
    pub broken_entry: Option<String>,
    pub unverifiable: usize,
    pub erased: usize,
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
///
/// **An erased entry keeps its hash and its link**, so its successor still verifies and a deletion around
/// it is still caught; only its own content is no longer compared with its hash — it was pseudonymised
/// after it was hashed (the domain's `erasure` module). It is accepted only when it names, in `erased_by`, a chained
/// entry of [`ERASURE_OPERATION`] written at or after it: an entry rewritten by hand and
/// marked erased to hide it still breaks the chain unless an erasure was also appended, in the open.
#[must_use]
pub fn verify_chain(entries: &[VerifiableEntry]) -> Verification {
    let chained: Vec<&VerifiableEntry> = entries.iter().filter(|e| e.hash().is_some()).collect();
    let unverifiable = entries.len() - chained.len();
    let known: HashSet<&str> = chained.iter().filter_map(|e| e.hash()).collect();
    let by_id: HashMap<&str, &VerifiableEntry> =
        chained.iter().map(|e| (e.id.trim(), *e)).collect();
    let mut erased = 0;
    let broken = |id: &str, reason: String| Verification {
        broken: Some(reason),
        broken_entry: Some(id.trim().to_owned()),
        unverifiable,
        erased: 0,
    };

    if let Some(oldest) = chained.iter().filter_map(|e| e.entry.timestamp).min() {
        let late_unhashed = entries
            .iter()
            .find(|e| e.hash().is_none() && e.entry.timestamp.is_some_and(|at| at > oldest));
        if let Some(entry) = late_unhashed {
            return broken(
                &entry.id,
                format!(
                    "Entry {} has no hash although the chaining had started: the row was inserted or modified.",
                    entry.id
                ),
            );
        }
    }

    for entry in entries {
        if let Some(erasure) = entry.erasure() {
            let recorded = by_id.get(erasure).is_some_and(|by| {
                by.entry.operation_type == ERASURE_OPERATION.wire_name()
                    && by.entry.timestamp >= entry.entry.timestamp
            });
            if !recorded {
                return broken(
                    &entry.id,
                    format!(
                        "Entry {}: it is marked erased by \"{erasure}\", which is no erasure recorded in the chain.",
                        entry.id
                    ),
                );
            }
        }
    }

    for entry in &chained {
        if entry.erasure().is_some() {
            erased += 1;
        } else if entry.hash() != Some(compute_entry_hash(&entry.entry).as_str()) {
            return broken(
                &entry.id,
                format!(
                    "Entry {}: its own content no longer matches its hash.",
                    entry.id
                ),
            );
        }
        // A `None` predecessor is a root: one per branch, one branch per instance that wrote at
        // the same moment as another.
        if let Some(previous) = entry.entry.previous_hash.as_deref()
            && !known.contains(previous)
        {
            return broken(
                &entry.id,
                format!(
                    "Entry {}: its predecessor \"{previous}\" has vanished from the log — an earlier entry was deleted.",
                    entry.id
                ),
            );
        }
    }
    Verification {
        broken: None,
        broken_entry: None,
        unverifiable,
        erased,
    }
}

/// Where an exported log is out of the order it was written in, if it is: `(entry id, reason)`.
///
/// [`verify_chain`] reads the log as a set — it is how the table is read, in no order of its own. A file is
/// a sequence, and the writer's: oldest first, each entry dated strictly after its predecessor
/// (`storage::audit`'s monotonic clock and the chain's lock). So in an export each entry's timestamp is at
/// least the one before it, and the entry it links to comes before it — a row moved elsewhere in the file
/// breaks one or the other, though no hash changed. A tie on the millisecond is tolerated either way: the
/// file orders ties by id, which says nothing of which was written first.
#[must_use]
pub fn out_of_order(entries: &[VerifiableEntry]) -> Option<(String, String)> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut latest: Option<Instant> = None;
    for entry in entries {
        let at = entry.entry.timestamp;
        if let (Some(at), Some(latest)) = (at, latest)
            && at < latest
        {
            return Some((
                entry.id.trim().to_owned(),
                format!(
                    "Entry {} is dated before the entry above it: the file is not in the order the log was written.",
                    entry.id.trim()
                ),
            ));
        }
        latest = latest.max(at);
        if let Some(previous) = entry.entry.previous_hash.as_deref()
            && let Some(hash) = entry.hash()
        {
            let tied = entries
                .iter()
                .find(|e| e.hash() == Some(previous))
                .is_some_and(|p| p.entry.timestamp == at);
            if !seen.contains(previous) && !tied {
                return Some((
                    entry.id.trim().to_owned(),
                    format!(
                        "Entry {} links to an entry that comes after it in the file: rows were moved.",
                        entry.id.trim()
                    ),
                ));
            }
            seen.insert(hash);
        } else if let Some(hash) = entry.hash() {
            seen.insert(hash);
        }
    }
    None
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
                erased_by: source.erased_by.clone(),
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
            erased_by: None,
        }
    }

    #[test]
    fn an_export_moved_out_of_order_is_seen() {
        let chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        assert_eq!(out_of_order(&chain), None);
        let mut swapped = chain.clone();
        swapped.swap(1, 2);
        // Still a valid chain as a set: only the order says the file was edited.
        assert!(verify_chain(&swapped).broken.is_none());
        assert_eq!(
            out_of_order(&swapped).map(|(id, _)| id),
            Some("e3".to_owned())
        );
        // Two entries on one millisecond are listed by id, which may put the later one first.
        let mut tied = chain.clone();
        tied[2].entry.timestamp = tied[1].entry.timestamp;
        let mut tied = rebuild_chain(&tied);
        tied.swap(1, 2);
        assert_eq!(out_of_order(&tied), None);
    }

    #[test]
    fn a_break_names_its_entry() {
        let mut chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        chain[1].entry.description = Some("edited".into());
        assert_eq!(verify_chain(&chain).broken_entry.as_deref(), Some("e2"));
    }

    #[test]
    fn a_rebuilt_chain_verifies() {
        let chain = rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c")]);
        assert_eq!(
            verify_chain(&chain),
            Verification {
                broken: None,
                broken_entry: None,
                unverifiable: 0,
                erased: 0,
            }
        );
    }

    /// The chain of `rebuild_chain(a, b, c)` plus the deletion of an account at second 4, recorded as
    /// the erasure — what `accounts::delete` and the deletion's entry leave.
    fn with_erasure() -> Vec<VerifiableEntry> {
        let mut deletion = entry(4, "Account 7 deleted");
        deletion.entry.operation_type = AuditOperation::UserDeleted.wire_name().to_owned();
        rebuild_chain(&[entry(1, "a"), entry(2, "b"), entry(3, "c"), deletion])
    }

    fn erase(entry: &mut VerifiableEntry, by: &str) {
        entry.entry.user_id = Some("erased:7".into());
        entry.entry.description = Some("pseudonymised".into());
        entry.erased_by = Some(by.into());
    }

    #[test]
    fn an_erased_entry_keeps_the_chain_verifiable() {
        let mut chain = with_erasure();
        erase(&mut chain[1], "e4");
        assert_eq!(
            verify_chain(&chain),
            Verification {
                broken: None,
                broken_entry: None,
                unverifiable: 0,
                erased: 1,
            }
        );
        // Erasure is no licence: a deletion next to an erased entry is still caught.
        chain.remove(0);
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("vanished"))
        );
    }

    #[test]
    fn an_erasure_no_chained_entry_records_is_a_tampering() {
        // Marked erased by an entry that does not exist.
        let mut chain = with_erasure();
        erase(&mut chain[1], "e9");
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("e2") && b.contains("e9"))
        );
        // By an entry that is no erasure.
        let mut chain = with_erasure();
        erase(&mut chain[1], "e3");
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("e2"))
        );
        // By an erasure written before it.
        let mut chain = with_erasure();
        chain[0].entry.operation_type = AuditOperation::UserDeleted.wire_name().to_owned();
        let relinked = rebuild_chain(&chain);
        let mut chain = relinked;
        erase(&mut chain[1], "e1");
        assert!(
            verify_chain(&chain)
                .broken
                .is_some_and(|b| b.contains("e2"))
        );
        // The erasure entry itself, unchained, records nothing.
        let mut chain = with_erasure();
        chain[3].entry_hash = None;
        erase(&mut chain[1], "e4");
        assert!(verify_chain(&chain).broken.is_some());
    }

    #[test]
    fn an_entry_erased_at_the_erasures_own_instant_is_accepted() {
        let mut chain = with_erasure();
        chain[3].entry.timestamp = chain[2].entry.timestamp;
        let mut chain = rebuild_chain(&chain);
        erase(&mut chain[2], "e4");
        assert_eq!(verify_chain(&chain).broken, None);
    }

    #[test]
    fn an_erasure_entry_may_itself_be_erased_later() {
        let mut deletion = entry(5, "Account 8 deleted");
        deletion.id = "e5".into();
        deletion.entry.operation_type = AuditOperation::UserDeleted.wire_name().to_owned();
        let mut rows = with_erasure();
        rows.push(deletion);
        let mut chain = rebuild_chain(&rows);
        erase(&mut chain[1], "e4");
        erase(&mut chain[3], "e5");
        assert_eq!(verify_chain(&chain).erased, 2);
        assert_eq!(verify_chain(&chain).broken, None);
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
                broken_entry: None,
                unverifiable: 1,
                erased: 0,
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
