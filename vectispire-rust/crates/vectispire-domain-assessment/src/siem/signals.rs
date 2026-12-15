//! The events no audit entry stands for, built where Java builds them: the backlog's (`IssueSignals`) and
//! the gate's (`GateService.record`). Each is queued in the transaction of what it describes.

use super::cef::CefEvent;
use super::event_type::SecurityEventType;
use crate::backlog::Filed;
use crate::gate::PolicySource;
use crate::issue::Severity;
use crate::target::ScanTarget;
use vectispire_kernel::instant::{Duration, Instant};

/// `VECTI-SEC-029`, once per new high secret ([`crate::backlog::Issue::is_leak`]), at the issue's first
/// sighting. Its number, its target, its rule — **never its description**: for a secret it is the
/// scanner's prose, and nothing on this path should come near the matched value.
#[must_use]
pub fn secret_leak(filed: &Filed) -> CefEvent {
    let issue = &filed.issue;
    // Java concatenates: an absent rule reads "null", an absent path adds nothing.
    let rule = issue.identifier.as_deref().unwrap_or("null");
    let path = issue
        .file_path
        .as_deref()
        .map_or_else(String::new, |path| format!(" in {path}"));
    // Announced whether a standing rule settled it or not (decision 0050 §4–§5): the SOC hears of every
    // leak, and of the rule that decided it without anybody looking.
    let ruled = issue.triage.rule_id.map_or_else(String::new, |rule| {
        format!(", settled by standing rule {rule}")
    });
    CefEvent::builder(SecurityEventType::SecretLeakDetected, issue.first_seen_at)
        .message(Some(&format!(
            "Secret matching rule {rule} found{path} (issue {}{ruled})",
            filed.id
        )))
        .target(Some(&target_of(issue.target)))
        .identifier(issue.identifier.as_deref())
        .build()
}

/// `VECTI-SEC-003`: a pipeline asked the gate and was refused. A refusal leaves no audit entry — the
/// verdict register is its record — so it is queued with the verdict.
#[must_use]
pub fn gate_refused(
    violations: usize,
    source: PolicySource,
    user: Option<&str>,
    ip_address: Option<&str>,
    target: ScanTarget,
    at: Instant,
) -> CefEvent {
    CefEvent::builder(SecurityEventType::SecurityGateFailed, at)
        .message(Some(&format!(
            "{violations} violation(s) against the {} policy",
            source.wire_name().to_lowercase()
        )))
        .user(user)
        .source_ip(ip_address)
        .action(Some("GATE_EVALUATED"))
        .target(Some(&target_of(target)))
        .build()
}

/// An open, undecided issue whose remediation deadline passed — what [`sla_breach`] tells the SOC of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LateIssue {
    pub id: i64,
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub first_seen_at: Instant,
    /// `None` for a row naming no target, which Java's event names as no target either.
    pub target: Option<ScanTarget>,
}

/// `VECTI-SEC-030`, once per issue, when its remediation deadline passed — Java's `IssueSignals.slaBreach`.
/// Stamped with the moment the window closed (`due_at`), not with the turn that noticed; as severe as the
/// issue, so the export's minimum is compared with that. Its number, its target, its identifier and its
/// package — never its description, which for a secret is the scanner's prose.
#[must_use]
pub fn sla_breach(
    issue: &LateIssue,
    severity: Severity,
    window: Duration,
    due_at: Instant,
) -> CefEvent {
    let builder = CefEvent::builder(SecurityEventType::SlaBreached, due_at);
    // The type follows the issue's severity: the builder refuses only a type that does not.
    let builder = match builder.issue_severity(severity) {
        Ok(graded) => graded,
        Err(fixed) => CefEvent::builder(fixed.0, due_at),
    };
    // Java concatenates: an absent identifier reads "null".
    builder
        .message(Some(&format!(
            "{} issue {} ({}) passed its {}-day remediation deadline, open since {}",
            severity.wire_name().to_uppercase(),
            issue.id,
            issue.identifier.as_deref().unwrap_or("null"),
            window.whole_days(),
            issue.first_seen_at.java_string()
        )))
        .target(issue.target.map(target_of).as_deref())
        .identifier(issue.identifier.as_deref())
        .component(issue.package_name.as_deref())
        .build()
}

/// `repository 12`, `container 5` — how the KEV, leak and gate events name a target.
fn target_of(target: ScanTarget) -> String {
    format!("{} {}", target.kind().wire_name(), target.id())
}
