//! The events no audit entry stands for, built where Java builds them: the backlog's (`IssueSignals`) and
//! the gate's (`GateService.record`). Each is queued in the transaction of what it describes.

use super::cef::CefEvent;
use super::event_type::SecurityEventType;
use crate::backlog::Filed;
use crate::gate::PolicySource;
use crate::instant::Instant;
use crate::target::ScanTarget;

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
    CefEvent::builder(SecurityEventType::SecretLeakDetected, issue.first_seen_at)
        .message(Some(&format!(
            "Secret matching rule {rule} found{path} (issue {})",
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

/// `repository 12`, `container 5` — how the KEV, leak and gate events name a target.
fn target_of(target: ScanTarget) -> String {
    format!("{} {}", target.kind().wire_name(), target.id())
}
