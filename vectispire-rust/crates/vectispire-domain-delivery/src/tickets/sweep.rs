//! Which issue the sweep opens a ticket for — Java's `TicketSweepService`: **driven by the gate policy, not
//! by a second threshold**. "Open a ticket for what would fail a build" leaves one place where "serious enough
//! to act on" is defined, and the gate is evaluated issue by issue, so that an issue's ticket depends on the
//! issue itself and not on which others happen to be open.

use super::tracker::TicketableIssue;
use crate::gate::{
    self, GateIssue, PolicyScope, PolicyVersion, RequestedPolicy, ResolveFor, ResolvedPolicy,
    StoredPolicy,
};
use crate::target::ScanTarget;
use std::collections::HashMap;

/// An open issue with no ticket yet, as the sweep reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct SweepCandidate {
    /// `None` for a row attached to neither target: it falls back to the global policy rather than
    /// resolving a scope that looks up nothing.
    pub target: Option<ScanTarget>,
    pub gate: GateIssue,
    /// `None` when the issue's type is one this version does not know: Java's formatting fails on it,
    /// and the issue is tried again at the next pass.
    pub ticketable: Option<TicketableIssue>,
}

/// The active policies by the scope they apply to, read once a pass.
#[derive(Debug, Clone, Default)]
pub struct ActivePolicies(HashMap<PolicyScope, StoredPolicy>);

impl ActivePolicies {
    #[must_use]
    pub fn of(versions: &[PolicyVersion]) -> Self {
        Self(versions.iter().map(|v| (v.scope, v.stored)).collect())
    }

    /// The policy in force for the issue's target, hardened by nothing — the sweep asks for no relaxation.
    #[must_use]
    pub fn resolved(&self, target: Option<ScanTarget>) -> ResolvedPolicy {
        gate::resolve(
            target.and_then(|t| self.0.get(&PolicyScope::Target(t)).copied()),
            self.0.get(&PolicyScope::Global).copied(),
            &RequestedPolicy::default(),
            ResolveFor::Target,
        )
    }
}

impl SweepCandidate {
    /// Whether the issue would fail a build under the policy in force for its target: no coverage rule, no
    /// examination — the issue judged alone. Below the bar, **no marker either**: the policy may be
    /// tightened tomorrow, and the issue must become a candidate again then.
    #[must_use]
    pub fn breaches(&self, policies: &ActivePolicies) -> Option<ResolvedPolicy> {
        let resolved = policies.resolved(self.target);
        let verdict = gate::evaluate(
            std::slice::from_ref(&self.gate),
            &resolved.policy,
            &[],
            None,
        );
        (!verdict.passed).then_some(resolved)
    }

    /// `TICKET_CREATED`'s sentence: the ticket, the finding, the policy that called for it — and, when a
    /// person attached another reference while the tracker answered, that the new ticket is not recorded.
    #[must_use]
    pub fn opened_description(
        &self,
        reference: &str,
        resolved: &ResolvedPolicy,
        recorded: bool,
    ) -> String {
        let finding = self.gate.identifier.clone().unwrap_or_else(|| {
            self.gate
                .kind
                .map_or_else(|| "null".to_owned(), |kind| kind.wire_name().to_owned())
        });
        format!(
            "Ticket {reference} opened for {finding} ({}){}",
            resolved.describe_source(),
            if recorded {
                ""
            } else {
                "; not recorded on the issue, which carries a reference attached meanwhile"
            }
        )
    }
}

/// `TICKET_CLOSED`'s sentence.
#[must_use]
pub fn closed_description(reference: &str) -> String {
    format!("Ticket {reference} automatically closed after issue resolution")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::{GatePolicy, PolicyVersion};
    use crate::issue::{FindingType, Severity};
    use vectispire_kernel::ids::RepositoryId;
    use vectispire_kernel::instant::Instant;

    fn candidate(severity: Severity, target: ScanTarget) -> SweepCandidate {
        SweepCandidate {
            target: Some(target),
            gate: GateIssue {
                id: 1,
                open: true,
                kind: Some(FindingType::Vulnerability),
                severity,
                identifier: Some("CVE-1".to_owned()),
                package_name: None,
                fix_versions: None,
                kev: false,
                triage: None,
            },
            ticketable: None,
        }
    }

    #[test]
    fn the_targets_own_policy_decides_and_the_global_one_backs_it() {
        let target = ScanTarget::Repository(RepositoryId(7));
        let lenient = GatePolicy {
            fail_on_severity: None,
            ..GatePolicy::BUILT_IN
        };
        let versions = vec![PolicyVersion {
            scope: PolicyScope::Target(target),
            stored: StoredPolicy {
                policy: lenient,
                version: 3,
            },
            note: None,
            created_by: None,
            created_at: Instant::utc(2026, 1, 1, 0, 0, 0).unwrap_or_else(Instant::now),
        }];
        let policies = ActivePolicies::of(&versions);
        assert!(
            candidate(Severity::Critical, target)
                .breaches(&policies)
                .is_none()
        );
        let elsewhere = ScanTarget::Repository(RepositoryId(8));
        let resolved = candidate(Severity::Critical, elsewhere).breaches(&policies);
        assert_eq!(
            resolved.map(|r| r.describe_source()),
            Some("the application's default policy".to_owned())
        );
    }
}
