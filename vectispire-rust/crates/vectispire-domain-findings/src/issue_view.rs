//! The backlog as `GET /api/v1/issues` and `GET /api/v1/issues/{id}` answer it — Java's `IssueView`,
//! `BacklogEntry`, `IssuePage` and `IssueDetail`. **An external contract** (the CI/CD API): every field
//! Java's records carry, under the same names — `isKev` and `isDirectDependency` included — and `null`
//! where Java writes `null`.

use crate::issue::{IssueState, Severity, TriageStatus};
use crate::sla::RemediationSla;
use crate::sla::RemediationSlaExt;
use crate::target::TargetKind;
use crate::target_names::TargetNames;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

pub use vectispire_contracts::issue_view::{
    BacklogEntry, IssueDetail, IssuePage, IssueView, TriageDecision,
};

pub use vectispire_contracts::issue_view::Sighting;

/// What [`IssueDetail`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait IssueDetailExt: Sized {
    #[must_use]
    fn of(
        issue: IssueView,
        names: &TargetNames,
        sightings: Vec<Sighting>,
        decisions: Vec<TriageDecision>,
    ) -> Self;
}

impl IssueDetailExt for IssueDetail {
    fn of(
        issue: IssueView,
        names: &TargetNames,
        sightings: Vec<Sighting>,
        decisions: Vec<TriageDecision>,
    ) -> Self {
        // The detail's rule reads the repository column, where the page's reads the image's: the two
        // differ only on a row naming both, which no producer writes.
        let target_kind = if issue.repo_id.is_some() {
            TargetKind::Repository
        } else {
            TargetKind::Container
        };
        Self {
            target_kind,
            target_name: names.of(issue.repo_id, issue.container_id),
            sightings,
            decisions,
            issue,
        }
    }
}

/// What [`BacklogEntry`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait BacklogEntryExt: Sized {
    /// The row with its target named and its deadline assessed, as `IssueQueryService.named` builds it.
    #[must_use]
    fn of(issue: IssueView, names: &TargetNames, sla: &RemediationSla, now: Instant) -> Self;
}

impl BacklogEntryExt for BacklogEntry {
    fn of(issue: IssueView, names: &TargetNames, sla: &RemediationSla, now: Instant) -> Self {
        let assessment = sla.assess(
            Severity::lenient(issue.severity.as_ref().map(Lenient::as_str)),
            issue.first_seen_at,
            issue.state.is(IssueState::Open),
            TriageStatus::lenient(issue.triage_status.as_str())
                .is_some_and(TriageStatus::is_settled),
            now,
        );
        Self {
            target_kind: issue.kind_by_container(),
            target_name: names.of(issue.repo_id, issue.container_id),
            sla_due_at: assessment.map(|a| a.due_at),
            sla_state: assessment.map(|a| a.state),
            sla_days: assessment.map(|a| a.days),
            issue,
        }
    }
}
