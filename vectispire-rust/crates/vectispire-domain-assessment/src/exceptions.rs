//! What somebody decided not to fix, and under what terms — Java's `ExceptionsRegisterService` and the
//! periodic review (`ExceptionReviewService`, `IssueTriageService.review`).
//!
//! Two kinds of decision: the exemptions granted (a clearance or an accepted risk, decision 0041) and the
//! ones awaiting approval. Not the fixes. **A lapsed exemption is flagged rather than dropped**: accepted
//! for a period, the period is over, and nobody has looked since.
//!
//! **A confirmation is the review that matters, and it changes nothing**: it writes a history row whose
//! origin is `review`, so "somebody looked" is a fact an assessor can read.
//!
//! **A screen's route**: camelCase, `ListWindow` paging over the register newest first (Java's cursor), and
//! the four figures counted over the reader's whole register rather than over the page read.

use crate::issue::TriageStatus;
use crate::target::TargetKind;
use crate::triage::{MAX_COMMENT_LENGTH, MAX_REVIEW_DAYS, TriageOrigin};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// The statuses that are exceptions: granted, and awaiting a second pair of eyes.
pub const DECISIONS: [TriageStatus; 3] = [
    TriageStatus::NotAffected,
    TriageStatus::WillNotFix,
    TriageStatus::PendingApproval,
];

pub use vectispire_contracts::exceptions::{
    ExceptedIssue, ExceptionEntry, PendingApprovals, RefuseRequest, Register, RegisterCounts,
    ReviewRequest, RuleException,
};

/// Who asked for what an issue waits for: the last actor the history shows putting it into the queue —
/// **the requester an approval is checked against** (`vectispire_storage::triage`), which the issue's own
/// `triage_requested_by` only repeats since 2.1. `None`: no such entry, or one that names nobody. A
/// champion's endorsement also lands on pending approval and is read past: the champion vouched for the
/// request, and did not raise it.
#[must_use]
pub fn requester_of(history: &[HistoryEntry]) -> Option<&str> {
    history
        .iter()
        .rev()
        .find(|entry| {
            entry.to_status == TriageStatus::PendingApproval.wire_name() && !is_endorsement(entry)
        })
        .and_then(|entry| entry.actor.as_deref())
}

/// Who endorsed the request an issue waits for — the endorsement entered **since that request**, so an
/// endorsement of an earlier request, turned down since, endorses nothing now. `None`: none since.
#[must_use]
pub fn endorser_of(history: &[HistoryEntry]) -> Option<&str> {
    for entry in history.iter().rev() {
        if is_endorsement(entry) {
            return entry.actor.as_deref();
        }
        if entry.to_status == TriageStatus::PendingApproval.wire_name() {
            return None;
        }
    }
    None
}

fn is_endorsement(entry: &HistoryEntry) -> bool {
    entry.origin.as_deref() == Some(crate::triage::TriageOrigin::Endorsement.wire_name())
}

/// One history entry of an excepted issue, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub to_status: String,
    pub origin: Option<String>,
    pub actor: Option<String>,
    pub occurred_at: Instant,
}

wire_enum! {
    /// What a reviewer concluded.
    pub enum ReviewOutcome {
        /// It still holds, unchanged — the entry exists so that "somebody looked" is a fact.
        Confirmed => "CONFIRMED",
        /// It still holds, with a new date.
        Extended => "EXTENDED",
        /// It does not hold any more: back under review, and the gate stops honouring it.
        Revoked => "REVOKED",
    }
}

/// Why a review was refused; the sentence is the 400's detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidReview {
    #[error("A review needs an outcome: CONFIRMED, EXTENDED, REVOKED.")]
    NoOutcome,
    #[error("Unknown outcome \"{0}\": CONFIRMED, EXTENDED or REVOKED.")]
    UnknownOutcome(String),
    #[error("The comment is longer than {MAX_COMMENT_LENGTH} characters.")]
    CommentTooLong,
    #[error("Nothing to review: this issue carries no exception.")]
    NoException,
    #[error("Extending an exception needs the date it now runs to.")]
    NoDate,
    #[error("An extension runs to a date in the future.")]
    PastDate,
    #[error("An extension runs at most {MAX_REVIEW_DAYS} days from today.")]
    TooFar,
}

/// A review, parsed: what it concludes, and the date an extension runs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Review {
    Confirmed,
    Extended(Instant),
    Revoked,
}

/// A review, judged before the issue is read — the outcome, the comment, the date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewDecision {
    pub review: Review,
    pub comment: Option<String>,
}

impl ReviewDecision {
    /// Java's order: the outcome, the comment's length, then (with the issue) the exception, then the
    /// date. The date is judged here, the exception by [`Self::applied_to`].
    ///
    /// # Errors
    /// [`InvalidReview`].
    pub fn parse(request: &ReviewRequest, now: Instant) -> Result<Self, InvalidReview> {
        let outcome = match request
            .outcome
            .as_deref()
            .map(vectispire_kernel::text::java_trim)
            .filter(|o| !o.is_empty())
        {
            None => return Err(InvalidReview::NoOutcome),
            Some(spelled) => ReviewOutcome::from_wire(spelled)
                .ok_or_else(|| InvalidReview::UnknownOutcome(spelled.chars().take(64).collect()))?,
        };
        if request
            .comment
            .as_deref()
            .is_some_and(|c| c.encode_utf16().count() > MAX_COMMENT_LENGTH)
        {
            return Err(InvalidReview::CommentTooLong);
        }
        let review = match outcome {
            ReviewOutcome::Confirmed => Review::Confirmed,
            ReviewOutcome::Revoked => Review::Revoked,
            ReviewOutcome::Extended => {
                let date = request.new_expiry.ok_or(InvalidReview::NoDate)?;
                if date <= now {
                    return Err(InvalidReview::PastDate);
                }
                if date > now + vectispire_kernel::instant::Duration::days(MAX_REVIEW_DAYS) {
                    return Err(InvalidReview::TooFar);
                }
                Review::Extended(date)
            }
        };
        Ok(Self {
            review,
            comment: request.comment.clone(),
        })
    }

    /// What the review writes on an issue whose triage reads `current`: its status, and its expiry and
    /// request when they change. Refused when the issue carries no exception.
    ///
    /// # Errors
    /// [`InvalidReview::NoException`].
    pub fn applied_to(&self, current: Option<&str>) -> Result<Applied, InvalidReview> {
        let status = current
            .and_then(TriageStatus::from_wire)
            .filter(|s| DECISIONS.contains(s))
            .ok_or(InvalidReview::NoException)?;
        Ok(match self.review {
            Review::Confirmed => Applied {
                to: status,
                expiry: Change::Kept,
                clears_request: false,
            },
            Review::Extended(date) => Applied {
                to: status,
                expiry: Change::Set(date),
                clears_request: false,
            },
            // The expiry cleared, or `expireStale` would bring the withdrawn exception back as merely
            // lapsed; a revoked request asks for nothing any more.
            Review::Revoked => Applied {
                to: TriageStatus::UnderReview,
                expiry: Change::Cleared,
                clears_request: true,
            },
        })
    }
}

/// What happens to a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Kept,
    Set(Instant),
    Cleared,
}

/// A review applied to one issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub to: TriageStatus,
    pub expiry: Change,
    pub clears_request: bool,
}

/// The reviewer's role refused, before the issue is read — a review is a triage decision, and only an
/// approver takes one; the governor decides the rules and takes none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReviewerRefused {
    #[error(
        "Reviewing an exception is a triage decision, and the platform governor takes none: it decides the \
         rules the others act under."
    )]
    Governor,
    #[error("Reviewing an exception is a triage decision, which this role may not approve.")]
    NotAnApprover,
}

/// Whether `role` may review an exception.
///
/// # Errors
/// [`ReviewerRefused`].
pub fn require_reviewer(role: crate::role::Role) -> Result<(), ReviewerRefused> {
    if role.can_approve_triage() {
        Ok(())
    } else if role.governs_platform() {
        Err(ReviewerRefused::Governor)
    } else {
        Err(ReviewerRefused::NotAnApprover)
    }
}

/// What [`ExceptionEntry`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait ExceptionEntryExt: Sized {
    /// The row: **the decision from the issue, the dates from its history** — reading the decision from
    /// the history listed exceptions that had since been withdrawn. A reopening keeps a `not_affected` as
    /// it was, and read as the grant would date it to the day a scanner saw the package again.
    #[must_use]
    fn of(issue: ExceptedIssue, history: &[HistoryEntry], now: Instant) -> Self;
}

impl ExceptionEntryExt for ExceptionEntry {
    fn of(issue: ExceptedIssue, history: &[HistoryEntry], now: Instant) -> Self {
        let review = TriageOrigin::Review.wire_name();
        let reopening = TriageOrigin::Reopening.wire_name();
        let endorsement = TriageOrigin::Endorsement.wire_name();
        let mut granted = None;
        let mut reviewed = None;
        for entry in history {
            match entry.origin.as_deref() {
                Some(origin) if origin == review => reviewed = Some(entry),
                // Neither moves the decision: an endorsement is named apart (`endorsed_by`).
                Some(origin) if origin == reopening || origin == endorsement => {}
                _ if *entry.to_status == *issue.triage_status => granted = Some(entry),
                _ => {}
            }
        }
        let (target_kind, target_id) = match (issue.repository_id, issue.container_id) {
            (Some(id), _) => (Some(TargetKind::Repository), Some(id)),
            (None, Some(id)) => (Some(TargetKind::Container), Some(id)),
            (None, None) => (None, None),
        };
        Self {
            issue_id: issue.id,
            identifier: issue.identifier,
            severity: issue.severity,
            target_kind,
            target_id,
            target_name: target_kind.and(issue.target_name),
            decision: issue.triage_status.to_string(),
            requested_status: issue.requested_status,
            justification: issue.justification,
            comment: issue.comment,
            actor: issue.triaged_by,
            origin: granted.and_then(|g| g.origin.clone()),
            decided_at: issue.triaged_at,
            expires_at: issue.expires_at,
            lapsed: issue.expires_at.is_some_and(|at| at < now),
            last_reviewed_at: reviewed.map(|r| r.occurred_at),
            last_reviewed_by: reviewed.and_then(|r| r.actor.clone()),
            rule_id: issue.rule_id,
            requested_by: issue.requested_by,
            requested_at: issue.requested_at,
            approved_by: issue.approved_by,
            approved_at: issue.approved_at,
            approval: issue.approval,
            endorsed_by: endorser_of(history).map(str::to_owned),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: u8) -> Instant {
        Instant::utc(2026, 6, day, 12, 0, 0).expect("instant")
    }

    fn issue(status: &str, expires: Option<Instant>) -> ExceptedIssue {
        ExceptedIssue {
            id: 1,
            identifier: Some("CVE-1".into()),
            severity: Some("high".into()),
            repository_id: None,
            container_id: None,
            target_name: Some("ignored".into()),
            triage_status: status.into(),
            requested_status: None,
            justification: None,
            comment: None,
            triaged_by: Some("alice".into()),
            triaged_at: Some(at(1)),
            expires_at: expires,
            rule_id: None,
            requested_by: None,
            requested_at: None,
            approved_by: None,
            approved_at: None,
            approval: None,
        }
    }

    fn entry(to: &str, origin: &str, day: u8) -> HistoryEntry {
        HistoryEntry {
            to_status: to.into(),
            origin: Some(origin.into()),
            actor: Some(format!("{origin}-actor")),
            occurred_at: at(day),
        }
    }

    #[test]
    fn the_grant_and_the_review_come_from_the_history_and_a_reopening_is_neither() {
        let history = [
            entry("not_affected", "manual", 1),
            entry("not_affected", "review", 2),
            entry("not_affected", "reopen", 3),
        ];
        let row = ExceptionEntry::of(issue("not_affected", Some(at(4))), &history, at(5));
        assert_eq!(row.origin.as_deref(), Some("manual"));
        assert_eq!(row.last_reviewed_at, Some(at(2)));
        assert_eq!(row.last_reviewed_by.as_deref(), Some("review-actor"));
        assert!(row.lapsed);
        // No target: neither kind nor name.
        assert_eq!((row.target_kind, row.target_name), (None, None));
    }

    #[test]
    fn a_review_is_judged_in_javas_order() {
        let now = at(10);
        let request = |outcome: Option<&str>, expiry: Option<Instant>| ReviewRequest {
            outcome: outcome.map(str::to_owned),
            comment: None,
            new_expiry: expiry,
        };
        assert_eq!(
            ReviewDecision::parse(&request(None, None), now),
            Err(InvalidReview::NoOutcome)
        );
        assert!(matches!(
            ReviewDecision::parse(&request(Some("maybe"), None), now),
            Err(InvalidReview::UnknownOutcome(_))
        ));
        assert_eq!(
            ReviewDecision::parse(&request(Some("EXTENDED"), None), now),
            Err(InvalidReview::NoDate)
        );
        assert_eq!(
            ReviewDecision::parse(&request(Some("EXTENDED"), Some(now)), now),
            Err(InvalidReview::PastDate)
        );
        let far = now + vectispire_kernel::instant::Duration::days(MAX_REVIEW_DAYS + 1);
        assert_eq!(
            ReviewDecision::parse(&request(Some("EXTENDED"), Some(far)), now),
            Err(InvalidReview::TooFar)
        );
        let revoked = ReviewDecision::parse(&request(Some("REVOKED"), None), now).expect("review");
        assert_eq!(
            revoked.applied_to(Some("fixed")),
            Err(InvalidReview::NoException)
        );
        assert_eq!(revoked.applied_to(None), Err(InvalidReview::NoException));
        let applied = revoked.applied_to(Some("will_not_fix")).expect("applied");
        assert_eq!(applied.to, TriageStatus::UnderReview);
        assert_eq!(applied.expiry, Change::Cleared);
    }

    #[test]
    fn only_an_approver_reviews() {
        assert_eq!(require_reviewer(crate::role::Role::Admin), Ok(()));
        assert_eq!(
            require_reviewer(crate::role::Role::Superuser),
            Err(ReviewerRefused::Governor)
        );
        assert_eq!(
            require_reviewer(crate::role::Role::User),
            Err(ReviewerRefused::NotAnApprover)
        );
    }

    /// The champion endorsed; the developer asked. Read past the endorsement for the requester, and an
    /// endorsement older than the request it sits behind endorses nothing.
    #[test]
    fn the_requester_is_read_past_an_endorsement_and_an_endorsement_counts_since_the_request() {
        let named = |to: &str, origin: &str, actor: &str, day: u8| HistoryEntry {
            to_status: to.into(),
            origin: Some(origin.into()),
            actor: Some(actor.into()),
            occurred_at: at(day),
        };
        let mut history = vec![named("pending_approval", "manual", "dev", 1)];
        assert_eq!(
            (requester_of(&history), endorser_of(&history)),
            (Some("dev"), None)
        );
        history.push(named("pending_approval", "endorsement", "champ", 2));
        assert_eq!(
            (requester_of(&history), endorser_of(&history)),
            (Some("dev"), Some("champ"))
        );
        // Turned down, asked again: the new request has nobody's endorsement yet.
        history.push(named("under_review", "manual", "ciso", 3));
        history.push(named("pending_approval", "manual", "dev2", 4));
        assert_eq!(
            (requester_of(&history), endorser_of(&history)),
            (Some("dev2"), None)
        );
        // The queue's row names the endorser, and keeps the request as its origin.
        history.push(named("pending_approval", "endorsement", "champ2", 5));
        let row = ExceptionEntry::of(issue("pending_approval", None), &history, at(6));
        assert_eq!(row.endorsed_by.as_deref(), Some("champ2"));
        assert_eq!(row.origin.as_deref(), Some("manual"));
    }
}

pub mod requests;
