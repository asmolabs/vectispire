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
use crate::triage_rules::{TriageRuleState, TriageRuleView};
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// The statuses that are exceptions: granted, and awaiting a second pair of eyes.
pub const DECISIONS: [TriageStatus; 3] = [
    TriageStatus::NotAffected,
    TriageStatus::WillNotFix,
    TriageStatus::PendingApproval,
];

/// An issue carrying an exception, as the register reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptedIssue {
    pub id: i64,
    pub identifier: Option<String>,
    pub severity: Option<String>,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub target_name: Option<String>,
    pub triage_status: String,
    pub requested_status: Option<String>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub triaged_by: Option<String>,
    pub triaged_at: Option<Instant>,
    pub expires_at: Option<Instant>,
    /// The standing triage rule whose decision the issue carries (decision 0050); `None` when a person decided.
    pub rule_id: Option<i64>,
    pub requested_by: Option<String>,
    pub requested_at: Option<Instant>,
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
    /// `four_eyes` or `legacy` ([`crate::triage::Approval`]), as stored.
    pub approval: Option<String>,
}

/// One history entry of an excepted issue, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub to_status: String,
    pub origin: Option<String>,
    pub actor: Option<String>,
    pub occurred_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ExceptionEntry {
    pub issue_id: i64,
    pub identifier: Option<String>,
    pub severity: Option<String>,
    /// `None`, with the id and the name, for an issue that names no target — listed to whole-estate
    /// readers only.
    pub target_kind: Option<TargetKind>,
    pub target_id: Option<i64>,
    pub target_name: Option<String>,
    pub decision: String,
    /// On a request awaiting approval, the status it asks for.
    pub requested_status: Option<String>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub actor: Option<String>,
    /// Who granted it — a person's decision, an approval, an expiry: the grant's history origin.
    pub origin: Option<String>,
    pub decided_at: Option<Instant>,
    pub expires_at: Option<Instant>,
    /// The expiry has passed and nothing has been decided since.
    pub lapsed: bool,
    /// When somebody last revisited it and left it standing; `None` — nobody has — is the interesting value.
    pub last_reviewed_at: Option<Instant>,
    pub last_reviewed_by: Option<String>,
    /// The standing triage rule whose decision the issue carries, listed among [`Register::rules`] as one
    /// exception; `None` on an exception a person decided.
    #[serde(default)]
    pub rule_id: Option<i64>,
    /// Who asked for the exception and when (lot I §4) — on a request waiting, its author; `None` on an
    /// exception granted before 2.1, whose author the issue did not record apart from its approver.
    #[serde(default)]
    pub requested_by: Option<String>,
    #[serde(default)]
    pub requested_at: Option<Instant>,
    /// The second person who approved it, and when; `None` while it waits, and on a legacy exception.
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approved_at: Option<Instant>,
    /// `four_eyes`: approved by somebody other than its author, both named. `legacy`: granted before 2.1
    /// recorded approvals — one person may have decided alone, and no second person is named. `None` while it
    /// waits, and on an issue a standing rule settled (the rule carries its own approval).
    #[serde(default)]
    pub approval: Option<String>,
}

impl ExceptionEntry {
    /// The row: **the decision from the issue, the dates from its history** — reading the decision from
    /// the history listed exceptions that had since been withdrawn. A reopening keeps a `not_affected` as
    /// it was, and read as the grant would date it to the day a scanner saw the package again.
    #[must_use]
    pub fn of(issue: ExceptedIssue, history: &[HistoryEntry], now: Instant) -> Self {
        let review = TriageOrigin::Review.wire_name();
        let reopening = TriageOrigin::Reopening.wire_name();
        let mut granted = None;
        let mut reviewed = None;
        for entry in history {
            match entry.origin.as_deref() {
                Some(origin) if origin == review => reviewed = Some(entry),
                Some(origin) if origin == reopening => {}
                _ if entry.to_status == issue.triage_status => granted = Some(entry),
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
            decision: issue.triage_status,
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
        }
    }
}

/// The register's figures, over everything the reader may see.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RegisterCounts {
    /// Exemptions in force.
    pub granted: i64,
    /// The four-eyes queue.
    pub awaiting_approval: i64,
    /// Expired and not revisited — the figure worth acting on.
    pub lapsed: i64,
    /// Never revisited since — the figure an assessment asks for.
    pub never_reviewed: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Register {
    pub entries: Vec<ExceptionEntry>,
    pub counts: RegisterCounts,
    /// The standing triage rules, each one exception standing for its issues (decision 0050 §4): on the first
    /// page only — a later page would list them again — and only those whose scope the reader sees whole,
    /// since a rule's count covers every target of its scope.
    #[serde(default)]
    pub rules: Vec<RuleException>,
}

/// A standing triage rule as one exception of the register: one decision, approved once, standing for every
/// issue it settled — each of which is listed too, naming the rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RuleException {
    pub rule_id: i64,
    /// `active`, `pending_approval`, or `retired` while issues still carry its decision.
    pub state: String,
    pub finding_type: String,
    pub identifier: Option<String>,
    pub path_glob: String,
    pub repository_id: Option<i64>,
    pub project_id: Option<i64>,
    pub decision: String,
    pub justification: Option<String>,
    pub comment: String,
    pub proposed_by: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
    pub expires_at: Instant,
    /// How many issues carry the rule's decision now.
    pub issues: i64,
    /// `four_eyes` or `legacy`, as on an issue; `None` while the rule waits.
    #[serde(default)]
    pub approval: Option<String>,
}

/// `GET /api/v1/exceptions/pending`: the four-eyes queue the reader sees — the exceptions waiting on an issue,
/// and the standing rules waiting for their second person. Nothing in it hides anything yet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovals {
    pub issues: Vec<ExceptionEntry>,
    pub rules: Vec<TriageRuleView>,
    /// More issues wait than the page holds: the oldest are not listed.
    pub truncated: bool,
}

/// `POST /api/v1/exceptions/{issueId}/refuse`: why the request is turned down — optional, kept in the history.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefuseRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

impl RuleException {
    /// Whether a rule is an exception now: active, waiting for its second person, or retired while issues it
    /// settled still carry its decision. A revoked rule took its decisions back; a refused or lapsed one
    /// stands for nothing.
    #[must_use]
    pub fn listed(rule: &TriageRuleView, issues: i64) -> bool {
        match rule.known_state() {
            Some(TriageRuleState::Active | TriageRuleState::PendingApproval) => true,
            Some(TriageRuleState::Retired) => issues > 0,
            _ => false,
        }
    }

    #[must_use]
    pub fn of(rule: &TriageRuleView, issues: i64) -> Self {
        Self {
            rule_id: rule.id,
            state: rule.state.clone(),
            finding_type: rule.finding_type.clone(),
            identifier: rule.identifier.clone(),
            path_glob: rule.path_glob.clone(),
            repository_id: rule.repository_id,
            project_id: rule.project_id,
            decision: rule.status.clone(),
            justification: rule.justification.clone(),
            comment: rule.comment.clone(),
            proposed_by: rule.proposed_by.clone(),
            approved_by: rule.approved_by.clone(),
            approved_at: rule.approved_at,
            expires_at: rule.expires_at,
            issues,
            approval: rule.approval.clone(),
        }
    }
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

/// `POST /api/v1/exceptions/{issueId}/reviews`'s body.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRequest {
    pub outcome: Option<String>,
    pub comment: Option<String>,
    pub new_expiry: Option<Instant>,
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
}
