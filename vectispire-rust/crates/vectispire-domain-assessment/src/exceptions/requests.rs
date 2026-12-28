//! The four-eyes queue (lot I §4): who may grant or turn down an exception that waits for a second person,
//! and what the gesture records — decided from the issue as it was read, with no database and no request.
//!
//! **These were lines of the HTTP handlers** (A-3), exercised only through a request against a database. The
//! service (`vectispire_server::exceptions_service`) reads the issue within its caller's visibility, asks
//! these in the order below, and hands the [`Decision`] to the triage's own write — which still applies
//! four-eyes, the approver's independence and the champion's scope to it, as to any decision.

use super::{ExceptionEntry, RuleException};
use crate::exports::disposition::VexJustification;
use crate::issue::TriageStatus;
use crate::issue_view::IssueView;
use crate::role::Role;
use crate::triage::{self, ChampionScope, Decision, InvalidTriage, MAX_COMMENT_LENGTH};
use crate::triage_rules::{TriageRuleState, TriageRuleView, reason_suffix};
use vectispire_kernel::instant::Instant;

/// `exception-not-pending`: the gesture names an issue that waits for nothing, or no longer can be granted.
pub const NOT_PENDING: &str = "exception-not-pending";

/// The page of the approval queue: the queue a person answers, not an export.
pub const PENDING_LIMIT: i64 = 500;

/// The states in which a standing rule is an exception the register lists.
pub const REGISTERED_RULE_STATES: [TriageRuleState; 3] = [
    TriageRuleState::Active,
    TriageRuleState::PendingApproval,
    TriageRuleState::Retired,
];

/// Why a gesture on a waiting request is refused, before the triage's own rules are asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestRefusal {
    /// 403.
    #[error(
        "Approving an exception takes a role that approves triage: an administrator, a CISO or a security champion."
    )]
    NotAnApprover,
    /// 403.
    #[error(
        "Turning an exception down takes a role that approves triage, or being the one who asked for it."
    )]
    NeitherApproverNorAuthor,
    /// 409 [`NOT_PENDING`]: the issue's status, as stored.
    #[error(
        "Only an exception waiting for approval can be approved or turned down. This issue is {0}."
    )]
    NotWaiting(String),
    /// 409 [`NOT_PENDING`]: the expiry is about to take the request back.
    #[error(
        "This request's review date has passed: it can no longer be approved. Ask again with a new date."
    )]
    Lapsed,
    /// 400: a request older than the column that records what it asks for.
    #[error(
        "This request does not record the status it asks for: decide the issue through its triage instead."
    )]
    NothingRequested,
}

/// 403 before anything is read: granting takes a role that approves triage.
pub fn require_approver(role: Role) -> Result<(), RequestRefusal> {
    if role.can_approve_triage() {
        Ok(())
    } else {
        Err(RequestRefusal::NotAnApprover)
    }
}

/// 409 unless the issue waits for approval.
pub fn require_waiting(issue: &IssueView) -> Result<(), RequestRefusal> {
    if issue.triage_status.is(TriageStatus::PendingApproval) {
        Ok(())
    } else {
        Err(RequestRefusal::NotWaiting(
            issue.triage_status.as_str().to_owned(),
        ))
    }
}

/// The decision an approval records: the request **as it was asked** — its status, justification, comment
/// and review date — in the approver's name, from now on. Refused when the request names no settling status
/// (400), then when its review date is at or before `now` (409).
pub fn approval(
    issue: &IssueView,
    approver: String,
    now: Instant,
) -> Result<Decision, RequestRefusal> {
    let requested = issue
        .triage_requested_status
        .as_ref()
        .and_then(|r| TriageStatus::lenient(r.as_str()))
        .filter(|r| r.is_settled())
        .ok_or(RequestRefusal::NothingRequested)?;
    if issue.triage_expires_at.is_some_and(|at| at <= now) {
        return Err(RequestRefusal::Lapsed);
    }
    Ok(Decision {
        status: requested,
        justification: issue
            .triage_justification
            .as_deref()
            .and_then(VexJustification::from_wire),
        comment: issue.triage_comment.clone(),
        triaged_by: approver,
        triaged_at: now,
        expires_at: issue.triage_expires_at,
    })
}

/// The reason a refusal gives, a blank one read as none; 400 past the comment's length.
pub fn refusal_reason(reason: Option<String>) -> Result<Option<String>, InvalidTriage> {
    let reason = reason.filter(|r| !r.trim().is_empty());
    if reason
        .as_deref()
        .is_some_and(|r| r.chars().count() > MAX_COMMENT_LENGTH)
    {
        return Err(InvalidTriage::CommentTooLong);
    }
    Ok(reason)
}

/// Whether `username` is who asked: the name the issue records, compared as the second pair of eyes is
/// ([`triage::require_second_pair`]). A request that records nobody has no author to withdraw it.
#[must_use]
pub fn is_author(issue: &IssueView, username: &str) -> bool {
    issue
        .triage_requested_by
        .as_deref()
        .is_some_and(|by| triage::require_second_pair(Some(by), username).is_err())
}

/// 403 unless whoever turns the request down approves triage, or is its author withdrawing it.
pub fn require_refuser(role: Role, author: bool) -> Result<(), RequestRefusal> {
    if role.can_approve_triage() || author {
        Ok(())
    } else {
        Err(RequestRefusal::NeitherApproverNorAuthor)
    }
}

/// The decision a refusal records: back under review, the reason in the history. It never hid anything.
#[must_use]
pub fn refusal(reason: Option<String>, refuser: String, now: Instant) -> Decision {
    Decision {
        status: TriageStatus::UnderReview,
        justification: None,
        comment: reason,
        triaged_by: refuser,
        triaged_at: now,
        expires_at: None,
    }
}

/// The audit trail's sentence for an approval of `issue`'s request: `status` is what the issue now carries,
/// `requested` what was asked, and `endorsed` says a champion only vouched for it (`developers_endorsed`) —
/// the request then still waits, and the sentence names what was endorsed rather than the status it kept.
#[must_use]
pub fn approval_sentence(
    issue: &IssueView,
    endorsed: bool,
    requested: Option<TriageStatus>,
    status: TriageStatus,
) -> String {
    format!(
        "Exception {}: \"{}\" asked by {} on {}, {}{}",
        if endorsed { "endorsed" } else { "approved" },
        requested.filter(|_| endorsed).unwrap_or(status),
        issue
            .triage_requested_by
            .as_deref()
            .unwrap_or("an unrecorded author"),
        issue
            .triage_requested_at
            .map_or_else(|| "an unrecorded date".to_owned(), |at| at.java_string()),
        if endorsed {
            "endorsed as asked — it waits for a CISO or an administrator to grant it"
        } else {
            "approved as asked"
        },
        issue
            .triage_expires_at
            .map_or_else(String::new, |at| format!(
                ", review on {}",
                at.java_string()
            ))
    )
}

/// The audit trail's sentence for a request turned down, or withdrawn by its author.
#[must_use]
pub fn refusal_sentence(issue: &IssueView, author: bool, reason: Option<&str>) -> String {
    format!(
        "Exception {} \"{}\" asked by {}{}",
        if author {
            "withdrawn by its author:"
        } else {
            "turned down:"
        },
        issue
            .triage_requested_status
            .as_ref()
            .map_or("", |r| r.as_str()),
        issue
            .triage_requested_by
            .as_deref()
            .unwrap_or("an unrecorded author"),
        reason_suffix(reason)
    )
}

/// Whether the listed request `id` asks for an exception a champion endorsed already: its approval by another
/// champion is refused, its `fixed` is not endorsed but settled.
#[must_use]
pub fn endorsed(issues: &[ExceptionEntry], id: i64) -> bool {
    issues.iter().any(|issue| {
        issue.issue_id == id
            && issue.endorsed_by.is_some()
            && issue
                .requested_status
                .as_deref()
                .and_then(TriageStatus::lenient)
                .is_some_and(TriageStatus::is_exception)
    })
}

/// The listed requests `reader`'s role may not approve because `four_eyes_champion_approves` reserves them to
/// a CISO or an administrator, by id. **The approval's own reading**: the same requester (the history's), the
/// role `role_of` gives that name now, the same rule — so the screen withholds a button exactly where the
/// server would answer 409. Where the reader only endorses (`developers_endorsed`), an exception somebody
/// endorsed already is reserved too. `requesters` may name issues the page was cut before: only what is
/// listed is named.
#[must_use]
pub fn reserved_issues(
    scope: ChampionScope,
    reader: Role,
    issues: &[ExceptionEntry],
    requesters: &[(i64, Option<String>)],
    role_of: impl Fn(&str) -> Option<Role>,
) -> Vec<i64> {
    requesters
        .iter()
        .filter(|(id, _)| issues.iter().any(|issue| issue.issue_id == *id))
        .filter(|(id, name)| {
            let role = name.as_deref().and_then(&role_of);
            !scope.admits(reader, role) || (scope.endorses(reader) && endorsed(issues, *id))
        })
        .map(|(id, _)| *id)
        .collect()
}

/// Whether the queue holds more than the page shows: `read` rows came back for a page asked one row longer
/// than [`PENDING_LIMIT`], and `awaiting` is the register's own count, asked only when the page came back
/// exactly full — a statement saved on every queue that fits.
#[must_use]
pub fn queue_is_cut(read: usize, awaiting: impl FnOnce() -> i64) -> bool {
    let limit = usize::try_from(PENDING_LIMIT).unwrap_or(usize::MAX);
    read > limit || (read == limit && awaiting() > PENDING_LIMIT)
}

/// The register's rows for these rules, newest first, each with how many issues carry its decision
/// (`count_of`) — the rules the register lists ([`RuleException::listed`]).
#[must_use]
pub fn rule_exceptions(
    rules: &[TriageRuleView],
    count_of: impl Fn(i64) -> i64,
) -> Vec<RuleException> {
    rules
        .iter()
        .filter_map(|rule| {
            let issues = count_of(rule.id);
            RuleException::listed(rule, issues).then(|| RuleException::of(rule, issues))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use vectispire_kernel::instant::Duration;

    fn now() -> Instant {
        Instant::parse("2026-12-04T10:00:00Z").unwrap()
    }

    /// A request for `will_not_fix` raised by `dev`, to review in thirty days.
    fn waiting() -> IssueView {
        let mut issue = crate::exports::complete::fixture::issue(serde_json::json!({}));
        issue.triage_status = TriageStatus::PendingApproval.into();
        issue.triage_requested_status = Some(TriageStatus::WillNotFix.into());
        issue.triage_justification = None;
        issue.triage_comment = Some("accepted until the migration".to_owned());
        issue.triage_expires_at = Some(now() + Duration::days(30));
        issue.triage_requested_by = Some("dev".to_owned());
        issue.triage_requested_at = Some(now() - Duration::days(1));
        issue
    }

    #[test]
    fn granting_takes_a_role_that_approves_triage() {
        for role in Role::ALL.iter().copied() {
            assert_eq!(
                require_approver(role).is_ok(),
                role.can_approve_triage(),
                "{role}"
            );
        }
    }

    #[test]
    fn only_a_waiting_issue_is_granted_or_turned_down() {
        assert_eq!(require_waiting(&waiting()), Ok(()));
        let mut settled = waiting();
        settled.triage_status = TriageStatus::WillNotFix.into();
        let refusal = require_waiting(&settled).expect_err("settled");
        assert_eq!(
            refusal.to_string(),
            "Only an exception waiting for approval can be approved or turned down. This issue is will_not_fix."
        );
    }

    #[test]
    fn an_approval_grants_the_request_as_it_was_asked() {
        let issue = waiting();
        let decision = approval(&issue, "ciso".to_owned(), now()).expect("granted");
        assert_eq!(decision.status, TriageStatus::WillNotFix);
        assert_eq!(
            decision.comment.as_deref(),
            Some("accepted until the migration")
        );
        assert_eq!(decision.expires_at, issue.triage_expires_at);
        assert_eq!(decision.triaged_by, "ciso");
        assert_eq!(decision.triaged_at, now());
    }

    #[test]
    fn a_request_that_names_nothing_to_settle_or_whose_date_passed_is_not_approved() {
        let mut nameless = waiting();
        nameless.triage_requested_status = None;
        assert_eq!(
            approval(&nameless, "ciso".to_owned(), now()),
            Err(RequestRefusal::NothingRequested)
        );
        // A request can only ask for a status that settles: "pending approval" asked for is nothing asked.
        let mut circular = waiting();
        circular.triage_requested_status = Some(TriageStatus::PendingApproval.into());
        assert_eq!(
            approval(&circular, "ciso".to_owned(), now()),
            Err(RequestRefusal::NothingRequested)
        );
        // The date itself is past: the expiry takes a request whose date is now.
        let mut lapsed = waiting();
        lapsed.triage_expires_at = Some(now());
        assert_eq!(
            approval(&lapsed, "ciso".to_owned(), now()),
            Err(RequestRefusal::Lapsed)
        );
        // What is missing is answered before what is late.
        lapsed.triage_requested_status = None;
        assert_eq!(
            approval(&lapsed, "ciso".to_owned(), now()),
            Err(RequestRefusal::NothingRequested)
        );
        // No date at all never lapses.
        let mut undated = waiting();
        undated.triage_expires_at = None;
        assert!(approval(&undated, "ciso".to_owned(), now()).is_ok());
    }

    #[test]
    fn a_refusal_s_reason_is_optional_and_bounded() {
        assert_eq!(refusal_reason(None), Ok(None));
        assert_eq!(refusal_reason(Some("  ".to_owned())), Ok(None));
        assert_eq!(
            refusal_reason(Some("not ours".to_owned())),
            Ok(Some("not ours".to_owned()))
        );
        assert_eq!(
            refusal_reason(Some("x".repeat(MAX_COMMENT_LENGTH))).map(|r| r.is_some()),
            Ok(true)
        );
        assert_eq!(
            refusal_reason(Some("x".repeat(MAX_COMMENT_LENGTH + 1))),
            Err(InvalidTriage::CommentTooLong)
        );
    }

    #[test]
    fn a_request_is_turned_down_by_an_approver_or_withdrawn_by_its_author() {
        let issue = waiting();
        // The author, as the second pair of eyes is compared: trimmed, case-folded.
        assert!(is_author(&issue, "dev"));
        assert!(is_author(&issue, " DEV "));
        assert!(!is_author(&issue, "other"));
        let mut unrecorded = waiting();
        unrecorded.triage_requested_by = None;
        assert!(!is_author(&unrecorded, "dev"));

        assert_eq!(require_refuser(Role::Developer, true), Ok(()));
        assert_eq!(require_refuser(Role::SecurityChampion, false), Ok(()));
        assert_eq!(
            require_refuser(Role::Developer, false),
            Err(RequestRefusal::NeitherApproverNorAuthor)
        );

        let decision = refusal(Some("not ours".to_owned()), "ciso".to_owned(), now());
        assert_eq!(decision.status, TriageStatus::UnderReview);
        assert_eq!(decision.comment.as_deref(), Some("not ours"));
        assert_eq!((decision.justification, decision.expires_at), (None, None));
    }

    #[test]
    fn the_sentences_say_who_asked_what_and_what_became_of_it() {
        let issue = waiting();
        let approved = approval_sentence(&issue, false, None, TriageStatus::WillNotFix);
        assert!(
            approved.starts_with("Exception approved: \"will_not_fix\" asked by dev on "),
            "{approved}"
        );
        assert!(
            approved.contains(", approved as asked, review on "),
            "{approved}"
        );
        // An endorsement leaves the issue waiting: the sentence names what was endorsed, not "pending".
        let endorsed = approval_sentence(
            &issue,
            true,
            Some(TriageStatus::WillNotFix),
            TriageStatus::PendingApproval,
        );
        assert!(
            endorsed.starts_with("Exception endorsed: \"will_not_fix\" asked by dev on "),
            "{endorsed}"
        );
        assert!(
            endorsed.contains(
                "endorsed as asked — it waits for a CISO or an administrator to grant it"
            ),
            "{endorsed}"
        );
        assert_eq!(
            refusal_sentence(&issue, false, None),
            "Exception turned down: \"will_not_fix\" asked by dev"
        );
        assert!(
            refusal_sentence(&issue, true, Some("mistake"))
                .starts_with("Exception withdrawn by its author: \"will_not_fix\" asked by dev")
        );
        let mut unrecorded = waiting();
        unrecorded.triage_requested_by = None;
        unrecorded.triage_requested_at = None;
        unrecorded.triage_expires_at = None;
        assert_eq!(
            approval_sentence(&unrecorded, false, None, TriageStatus::WillNotFix),
            "Exception approved: \"will_not_fix\" asked by an unrecorded author on an unrecorded date, approved as asked"
        );
    }

    #[test]
    fn the_queue_is_cut_past_its_page_and_counts_only_when_exactly_full() {
        let limit = usize::try_from(PENDING_LIMIT).unwrap();
        assert!(!queue_is_cut(limit - 1, || panic!("not counted")));
        assert!(queue_is_cut(limit + 1, || panic!("not counted")));
        assert!(!queue_is_cut(limit, || PENDING_LIMIT));
        assert!(queue_is_cut(limit, || PENDING_LIMIT + 1));
    }
}
