//! A person's decision about an issue — Java's `Triage`, `IssueTriageService`'s rules, the four-eyes
//! queue (`queueIfNotApprover`, `requireASecondPairOfEyes`, `contradictsTheRequest`), `TriageSignals`
//! and the expiry of a decision at its review date.
//!
//! **Pure.** The moment, the actor, the issue as read and the requester the history names are
//! parameters; the transaction that reads and writes them is `vectispire_storage::triage`'s. These rules
//! are what a VEX document exports, so they are testable with no database.
//!
//! **The screen's input, parsed once.** [`TriageRequest`] is what the screen sends (camelCase, its own
//! route); [`Decision::decide`] turns it into a decision or refuses it with a sentence meant to be shown
//! as it stands — the person triaging is the one who has to know why.

pub use crate::account_admin::AccountGesture;
use crate::exports::disposition::VexJustification;
use crate::issue::TriageStatus;
use crate::siem::SecurityEventType;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::text::{java_trim, non_blank};
use vectispire_kernel::wire_enum;

pub use vectispire_contracts::triage::Approval;
pub use vectispire_contracts::triage::{ALREADY_ENDORSED, APPROVER_OUT_OF_SCOPE, ChampionScope};
pub use vectispire_contracts::triage::{BulkTriageRequest, MAX_REVIEW_DAYS, TriageRequest};
/// A comment lands in two `text` columns: 16,000 characters always fit MySQL's 65,535 bytes.
pub const MAX_COMMENT_LENGTH: usize = 16_000;
/// The backlog page's ceiling: a screen that can show 500 rows can decide on 500 rows.
pub const MAX_BULK: usize = 500;
/// `Setting.FOUR_EYES_APPROVAL_REQUIRED`: `"true"` unless a row says otherwise.
pub const FOUR_EYES_REQUIRED: &str = "triage_four_eyes_required";
/// `Setting.FOUR_EYES_INDEPENDENCE_DAYS`: thirty unless a row says otherwise.
pub const INDEPENDENCE_DAYS: &str = "four_eyes_independence_days";
const DEFAULT_INDEPENDENCE_DAYS: i64 = 30;
/// Whose requests a security champion approves ([`ChampionScope`]): any but their own unless a row says
/// otherwise.
pub const CHAMPION_APPROVES: &str = "four_eyes_champion_approves";
/// `Setting.MAX_INDEPENDENCE_DAYS`.
pub const MAX_INDEPENDENCE_DAYS: i64 = 3650;

wire_enum! {
    /// What wrote an entry of an issue's triage history (`t_issue_triage_event.origin`) — Java's
    /// `TriageOrigin`. The origin separates a person's decision from a deadline that passed.
    pub enum TriageOrigin {
        /// Somebody decided.
        Manual => "manual",
        /// A second person approved a decision that waited for it (four-eyes).
        Approval => "approval",
        /// A review date passed: nobody decided, and the actor is null.
        Expiry => "expiry",
        /// A periodic review of an exception, which may change nothing.
        Review => "review",
        /// A resolved issue was found again.
        Reopening => "reopen",
        /// A standing triage rule settled the issue the moment a scan or an import created it (decision
        /// 0050). Not a person's decision about this issue: nobody looked at it, so the actor is null, and the
        /// entry names the rule (`rule_id`). It means one thing only: the issue appeared after the rule and
        /// nobody has looked at it since.
        Rule => "rule",
        /// A security champion endorsed a developer's exception, which keeps waiting for a CISO or an
        /// administrator (`four_eyes_champion_approves = developers_endorsed`). The status does not move —
        /// pending approval to pending approval — and the entry is **not a request**: the requester of the
        /// queue is read past it ([`crate::exceptions::requester_of`]).
        Endorsement => "endorsement",
    }
}

/// `ApproverNotIndependentException.done`: what the requester did to an account, in a sentence.
fn done(gesture: AccountGesture, account: &str) -> String {
    match gesture {
        AccountGesture::Created => format!("created {account}"),
        AccountGesture::PasswordReset => format!("reset the password of {account}"),
        AccountGesture::RoleChanged => format!("changed the role of {account}"),
        AccountGesture::SecondFactorReset => format!("reset the second factor of {account}"),
    }
}

/// A triage request that cannot be recorded, in the words the person deciding reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTriage {
    #[error("A triage decision needs a status.")]
    NoStatus,
    #[error(
        "\"{0}\" is not a triage status: under_review, affected, pending_approval, not_affected, will_not_fix or fixed."
    )]
    UnknownStatus(String),
    #[error(
        "\"{0}\" is not a VEX justification: component_not_present, vulnerable_code_not_present, vulnerable_code_not_in_execute_path, vulnerable_code_cannot_be_controlled_by_adversary or inline_mitigations_already_exist."
    )]
    UnknownJustification(String),
    #[error("A justification is required for this triage status (VEX requirement).")]
    JustificationRequired,
    #[error(
        "A risk accepted carries no VEX justification: it is not an argument that the product is not affected."
    )]
    AcceptanceJustified,
    #[error("A risk accepted needs a review date.")]
    AcceptanceUndated,
    #[error("The comment is longer than {MAX_COMMENT_LENGTH} characters.")]
    CommentTooLong,
    #[error("The review delay must be at least one day.")]
    DelayTooShort,
    #[error(
        "The review delay is at most {MAX_REVIEW_DAYS} days. Leave it empty for no review date."
    )]
    DelayTooLong,
    #[error("Select at least one issue to triage.")]
    NoIssue,
    #[error("Too many issues at once: {0}, the limit is {MAX_BULK}.")]
    TooMany(usize),
}

/// A decision, validated, as it is written — Java's `Triage.Decision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub status: TriageStatus,
    pub justification: Option<VexJustification>,
    /// `None` for an absent or blank comment; otherwise the text as typed.
    pub comment: Option<String>,
    pub triaged_by: String,
    pub triaged_at: Instant,
    pub expires_at: Option<Instant>,
}

impl Decision {
    /// Validates a request and computes what has to be written — Java's `Triage.decide`, its order
    /// of refusals kept. **Stricter than Java on spelling**: an unknown status or justification is
    /// named in the refusal, where Java read it as absent.
    pub fn decide(
        request: &TriageRequest,
        actor: &str,
        now: Instant,
    ) -> Result<Self, InvalidTriage> {
        let status = match non_blank(request.status.as_deref()) {
            None => return Err(InvalidTriage::NoStatus),
            Some(spelled) => TriageStatus::from_wire(spelled)
                .ok_or_else(|| InvalidTriage::UnknownStatus(cut(spelled)))?,
        };
        let justification = match non_blank(request.justification.as_deref()) {
            None => None,
            Some(spelled) => Some(
                VexJustification::from_wire(spelled)
                    .ok_or_else(|| InvalidTriage::UnknownJustification(cut(spelled)))?,
            ),
        };
        // VEX requires a justification for `not_affected`: without one the statement carries no
        // information, and an exported document containing it would be invalid.
        if matches!(
            status,
            TriageStatus::NotAffected | TriageStatus::PendingApproval
        ) && justification.is_none()
        {
            return Err(InvalidTriage::JustificationRequired);
        }
        // An accepted risk is not an argument about the product, and it does not last (decision 0041).
        if status == TriageStatus::WillNotFix {
            if justification.is_some() {
                return Err(InvalidTriage::AcceptanceJustified);
            }
            if request.expires_in_days.is_none() {
                return Err(InvalidTriage::AcceptanceUndated);
            }
        }
        if request
            .comment
            .as_deref()
            .is_some_and(|c| c.chars().count() > MAX_COMMENT_LENGTH)
        {
            return Err(InvalidTriage::CommentTooLong);
        }
        Ok(Self {
            status,
            justification,
            comment: request
                .comment
                .clone()
                .filter(|c| non_blank(Some(c)).is_some()),
            triaged_by: actor.to_owned(),
            triaged_at: now,
            expires_at: expiry_from(status, request.expires_in_days, now)?,
        })
    }

    /// Sends a settling decision to the approval queue when its author cannot settle it alone, **on the issue as
    /// read**: whether a decision is an approval depends on what the issue waits for.
    ///
    /// - An **exception** (`not_affected`, `will_not_fix`) always takes two people (lot I §4): it settles only as
    ///   the approval, by a role that approves, of a request waiting on the issue — whose author the storage then
    ///   refuses as the approver. Anything else queues it, an approver's own decision and a decision under
    ///   four-eyes switched off included: the setting never lets one person accept a risk alone.
    /// - A **`fixed`** settles when four-eyes lets its author settle ([`Authority::settles_alone`]), and queues
    ///   otherwise, as it always has: the next scan contradicts a fix that was not one.
    /// - Nothing that settles nothing is ever queued.
    ///
    /// The status asked for travels with the queue, so the approver grants it or turns it down.
    #[must_use]
    pub fn queued_on(self, current: &Current, authority: Authority) -> Queued {
        let direct = if self.status.is_exception() {
            authority.approves && current.status.is(TriageStatus::PendingApproval)
        } else {
            !self.status.is_settled() || authority.settles_alone
        };
        if direct {
            return Queued {
                decision: self,
                requested: None,
            };
        }
        let requested = self.status;
        Queued {
            decision: Self {
                status: TriageStatus::PendingApproval,
                ..self
            },
            requested: Some(requested),
        }
    }
}

/// The value a refusal quotes, cut: the answer must not be as large as the request.
fn cut(value: &str) -> String {
    value.chars().take(64).collect()
}

/// A review date, or none — Java's `Triage.expiryFrom`. Returning an issue under review clears any
/// date: it is already in the queue. Calendar days in UTC, where a day is always 24 hours.
pub fn expiry_from(
    status: TriageStatus,
    days: Option<i64>,
    now: Instant,
) -> Result<Option<Instant>, InvalidTriage> {
    let Some(days) = days else { return Ok(None) };
    if status == TriageStatus::UnderReview {
        return Ok(None);
    }
    // Zero or negative is arithmetic gone wrong; read as "never" it would hide the mistake behind a
    // suppression that never expires.
    if days < 1 {
        return Err(InvalidTriage::DelayTooShort);
    }
    // A date no engine stores (MySQL's DATETIME ends in 9999) failed at the write, as a 500.
    if days > MAX_REVIEW_DAYS {
        return Err(InvalidTriage::DelayTooLong);
    }
    Ok(Some(now + Duration::days(days)))
}

/// Is a decision past its review date? An issue under review has nothing to expire.
#[must_use]
pub fn is_expired(status: Option<TriageStatus>, expires_at: Option<Instant>, now: Instant) -> bool {
    match (status, expires_at) {
        (Some(TriageStatus::UnderReview), _) | (_, None) => false,
        (_, Some(at)) => now >= at,
    }
}

/// The ids of a bulk decision, each once, in the order first named — refused when there are none or
/// more than [`MAX_BULK`]. A repeated id is one issue, decided once.
pub fn selection(ids: &[i64]) -> Result<Vec<i64>, InvalidTriage> {
    if ids.is_empty() {
        return Err(InvalidTriage::NoIssue);
    }
    if ids.len() > MAX_BULK {
        return Err(InvalidTriage::TooMany(ids.len()));
    }
    let mut seen = std::collections::BTreeSet::new();
    Ok(ids.iter().copied().filter(|id| seen.insert(*id)).collect())
}

/// A decision as it is written, and — when it was queued for approval — the settled status it asked
/// for, which stays on the issue and on the history row until somebody answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queued {
    pub decision: Decision,
    pub requested: Option<TriageStatus>,
}

/// What the person deciding may do alone: settle a `fixed` (four-eyes off, or a role that approves), and
/// approve a request somebody else made (a role that approves, whatever the setting).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Authority {
    pub settles_alone: bool,
    pub approves: bool,
}

impl Authority {
    /// A tracker's word, a VEX document's statement: a request, which approves nothing.
    pub const REQUEST_ONLY: Self = Self {
        settles_alone: false,
        approves: false,
    };

    #[must_use]
    pub fn of(role: crate::role::Role, four_eyes: FourEyes) -> Self {
        Self {
            settles_alone: four_eyes.can_approve(role),
            approves: role.can_approve_triage(),
        }
    }
}

/// Who may settle directly: the four-eyes rule and its independence window, from the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FourEyes {
    pub required: bool,
    /// Days during which an administrator's gesture on an account keeps it from approving that
    /// administrator's requests; zero is off.
    pub independence_days: i64,
    /// Whose requests a security champion approves. Read whatever `required` says: an exception takes a
    /// second person with four-eyes off too, and this decides who that person may be.
    pub champion_approves: ChampionScope,
}

impl FourEyes {
    /// From the stored values: no row is the catalogue's default (`true`, 30 days, any request); `isEnabled`
    /// is exactly `"true"`, so a cleared value is off; an unreadable window is the default, and one
    /// outside 0–3650 is brought to its bound; an unreadable champion scope is the narrower one.
    #[must_use]
    pub fn from_settings(
        required: Option<&str>,
        independence_days: Option<&str>,
        champion_approves: Option<&str>,
    ) -> Self {
        Self {
            champion_approves: ChampionScope::from_setting(champion_approves),
            required: required.is_none_or(|v| v == "true"),
            independence_days: independence_days
                .and_then(|v| java_trim(v).parse::<i32>().ok())
                .map_or(DEFAULT_INDEPENDENCE_DAYS, i64::from)
                .clamp(0, MAX_INDEPENDENCE_DAYS),
        }
    }

    /// With four-eyes on, only a role that approves settles a `fixed` directly. An exception never settles
    /// directly ([`Decision::queued_on`]).
    #[must_use]
    pub fn can_approve(self, role: crate::role::Role) -> bool {
        !self.required || role.can_approve_triage()
    }

    /// The window an approval is checked over, `None` when the check is off.
    #[must_use]
    pub fn independence_window(self) -> Option<Duration> {
        (self.required && self.independence_days > 0)
            .then(|| Duration::days(self.independence_days))
    }

    /// The window over which an approver must not have administered the **requester's** account, `None` when
    /// the window is zero. **Read whatever `required` says**, unlike [`Self::independence_window`]: with
    /// four-eyes off the only thing left waiting for an approval is an exception, which takes two people
    /// under every setting — and an approver who made the requester's account is one person with two names.
    #[must_use]
    pub fn requester_window(self) -> Option<Duration> {
        (self.independence_days > 0).then(|| Duration::days(self.independence_days))
    }
}

/// The issue as the decision reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current {
    /// As stored: a value this version does not know is kept, never coerced.
    pub status: Lenient<TriageStatus>,
    pub requested_status: Option<Lenient<TriageStatus>>,
    /// Who asked for the status the issue waits for, and when (`triage_requested_by`, `_at`).
    pub requested_by: Option<String>,
    pub requested_at: Option<Instant>,
}

impl Current {
    /// Whether a settling decision on this issue answers a request waiting for approval.
    #[must_use]
    pub fn origin_of(&self, decision: &Decision) -> TriageOrigin {
        if self.status.is(TriageStatus::PendingApproval) && decision.status.is_settled() {
            TriageOrigin::Approval
        } else {
            TriageOrigin::Manual
        }
    }

    /// The status the history says the issue left: a row that never had one behaved as under review.
    #[must_use]
    pub fn from_status(&self) -> String {
        if non_blank(Some(self.status.as_str())).is_none() {
            TriageStatus::UnderReview.wire_name().to_owned()
        } else {
            self.status.as_str().to_owned()
        }
    }
}

/// Why a decision about one issue is refused, beyond its input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error(transparent)]
    Invalid(#[from] InvalidTriage),
    /// Absent or hidden alike: a refusal must not confirm the issue exists.
    #[error("Issue not found.")]
    NotFound,
    #[error(
        "Four-eyes approval: this exemption was requested by {requester}, so it has to be approved by somebody else."
    )]
    SamePerson { requester: String },
    #[error(
        "{requester} {} within the last {window_days} days, so you cannot approve what {requester} asked for: four-eyes needs an approver {requester} did not administer. Somebody else has to approve it.",
        done(*.gesture, "your account")
    )]
    NotIndependent {
        requester: String,
        gesture: AccountGesture,
        window_days: i64,
    },
    /// The same refusal read the other way: the approver made the requester's account what it is. An
    /// administrator who creates an account, or takes one over by resetting its password, can ask under it
    /// and approve under their own — two names, one person.
    #[error(
        "You {} within the last {window_days} days, so you cannot approve what {requester} asked for: the two people an approval takes must not be one administering the other's account. Somebody else has to approve it.",
        done(*.gesture, requester)
    )]
    AdministeredTheRequester {
        requester: String,
        gesture: AccountGesture,
        window_days: i64,
    },
    #[error(
        "This request asks for {requested}: approve it as {requested}, or turn it down (under_review or affected) and record your own decision. It cannot be granted as {granted}."
    )]
    ApprovalDiffers {
        requested: String,
        granted: TriageStatus,
    },
    /// 409 [`APPROVER_OUT_OF_SCOPE`]: a security champion approving what somebody other than a developer
    /// asked for, under [`ChampionScope::DevelopersOnly`]. `requester` is the name the history gives, `None`
    /// when it gives none.
    #[error("{}", out_of_scope(.requester.as_deref(), *.known))]
    ApproverOutOfScope {
        requester: Option<String>,
        /// Whether an account answers to that name today: it does, and is not a developer's — or none does.
        known: bool,
    },
    /// 409 [`ALREADY_ENDORSED`]: under [`ChampionScope::DevelopersEndorsed`], a champion endorsing a request
    /// another champion endorsed already. One endorsement is the step; a second adds no eyes the grant needs.
    #[error(
        "{endorser} has endorsed this request already: a CISO or an administrator grants it now (setting {CHAMPION_APPROVES}). You may still turn it down."
    )]
    AlreadyEndorsed { endorser: String },
    /// A decision from no account — a tracker's — that would approve a request waiting for a person.
    #[error("A tracker is not an approver: this request waits for a person to approve it.")]
    NotAnApprover,
    #[error(
        "The issue changed while this decision was being recorded — a scan or another person wrote it first. Nothing was recorded: read the issue again and repeat the decision."
    )]
    ChangedMeanwhile,
}

impl Refusal {
    /// The problem code a screen translates.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) | Self::SamePerson { .. } | Self::NotAnApprover => "invalid-request",
            Self::NotFound => "not-found",
            Self::NotIndependent { .. } | Self::AdministeredTheRequester { .. } => {
                "approver-not-independent"
            }
            Self::ApproverOutOfScope { .. } => APPROVER_OUT_OF_SCOPE,
            Self::AlreadyEndorsed { .. } => ALREADY_ENDORSED,
            Self::ApprovalDiffers { .. } => "triage-approval-differs",
            Self::ChangedMeanwhile => "issue-changed-meanwhile",
        }
    }
}

/// Four eyes counted as two people: the requester — the last actor the history shows putting the
/// issue into the queue — cannot approve. An unknown requester (a request older than this check) is
/// admitted rather than stranded.
pub fn require_second_pair(requester: Option<&str>, approver: &str) -> Result<(), Refusal> {
    let Some(requester) = requester.filter(|r| non_blank(Some(r)).is_some()) else {
        return Ok(());
    };
    // `String.trim` and `equalsIgnoreCase`, as Java compares the two names.
    if java_trim(requester).to_lowercase() == java_trim(approver).to_lowercase() {
        return Err(Refusal::SamePerson {
            requester: requester.to_owned(),
        });
    }
    Ok(())
}

/// The sentence of [`Refusal::ApproverOutOfScope`] and of a standing rule's refusal for the same reason: what
/// the setting reserves, why this request falls under it, and what the champion may still do.
#[must_use]
pub fn out_of_scope(requester: Option<&str>, known: bool) -> String {
    let why = match (requester.and_then(|r| non_blank(Some(r))), known) {
        (Some(requester), true) => {
            format!("This one was asked by {requester}, whose account is not a developer's")
        }
        (Some(requester), false) => format!(
            "This one was asked by {requester}, which is no account today — a tracker, or an account since deleted"
        ),
        (None, _) => "Nothing records who asked for this one".to_owned(),
    };
    format!(
        "Four-eyes approval: a security champion approves only what a developer asked for (setting {CHAMPION_APPROVES}). {why}, so a CISO or an administrator has to approve it. You may still turn it down."
    )
}

/// The champion's scope, on one approval: `requester` is the name the history gives and `role` what the
/// account of that name holds **now** (`None`: no such account).
///
/// **The role is today's, not the one held when the request was raised.** Nothing stored the role at the
/// request, so every request older than this rule would read as unknown and be refused; and the two ways a
/// role moves are both safe read late — a developer promoted since is refused (the narrower reading), and a
/// champion demoted to developer since was demoted by an administrator, who could have approved the request
/// in person and whose gesture is audited. An unknown requester is refused, where [`require_second_pair`]
/// admits one: that check cannot fail an approver for a name it does not have, this one must not take an
/// unknown name for a developer's.
pub fn require_within_scope(
    scope: ChampionScope,
    approver: crate::role::Role,
    requester: Option<&str>,
    role: Option<crate::role::Role>,
) -> Result<(), Refusal> {
    if scope.admits(approver, role) {
        return Ok(());
    }
    Err(Refusal::ApproverOutOfScope {
        requester: requester.map(str::to_owned),
        known: role.is_some(),
    })
}

/// Granted as asked, or turned down: an approval naming another settling status than the one the
/// request recorded is refused. A request that recorded nothing is granted as the approver chooses.
pub fn require_as_requested(current: &Current, granted: TriageStatus) -> Result<(), Refusal> {
    match &current.requested_status {
        Some(requested)
            if current.status.is(TriageStatus::PendingApproval)
                && granted.is_settled()
                && !requested.is(granted) =>
        {
            Err(Refusal::ApprovalDiffers {
                requested: requested.as_str().to_owned(),
                granted,
            })
        }
        _ => Ok(()),
    }
}

/// What one decision writes onto one issue and into its history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub from_status: String,
    pub origin: TriageOrigin,
    pub status: TriageStatus,
    pub justification: Option<VexJustification>,
    pub comment: Option<String>,
    pub actor: String,
    pub at: Instant,
    pub expires_at: Option<Instant>,
    /// Kept while the issue waits, cleared by any other decision.
    pub requested: Option<TriageStatus>,
    /// The request and its approval, as the issue keeps them after this decision.
    pub acceptance: Acceptance,
}

/// The request an issue waits on or was settled by, and its approval — `t_issue.triage_requested_by`, `_at`,
/// `triage_approved_by`, `_at`, `triage_approval`. All empty on a decision that neither asks nor approves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Acceptance {
    pub requested_by: Option<String>,
    pub requested_at: Option<Instant>,
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
    pub approval: Option<Approval>,
}

impl Acceptance {
    /// What a decision leaves: a request names its author; an approval keeps the request it answers and names
    /// its approver; anything else — a direct `fixed`, a refusal, a return under review — clears both, since
    /// the issue no longer carries what they approved.
    #[must_use]
    pub fn after(current: &Current, origin: TriageOrigin, decision: &Decision) -> Self {
        if decision.status == TriageStatus::PendingApproval {
            return Self {
                requested_by: Some(decision.triaged_by.clone()),
                requested_at: Some(decision.triaged_at),
                ..Self::default()
            };
        }
        if origin == TriageOrigin::Approval {
            return Self {
                requested_by: current.requested_by.clone(),
                requested_at: current.requested_at,
                approved_by: Some(decision.triaged_by.clone()),
                approved_at: Some(decision.triaged_at),
                approval: Some(Approval::FourEyes),
            };
        }
        Self::default()
    }
}

impl Transition {
    #[must_use]
    pub fn of(current: &Current, queued: &Queued) -> Self {
        let decision = &queued.decision;
        let origin = current.origin_of(decision);
        Self {
            from_status: current.from_status(),
            origin,
            status: decision.status,
            justification: decision.justification,
            comment: decision.comment.clone(),
            actor: decision.triaged_by.clone(),
            at: decision.triaged_at,
            expires_at: decision.expires_at,
            requested: queued.requested,
            acceptance: Acceptance::after(current, origin, decision),
        }
    }
}

/// Which decisions a SOC hears about — Java's `TriageSignals.of`: a settling status reached directly
/// or as an approval, and a request sent back to a status that settles nothing.
#[must_use]
pub fn signal<'a>(
    previous: impl IntoIterator<Item = &'a str>,
    result: TriageStatus,
) -> Option<SecurityEventType> {
    let answers_a_request = previous
        .into_iter()
        .any(|p| TriageStatus::lenient(p) == Some(TriageStatus::PendingApproval));
    if result.is_settled() {
        return Some(if answers_a_request {
            SecurityEventType::TriageApproved
        } else {
            SecurityEventType::TriageSettled
        });
    }
    (answers_a_request && result != TriageStatus::PendingApproval)
        .then_some(SecurityEventType::TriageRefused)
}

/// The audit entry's sentence for one decision — Java's, word for word.
#[must_use]
pub fn audit_description(
    status: TriageStatus,
    requested: Option<TriageStatus>,
    justification: Option<VexJustification>,
) -> String {
    let asking = requested.map_or_else(String::new, |r| format!(" asking for \"{r}\""));
    let why = justification.map_or_else(String::new, |j| format!(" ({j})"));
    format!("Triage \"{status}\"{asking}{why}")
}

/// The audit entry's sentence for an endorsement: what the champion vouched for, and that it is not granted.
#[must_use]
pub fn endorsement_description(requested: TriageStatus) -> String {
    format!(
        "Endorsed the request for \"{requested}\" — it waits for a CISO or an administrator to grant it"
    )
}

/// The one entry of a bulk decision: the audit log is never purged, and six hundred entries would
/// bury every other one; each issue keeps its own transition in its history.
#[must_use]
pub fn bulk_audit_description(
    status: TriageStatus,
    count: usize,
    justification: Option<VexJustification>,
) -> String {
    let why = justification.map_or_else(String::new, |j| format!(" ({j})"));
    format!(
        "Bulk triage \"{status}\" on {count} issues{why} — per-issue transitions are in each issue's triage history"
    )
}

/// The sentence of one issue's audit entry, as the decision left the issue: a champion's approval that only
/// endorsed the request is said as an endorsement — nothing was granted — and every other decision as itself.
#[must_use]
pub fn decided_description(
    status: TriageStatus,
    requested: Option<TriageStatus>,
    justification: Option<VexJustification>,
    endorsed: bool,
) -> String {
    match requested {
        Some(requested) if endorsed => endorsement_description(requested),
        _ => audit_description(status, requested, justification),
    }
}

/// The one entry of a bulk decision as it was written: [`bulk_audit_description`], and how many of its issues
/// were only endorsed. A bulk approval by a champion held to endorsing grants nothing it endorsed: said, not
/// left implied.
#[must_use]
pub fn bulk_decided_description(
    status: TriageStatus,
    count: usize,
    justification: Option<VexJustification>,
    endorsed: usize,
) -> String {
    let mut description = bulk_audit_description(status, count, justification);
    if endorsed > 0 {
        description.push_str(&format!(
            "; {endorsed} endorsed, waiting for a CISO or an administrator to grant them"
        ));
    }
    description
}

#[cfg(test)]
mod tests;
