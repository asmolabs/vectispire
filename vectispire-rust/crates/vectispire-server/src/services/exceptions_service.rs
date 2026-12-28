//! The exceptions register, its periodic review, the four-eyes queue and the VEX import, as the application
//! layer: Java's `ExceptionsRegisterService`, `ExceptionReviewService` and `VexIngestorService`. The reads and
//! the writes of each gesture, in order, around the decisions the domain takes
//! (`vectispire_domain::exceptions::requests`, `vectispire_domain::triage`) — no request, no extractor (A-3).
//! The routes (`routes::exceptions`) parse, call one function here, and answer.
//!
//! **Every one is a triage decision taken by the caller**, on issues reached within the caller's visibility —
//! each function takes the [`Allowance`], and an issue outside it is absent, 404 (A-6). The decisions go
//! through the triage's own write (`vectispire_storage::triage::decide`), which applies four-eyes, the
//! approver's independence and the champion's scope to them as to a person's.

use crate::auth::{Actor, Admission, Caller, Requirement};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::triage_rules_service;
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::exceptions::requests::{self, NOT_PENDING, PENDING_LIMIT, RequestRefusal};
use vectispire_domain::exceptions::{
    ExceptionEntry, InvalidReview, PendingApprovals, Register, ReviewDecision, ReviewRequest,
    ReviewerRefused, RuleException, require_reviewer,
};
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::role::Role;
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::triage::{self, Authority, ChampionScope, Decision, Refusal};
use vectispire_domain::triage_rules::TriageRuleState;
use vectispire_domain::vex_ingest::{self, GovernorRefused, IngestionResult, UnreadableVex};
use vectispire_kernel::ids::IssueId;
use vectispire_storage::exceptions::{self as store, ReviewFailure};
use vectispire_storage::issues;
use vectispire_storage::triage::{self as triage_store, Approver, VexClearance};
use vectispire_storage::triage_rules::Rule;
use vectispire_storage::visibility::Allowance;

impl From<InvalidReview> for ApiError {
    fn from(error: InvalidReview) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<ReviewerRefused> for ApiError {
    fn from(error: ReviewerRefused) -> Self {
        Self::forbidden(error.to_string())
    }
}

impl From<GovernorRefused> for ApiError {
    fn from(error: GovernorRefused) -> Self {
        Self::forbidden(error.to_string())
    }
}

impl From<UnreadableVex> for ApiError {
    fn from(error: UnreadableVex) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<ReviewFailure> for ApiError {
    fn from(failure: ReviewFailure) -> Self {
        match failure {
            ReviewFailure::Refused(refusal) => refusal.into(),
            ReviewFailure::Invalid(invalid) => invalid.into(),
            ReviewFailure::Storage(error) => error.into(),
        }
    }
}

impl From<RequestRefusal> for ApiError {
    fn from(refusal: RequestRefusal) -> Self {
        match refusal {
            RequestRefusal::NotAnApprover | RequestRefusal::NeitherApproverNorAuthor => {
                Self::forbidden(refusal.to_string())
            }
            RequestRefusal::NothingRequested => Self::bad_request(refusal.to_string()),
            // A 409 naming its cause: the screen reads the queue again rather than parse a sentence.
            RequestRefusal::NotWaiting(_) | RequestRefusal::Lapsed => Self {
                code: NOT_PENDING.to_owned(),
                ..Self::new(
                    StatusCode::CONFLICT,
                    ProblemCode::Conflict,
                    refusal.to_string(),
                )
            },
        }
    }
}

// ------------------------------------------------------------------ the register

/// The register page the reader may see, with its figures — and on the first page, the standing rules.
pub(crate) async fn register(
    state: &AppState,
    allowance: &Allowance,
    window: ListWindow,
) -> ApiResult<Register> {
    let visible = &allowance.visibility;
    let names = vectispire_storage::targets::names(&state.db).await?;
    let now = state.clock.now();
    let entries = store::page(&state.db, visible, window, &names)
        .await?
        .into_iter()
        .map(|(issue, history)| ExceptionEntry::of(issue, &history, now))
        .collect();
    let rules = if window.offset() == 0 {
        rule_exceptions(state, allowance).await?
    } else {
        Vec::new()
    };
    Ok(Register {
        entries,
        counts: store::counts(&state.db, visible, now).await?,
        rules,
    })
}

/// The rules that are exceptions now, newest first, each with how many issues carry its decision — as far
/// as the reader sees their scope whole: a count over a project seen in part would tell a restricted reader
/// how many settled exceptions sit on the targets hidden from it.
pub(crate) async fn rule_exceptions(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<Vec<RuleException>> {
    let seen: Vec<_> =
        triage_rules_service::seen_whole_in(state, allowance, &requests::REGISTERED_RULE_STATES)
            .await?
            .into_iter()
            .map(|rule| rule.view)
            .collect();
    let ids: Vec<i64> = seen.iter().map(|rule| rule.id).collect();
    let counts = vectispire_storage::triage_rules::issue_counts(&state.db, &ids).await?;
    Ok(requests::rule_exceptions(&seen, |id| {
        counts.get(&id).copied().unwrap_or(0)
    }))
}

/// Somebody revisited one exception — **a confirmation is the call that matters, and it changes nothing**
/// but the record that it was looked at. The register's head as it now reads. `raw` is the path's issue id
/// as sent: the reviewer's role is refused before it is read, so the answer depends neither on the path nor
/// on what exists.
pub(crate) async fn review(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    raw: &str,
    request: &ReviewRequest,
) -> ApiResult<Register> {
    require_reviewer(actor.role)?;
    let issue = query_param::path_id(raw)?;
    let now = state.clock.now();
    let decision = ReviewDecision::parse(request, now)?;
    store::review(
        &state.db,
        issue,
        &allowance.visibility,
        &decision,
        &actor.username,
        now,
    )
    .await?;
    register(state, allowance, ListWindow::with_default(None, None, 200)?).await
}

// ------------------------------------------------------------------ the VEX import

/// An upstream VEX document — OpenVEX or CycloneDX, its shape found rather than declared — whose
/// `not_affected` statements are decided on the issues the caller sees, in the caller's name, in one
/// transaction; one audit entry for the import, held with what it triaged, signalling the SOC when findings
/// were settled (queued for approval, the import is a request and says nothing a SOC needs yet). The
/// governor decides the rules and takes no decision: 403 before the document is looked at.
pub(crate) async fn ingest_vex<R: Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    allowance: &Allowance,
    payload: &[u8],
) -> ApiResult<IngestionResult> {
    if caller.account.role.governs_platform() {
        return Err(GovernorRefused.into());
    }
    crate::antivirus::screen(
        state,
        caller,
        &crate::antivirus::Upload::new(crate::antivirus::UploadKind::VexDocument, "vex-ingest"),
        &[crate::antivirus::File::new(payload)],
    )
    .await?;
    let text = std::str::from_utf8(payload)
        .map_err(|_| ApiError::bad_request(UnreadableVex::NotJson.to_string()))?;
    let Some(document) = vex_ingest::read(text)? else {
        return Ok(IngestionResult::default());
    };
    let four_eyes = triage_store::four_eyes(&state.db).await?;
    let now = state.clock.now();
    let actor = caller.actor();
    let clearances: Vec<VexClearance> = document
        .clearances
        .iter()
        .map(|clearance| VexClearance {
            identifier: clearance.identifier.clone(),
            // A request, whoever imports it: a `not_affected` is an exception, and an exception takes a second
            // person (lot I §4) — the document's word is checked by somebody before it hides anything.
            decision: Decision {
                status: TriageStatus::NotAffected,
                justification: Some(clearance.justification),
                comment: Some(clearance.comment.clone()),
                triaged_by: actor.clone(),
                triaged_at: now,
                expires_at: None,
            },
        })
        .collect();
    let approver = Approver {
        id: caller.account.id,
        username: &caller.account.username,
        role: caller.account.role,
    };
    let ingested = |imported: &triage_store::VexImported| IngestionResult {
        statements_processed: document.statements,
        matched_issues: imported.matched,
        triaged_issues: imported.triaged.len(),
        applied_cves: document
            .clearances
            .iter()
            .map(|c| c.identifier.clone())
            .collect(),
        pending_approval: imported
            .triaged
            .iter()
            .any(|t| t.status == TriageStatus::PendingApproval),
    };
    // The import's entry commits with what it triaged.
    let audit = |imported: &triage_store::VexImported| {
        let result = ingested(imported);
        let record = caller.record(
            AuditOperation::IssueTriaged,
            format!("{} issues", result.triaged_issues),
            vex_ingest::audit_description(&result),
        );
        if imported.triaged.iter().any(|t| t.status.is_settled()) {
            vec![record.signalling(SecurityEventType::TriageSettled)]
        } else {
            vec![record]
        }
    };
    let written = triage_store::import_vex(
        &state.db,
        &clearances,
        &allowance.visibility,
        approver,
        four_eyes,
        audit,
        state.clock.now(),
    )
    .await
    .map_err(|failure| match failure {
        triage_store::TriageFailure::Refused(refusal) => ApiError::from(refusal),
        triage_store::TriageFailure::Storage(error) => error.into(),
    })?;
    state.chain(&written.held).await;
    Ok(ingested(&written.value))
}

// ------------------------------------------------------------------ the four-eyes queue (lot I §4)

/// The exceptions waiting for a second person on the issues the reader sees, newest request first, and the
/// standing rules waiting for theirs whose scope the reader sees whole — with the requests the reader's role
/// may not approve named, so the screen withholds a button exactly where the server would answer 409.
pub(crate) async fn pending(
    state: &AppState,
    reader: Role,
    allowance: &Allowance,
) -> ApiResult<PendingApprovals> {
    let names = vectispire_storage::targets::names(&state.db).await?;
    let now = state.clock.now();
    // One more than the page, to say whether it holds them all.
    let window =
        ListWindow::new(PENDING_LIMIT + 1, 0).or_else(|_| ListWindow::new(PENDING_LIMIT, 0))?;
    let mut requesters = Vec::new();
    let mut issues: Vec<ExceptionEntry> =
        store::pending(&state.db, &allowance.visibility, window, &names)
            .await?
            .into_iter()
            .map(|(issue, history)| {
                requesters.push((
                    issue.id,
                    vectispire_domain::exceptions::requester_of(&history).map(str::to_owned),
                ));
                ExceptionEntry::of(issue, &history, now)
            })
            .collect();
    let limit = usize::try_from(PENDING_LIMIT).unwrap_or(usize::MAX);
    let truncated = if issues.len() == limit {
        let awaiting = store::counts(&state.db, &allowance.visibility, now)
            .await?
            .awaiting_approval;
        requests::queue_is_cut(issues.len(), || awaiting)
    } else {
        requests::queue_is_cut(issues.len(), || 0)
    };
    issues.truncate(limit);
    let rules =
        triage_rules_service::seen_whole_in(state, allowance, &[TriageRuleState::PendingApproval])
            .await?;
    let scope = triage_store::four_eyes(&state.db).await?.champion_approves;
    let (reserved_issues, reserved_rules) =
        reserved(state, scope, reader, &issues, &requesters, &rules).await?;
    Ok(PendingApprovals {
        issues,
        rules: rules.into_iter().map(|rule| rule.view).collect(),
        truncated,
        reserved_issues,
        reserved_rules,
        endorses: scope.endorses(reader),
    })
}

/// The requests of the queue the reader's role may not approve because `four_eyes_champion_approves` reserves
/// them to a CISO or an administrator — issues, then rules, by id. Nothing is read for a reader no scope
/// holds back. Where the reader only endorses (`developers_endorsed`), every standing rule is reserved too —
/// the 409 `approver-out-of-scope` would answer.
async fn reserved(
    state: &AppState,
    scope: ChampionScope,
    reader: Role,
    issues: &[ExceptionEntry],
    requesters: &[(i64, Option<String>)],
    rules: &[Rule],
) -> ApiResult<(Vec<i64>, Vec<i64>)> {
    if scope.admits(reader, None) {
        return Ok((Vec::new(), Vec::new()));
    }
    let names: Vec<&str> = requesters
        .iter()
        .filter_map(|(_, name)| name.as_deref())
        .collect();
    let roles = triage_store::requester_roles(&state.db, &names).await?;
    let reserved_issues = requests::reserved_issues(scope, reader, issues, requesters, |name| {
        roles.get(name).copied().flatten()
    });
    let mut reserved_rules = Vec::new();
    for rule in rules {
        let role = triage_rules_service::proposer_role(state, rule).await?;
        if !scope.admits_rule(reader, role) {
            reserved_rules.push(rule.view.id);
        }
    }
    Ok((reserved_issues, reserved_rules))
}

/// The issue a gesture on its request names, within the caller's visibility (404 otherwise), and waiting for
/// approval (409 `exception-not-pending` otherwise).
async fn waiting_issue(
    state: &AppState,
    allowance: &Allowance,
    raw: &str,
) -> ApiResult<(i64, IssueView)> {
    let id = query_param::path_id(raw)?;
    let issue = issues::find_all(&state.db, &[IssueId(id)])
        .await?
        .pop()
        .filter(|issue| allowance.visibility.permits_row(issue.target()))
        .ok_or_else(|| ApiError::not_found(Refusal::NotFound.to_string()))?;
    requests::require_waiting(&issue)?;
    Ok((id, issue))
}

/// The issue as the gesture left it.
async fn settled(state: &AppState, id: i64) -> ApiResult<IssueView> {
    issues::find_all(&state.db, &[IssueId(id)])
        .await?
        .pop()
        .ok_or_else(|| ApiError::not_found(Refusal::NotFound.to_string()))
}

/// The second person grants the request **as it was asked** — its status, justification, comment and review
/// date — and the issue settles from now on. A role that approves triage (403 otherwise, before anything is
/// read); never the request's author (400), nor, under four-eyes, an account the author administered within
/// the independence window (409 `approver-not-independent`) — the triage's write refuses both; a request past
/// its review date is not approved (409): the expiry is about to take it back.
pub(crate) async fn approve(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    raw: &str,
) -> ApiResult<IssueView> {
    requests::require_approver(actor.role)?;
    let (id, issue) = waiting_issue(state, allowance, raw).await?;
    let decision = requests::approval(&issue, actor.recorded_as.clone(), state.clock.now())?;
    let four_eyes = triage_store::four_eyes(&state.db).await?;
    let audit = |triaged: &[triage_store::Triaged]| {
        triaged
            .iter()
            .map(|done| {
                let mut record = actor.record(
                    AuditOperation::IssueTriaged,
                    done.id.to_string(),
                    requests::approval_sentence(&issue, done.endorsed, done.requested, done.status),
                );
                if let Some(event) = triage::signal([done.previous.as_str()], done.status) {
                    record = record.signalling(event);
                }
                record
            })
            .collect()
    };
    let written = triage_store::decide(
        &state.db,
        &[id],
        &allowance.visibility,
        &decision,
        Authority::of(actor.role, four_eyes),
        approver(actor),
        four_eyes,
        audit,
    )
    .await?;
    state.chain(&written.held).await;
    settled(state, id).await
}

/// The request is turned down — by a role that approves triage, or by its author withdrawing it (403 for
/// anybody else). The issue goes back under review, the reason in its history; it never hid anything.
pub(crate) async fn refuse(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    raw: &str,
    reason: Option<String>,
) -> ApiResult<IssueView> {
    let reason = requests::refusal_reason(reason)?;
    let (id, issue) = waiting_issue(state, allowance, raw).await?;
    let author = requests::is_author(&issue, &actor.username);
    requests::require_refuser(actor.role, author)?;
    let decision = requests::refusal(reason.clone(), actor.recorded_as.clone(), state.clock.now());
    let four_eyes = triage_store::four_eyes(&state.db).await?;
    let audit = |triaged: &[triage_store::Triaged]| {
        triaged
            .iter()
            .map(|done| {
                let mut record = actor.record(
                    AuditOperation::IssueTriaged,
                    done.id.to_string(),
                    requests::refusal_sentence(&issue, author, reason.as_deref()),
                );
                if let Some(event) = triage::signal([done.previous.as_str()], done.status) {
                    record = record.signalling(event);
                }
                record
            })
            .collect()
    };
    let written = triage_store::decide(
        &state.db,
        &[id],
        &allowance.visibility,
        &decision,
        Authority::of(actor.role, four_eyes),
        approver(actor),
        four_eyes,
        audit,
    )
    .await?;
    state.chain(&written.held).await;
    settled(state, id).await
}

fn approver(actor: &Actor) -> Approver<'_> {
    Approver {
        id: actor.id,
        username: &actor.username,
        role: actor.role,
    }
}
