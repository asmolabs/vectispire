//! `/api/v1/exceptions` — what somebody decided not to fix, and under what terms (Java's
//! `ExceptionsRegisterController`), and `/api/v1/vex/ingest` — an upstream VEX document's `not_affected`
//! statements decided as triage (Java's `VexController.ingestVex`, `VexIngestorService`).
//!
//! **Both are triage decisions taken by the caller.** A review confirms, extends or revokes an exception; an
//! import dismisses findings by the dozen. Each is the security lead's (`Caller<SecurityLead>`), **and** an
//! approver's or a four-eyes request — the governor, whom the marker admits, decides the rules and takes
//! none (403). Each issue is reached within the caller's visibility — an issue the caller may not see is
//! absent, 404 — and the import's decisions go through the triage rules a person's go through: four-eyes,
//! the approver's independence, the revision.
//!
//! **A screen's routes**: camelCase, `ListWindow` paging over the register.

use crate::auth::{Caller, SecurityLead, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params, RawBody};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::exceptions::{
    ExceptionEntry, InvalidReview, PendingApprovals, RefuseRequest, Register, ReviewDecision,
    ReviewRequest, ReviewerRefused, RuleException, require_reviewer,
};
use vectispire_domain::exports::disposition::VexJustification;
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::query_param;
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::triage::{self, Authority, Decision, InvalidTriage, Refusal};
use vectispire_domain::triage_rules::TriageRuleState;
use vectispire_domain::vex_ingest::{self, GovernorRefused, IngestionResult, UnreadableVex};
use vectispire_storage::exceptions::{self as store, ReviewFailure};
use vectispire_storage::issues;
use vectispire_storage::triage::{self as triage_store, Approver, VexClearance};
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

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct RegisterParams {
    limit: Option<String>,
    offset: Option<String>,
}

/// The register page the reader may see, with its figures — and on the first page, the standing rules.
async fn register_of(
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
pub(in crate::routes) async fn rule_exceptions(
    state: &AppState,
    allowance: &Allowance,
) -> ApiResult<Vec<RuleException>> {
    let mut rules = vectispire_storage::triage_rules::all(&state.db).await?;
    rules.retain(|rule| {
        matches!(
            rule.view.known_state(),
            Some(
                TriageRuleState::Active
                    | TriageRuleState::PendingApproval
                    | TriageRuleState::Retired
            )
        )
    });
    rules.sort_by_key(|rule| std::cmp::Reverse(rule.view.id));
    let mut seen = Vec::with_capacity(rules.len());
    for rule in rules {
        if crate::routes::triage_rules::sees_whole(state, &rule.view, allowance).await? {
            seen.push(rule.view);
        }
    }
    let ids: Vec<i64> = seen.iter().map(|rule| rule.id).collect();
    let counts = vectispire_storage::triage_rules::issue_counts(&state.db, &ids).await?;
    Ok(seen
        .iter()
        .filter_map(|rule| {
            let issues = counts.get(&rule.id).copied().unwrap_or(0);
            RuleException::listed(rule, issues).then(|| RuleException::of(rule, issues))
        })
        .collect())
}

/// `GET /api/v1/exceptions?limit=&offset=`: risk acceptances and dismissals, newest first, 200 unless asked.
/// Any signed-in account, within what it may see.
pub(in crate::routes) async fn register(
    State(state): State<AppState>,
    caller: Caller<crate::auth::AnyAccount>,
    Params(params): Params<RegisterParams>,
) -> ApiResult<Json<Register>> {
    let window = ListWindow::with_default(
        query_param::long("limit", params.limit.as_deref())?,
        query_param::long("offset", params.offset.as_deref())?,
        200,
    )?;
    let allowance = caller.allowance(&state).await?;
    Ok(Json(register_of(&state, &allowance, window).await?))
}

/// `POST /api/v1/exceptions/{issueId}/reviews`: somebody revisited one exception — **a confirmation is the
/// call that matters, and it changes nothing** but the record that it was looked at. The register's head
/// as it now reads.
pub(in crate::routes) async fn review(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(issue): Path<segment::Id>,
    Body(request): Body<ReviewRequest>,
) -> ApiResult<Json<Register>> {
    // Before anything is read, so the answer depends neither on the body nor on what exists.
    require_reviewer(caller.account.role)?;
    let issue = query_param::path_id(&issue)?;
    let now = state.clock.now();
    let decision = ReviewDecision::parse(&request, now)?;
    let allowance = caller.allowance(&state).await?;
    store::review(
        &state.db,
        issue,
        &allowance.visibility,
        &decision,
        &caller.account.username,
        now,
    )
    .await?;
    Ok(Json(
        register_of(
            &state,
            &allowance,
            ListWindow::with_default(None, None, 200)?,
        )
        .await?,
    ))
}

/// `POST /api/v1/vex/ingest`: an upstream VEX document — OpenVEX or CycloneDX, its shape found rather than
/// declared — whose `not_affected` statements are decided on the issues the caller sees, in the caller's name,
/// in one transaction; one audit entry for the import, written after it commits, signalling the SOC when
/// findings were settled (queued for approval, the import is a request and says nothing a SOC needs yet).
pub(in crate::routes) async fn ingest_vex(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    RawBody(payload): RawBody<{ vex_ingest::BODY_LIMIT }>,
) -> ApiResult<Json<IngestionResult>> {
    if caller.account.role.governs_platform() {
        return Err(GovernorRefused.into());
    }
    crate::antivirus::screen(
        &state,
        &caller,
        &crate::antivirus::Upload::new(crate::antivirus::UploadKind::VexDocument, "vex-ingest"),
        &[crate::antivirus::File::new(&payload)],
    )
    .await?;
    let text = std::str::from_utf8(&payload)
        .map_err(|_| ApiError::bad_request(UnreadableVex::NotJson.to_string()))?;
    let Some(document) = vex_ingest::read(text)? else {
        return Ok(Json(IngestionResult::default()));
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
    let visible = caller.allowance(&state).await?.visibility;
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
        &visible,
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
    let result = ingested(&written.value);
    Ok(Json(result))
}

// ------------------------------------------------------------------ the four-eyes queue (lot I §4)

/// The pending page's ceiling: the queue a person answers, not an export.
const PENDING_LIMIT: i64 = 500;

/// `GET /api/v1/exceptions/pending`: the exceptions waiting for a second person on the issues the reader sees,
/// newest request first, and the standing rules waiting for theirs whose scope the reader sees whole. Any
/// signed-in account: whoever asked follows their request, whoever approves finds it.
pub(in crate::routes) async fn pending(
    State(state): State<AppState>,
    caller: Caller<crate::auth::AnyAccount>,
) -> ApiResult<Json<PendingApprovals>> {
    let allowance = caller.allowance(&state).await?;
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
    let truncated = issues.len() > usize::try_from(PENDING_LIMIT).unwrap_or(usize::MAX)
        || (issues.len() == usize::try_from(PENDING_LIMIT).unwrap_or(usize::MAX)
            && store::counts(&state.db, &allowance.visibility, now)
                .await?
                .awaiting_approval
                > PENDING_LIMIT);
    issues.truncate(usize::try_from(PENDING_LIMIT).unwrap_or(usize::MAX));
    let mut rules = Vec::new();
    for rule in vectispire_storage::triage_rules::all(&state.db).await? {
        if rule.view.known_state() == Some(TriageRuleState::PendingApproval)
            && crate::routes::triage_rules::sees_whole(&state, &rule.view, &allowance).await?
        {
            rules.push(rule);
        }
    }
    let scope = triage_store::four_eyes(&state.db).await?.champion_approves;
    let (reserved_issues, reserved_rules) = reserved(
        &state,
        scope,
        caller.account.role,
        &issues,
        &requesters,
        &rules,
    )
    .await?;
    let mut rules: Vec<_> = rules.into_iter().map(|rule| rule.view).collect();
    rules.sort_by_key(|rule| std::cmp::Reverse(rule.id));
    Ok(Json(PendingApprovals {
        issues,
        rules,
        truncated,
        reserved_issues,
        reserved_rules,
        endorses: scope.endorses(caller.account.role),
    }))
}

/// The requests of the queue the reader's role may not approve because `four_eyes_champion_approves` reserves
/// them to a CISO or an administrator — issues, then rules, by id. **The approval's own reading**: the same
/// requester (the history's, [`vectispire_domain::exceptions::requester_of`]), the same role lookup, the same
/// rule, so the screen withholds a button exactly where the server would answer 409. Nothing is read for a
/// reader no scope holds back. Where the reader only endorses (`developers_endorsed`), an exception somebody
/// endorsed already and every standing rule are reserved too — the 409s `exception-already-endorsed` and
/// `approver-out-of-scope` would answer.
async fn reserved(
    state: &AppState,
    scope: vectispire_domain::triage::ChampionScope,
    reader: vectispire_domain::role::Role,
    issues: &[ExceptionEntry],
    requesters: &[(i64, Option<String>)],
    rules: &[vectispire_storage::triage_rules::Rule],
) -> ApiResult<(Vec<i64>, Vec<i64>)> {
    if scope.admits(reader, None) {
        return Ok((Vec::new(), Vec::new()));
    }
    let names: Vec<&str> = requesters
        .iter()
        .filter_map(|(_, name)| name.as_deref())
        .collect();
    let roles = triage_store::requester_roles(&state.db, &names).await?;
    let reserved_issues = requesters
        .iter()
        // The page was cut after the requesters were read: only what is listed is named.
        .filter(|(id, _)| issues.iter().any(|issue| issue.issue_id == *id))
        .filter(|(id, name)| {
            let role = name
                .as_deref()
                .and_then(|n| roles.get(n).copied().flatten());
            !scope.admits(reader, role) || (scope.endorses(reader) && endorsed(issues, *id))
        })
        .map(|(id, _)| *id)
        .collect();
    let mut reserved_rules = Vec::new();
    for rule in rules {
        let role = crate::routes::triage_rules::proposer_role(state, rule).await?;
        if !scope.admits_rule(reader, role) {
            reserved_rules.push(rule.view.id);
        }
    }
    Ok((reserved_issues, reserved_rules))
}

/// Whether the listed request `id` asks for an exception a champion endorsed already: its approval by another
/// champion is refused, its `fixed` is not endorsed but settled.
fn endorsed(issues: &[ExceptionEntry], id: i64) -> bool {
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

/// The issue a gesture on its request names, within the caller's visibility (404 otherwise), and waiting for
/// approval (409 `exception-not-pending` otherwise).
async fn waiting_issue(
    state: &AppState,
    caller: &Caller<Writer>,
    raw: &str,
) -> ApiResult<(i64, IssueView, Allowance)> {
    let id = query_param::path_id(raw)?;
    let allowance = caller.allowance(state).await?;
    let issue = issues::find_all(&state.db, &[vectispire_kernel::ids::IssueId(id)])
        .await?
        .pop()
        .filter(|issue| allowance.visibility.permits_row(issue.target()))
        .ok_or_else(|| ApiError::not_found(Refusal::NotFound.to_string()))?;
    if !issue.triage_status.is(TriageStatus::PendingApproval) {
        let mut error = ApiError::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            format!(
                "Only an exception waiting for approval can be approved or turned down. This issue is {}.",
                issue.triage_status.as_str()
            ),
        );
        error.code = NOT_PENDING.to_owned();
        return Err(error);
    }
    Ok((id, issue, allowance))
}

/// `exception-not-pending`: the gesture names an issue that waits for nothing.
pub(in crate::routes) const NOT_PENDING: &str = "exception-not-pending";

/// `POST /api/v1/exceptions/{issueId}/approve`: the second person grants the request **as it was asked** — its
/// status, justification, comment and review date — and the issue settles from now on. A role that approves
/// triage (403 otherwise); never the request's author (400), nor, under four-eyes, an account the author
/// administered within the independence window (409 `approver-not-independent`); a request past its review date
/// is not approved (409): the expiry is about to take it back.
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<IssueView>> {
    if !caller.account.role.can_approve_triage() {
        return Err(ApiError::forbidden(
            "Approving an exception takes a role that approves triage: an administrator, a CISO or a security champion.",
        ));
    }
    let (id, issue, allowance) = waiting_issue(&state, &caller, &raw).await?;
    let now = state.clock.now();
    let requested = issue
        .triage_requested_status
        .as_ref()
        .and_then(|r| TriageStatus::lenient(r.as_str()))
        .filter(|r| r.is_settled())
        .ok_or_else(|| {
            ApiError::bad_request(
                "This request does not record the status it asks for: decide the issue through its triage instead.",
            )
        })?;
    if issue.triage_expires_at.is_some_and(|at| at <= now) {
        let mut error = ApiError::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            "This request's review date has passed: it can no longer be approved. Ask again with a new date.",
        );
        error.code = NOT_PENDING.to_owned();
        return Err(error);
    }
    let decision = Decision {
        status: requested,
        justification: issue
            .triage_justification
            .as_deref()
            .and_then(VexJustification::from_wire),
        comment: issue.triage_comment.clone(),
        triaged_by: caller.actor(),
        triaged_at: now,
        expires_at: issue.triage_expires_at,
    };
    let four_eyes = triage_store::four_eyes(&state.db).await?;
    let authority = Authority::of(caller.account.role, four_eyes);
    let approver = Approver {
        id: caller.account.id,
        username: &caller.account.username,
        role: caller.account.role,
    };
    let audit = |triaged: &[triage_store::Triaged]| {
        triaged
            .iter()
            .map(|done| {
                let mut record = caller.record(
            AuditOperation::IssueTriaged,
            done.id.to_string(),
            format!(
                "Exception {}: \"{}\" asked by {} on {}, {}{}",
                if done.endorsed {
                    "endorsed"
                } else {
                    "approved"
                },
                done.requested
                    .filter(|_| done.endorsed)
                    .unwrap_or(done.status),
                issue
                    .triage_requested_by
                    .as_deref()
                    .unwrap_or("an unrecorded author"),
                issue
                    .triage_requested_at
                    .map_or_else(|| "an unrecorded date".to_owned(), |at| at.java_string()),
                if done.endorsed {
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
            ),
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
        authority,
        approver,
        four_eyes,
        audit,
    )
    .await?;
    state.chain(&written.held).await;
    issues::find_all(&state.db, &[vectispire_kernel::ids::IssueId(id)])
        .await?
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::not_found(Refusal::NotFound.to_string()))
}

/// `POST /api/v1/exceptions/{issueId}/refuse`: the request is turned down — by a role that approves triage, or
/// by its author withdrawing it (403 for anybody else). The issue goes back under review, the reason in its
/// history; it never hid anything.
pub(in crate::routes) async fn refuse(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<RefuseRequest>,
) -> ApiResult<Json<IssueView>> {
    let reason = body.and_then(|b| b.reason).filter(|r| !r.trim().is_empty());
    if reason
        .as_deref()
        .is_some_and(|r| r.chars().count() > triage::MAX_COMMENT_LENGTH)
    {
        return Err(InvalidTriage::CommentTooLong.into());
    }
    let (id, issue, allowance) = waiting_issue(&state, &caller, &raw).await?;
    let author = issue
        .triage_requested_by
        .as_deref()
        .is_some_and(|by| triage::require_second_pair(Some(by), &caller.account.username).is_err());
    if !caller.account.role.can_approve_triage() && !author {
        return Err(ApiError::forbidden(
            "Turning an exception down takes a role that approves triage, or being the one who asked for it.",
        ));
    }
    let decision = Decision {
        status: TriageStatus::UnderReview,
        justification: None,
        comment: reason.clone(),
        triaged_by: caller.actor(),
        triaged_at: state.clock.now(),
        expires_at: None,
    };
    let four_eyes = triage_store::four_eyes(&state.db).await?;
    let approver = Approver {
        id: caller.account.id,
        username: &caller.account.username,
        role: caller.account.role,
    };
    let audit = |triaged: &[triage_store::Triaged]| {
        triaged
            .iter()
            .map(|done| {
                let mut record = caller.record(
                    AuditOperation::IssueTriaged,
                    done.id.to_string(),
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
                        vectispire_domain::triage_rules::reason_suffix(reason.as_deref())
                    ),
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
        Authority::of(caller.account.role, four_eyes),
        approver,
        four_eyes,
        audit,
    )
    .await?;
    state.chain(&written.held).await;
    issues::find_all(&state.db, &[vectispire_kernel::ids::IssueId(id)])
        .await?
        .pop()
        .map(Json)
        .ok_or_else(|| ApiError::not_found(Refusal::NotFound.to_string()))
}
