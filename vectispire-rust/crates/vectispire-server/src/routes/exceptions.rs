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

use crate::auth::{Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params, RawBody};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::exceptions::{
    ExceptionEntry, InvalidReview, Register, ReviewDecision, ReviewRequest, ReviewerRefused,
    RuleException, require_reviewer,
};
use vectispire_domain::issue::TriageStatus;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::triage::Decision;
use vectispire_domain::triage_rules::TriageRuleState;
use vectispire_domain::vex_ingest::{self, GovernorRefused, IngestionResult, UnreadableVex};
use vectispire_storage::exceptions::{self as store, ReviewFailure};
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
pub struct RegisterParams {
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
pub(super) async fn rule_exceptions(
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
        if super::triage_rules::sees_whole(state, &rule.view, allowance).await? {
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
pub async fn register(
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
pub async fn review(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(issue): Path<String>,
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
pub async fn ingest_vex(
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
    let can_approve = four_eyes.can_approve(caller.account.role);
    let now = state.clock.now();
    let actor = caller.actor();
    let clearances: Vec<VexClearance> = document
        .clearances
        .iter()
        .map(|clearance| VexClearance {
            identifier: clearance.identifier.clone(),
            queued: Decision {
                status: TriageStatus::NotAffected,
                justification: Some(clearance.justification),
                comment: Some(clearance.comment.clone()),
                triaged_by: actor.clone(),
                triaged_at: now,
                expires_at: None,
            }
            .queued(can_approve),
        })
        .collect();
    let visible = caller.allowance(&state).await?.visibility;
    let approver = Approver {
        id: caller.account.id,
        username: &caller.account.username,
    };
    let imported = triage_store::import_vex(&state.db, &clearances, &visible, approver, four_eyes)
        .await
        .map_err(|failure| match failure {
            triage_store::TriageFailure::Refused(refusal) => ApiError::from(refusal),
            triage_store::TriageFailure::Storage(error) => error.into(),
        })?;
    let result = IngestionResult {
        statements_processed: document.statements,
        matched_issues: imported.matched,
        triaged_issues: imported.triaged.len(),
        applied_cves: document
            .clearances
            .iter()
            .map(|c| c.identifier.clone())
            .collect(),
        pending_approval: !can_approve,
    };
    let mut record = caller.record(
        AuditOperation::IssueTriaged,
        format!("{} issues", result.triaged_issues),
        vex_ingest::audit_description(&result),
    );
    if can_approve && result.triaged_issues > 0 {
        record = record.signalling(SecurityEventType::TriageSettled);
    }
    state.audit(record).await;
    Ok(Json(result))
}
