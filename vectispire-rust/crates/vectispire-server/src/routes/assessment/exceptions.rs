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
//! **Extract, call, answer**: each handler parses its input and calls one function of
//! [`crate::exceptions_service`]; what a gesture is refused for is decided in
//! `vectispire_domain::exceptions::requests`. The caller comes as [`Scoped`], its visibility handed on.
//!
//! **A screen's routes**: camelCase, `ListWindow` paging over the register.

use crate::auth::{Actor, AnyAccount, Scoped, SecurityLead, Writer};
use crate::error::ApiResult;
use crate::exceptions_service as service;
use crate::extract::{Body, OptionalBody, Params, RawBody};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::exceptions::{PendingApprovals, RefuseRequest, Register, ReviewRequest};
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::query_param;
use vectispire_domain::vex_ingest::{self, IngestionResult};

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct RegisterParams {
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /api/v1/exceptions?limit=&offset=`: risk acceptances and dismissals, newest first, 200 unless asked.
/// Any signed-in account, within what it may see.
pub(in crate::routes) async fn register(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<RegisterParams>,
) -> ApiResult<Json<Register>> {
    let window = ListWindow::with_default(
        query_param::long("limit", params.limit.as_deref())?,
        query_param::long("offset", params.offset.as_deref())?,
        200,
    )?;
    Ok(Json(service::register(&state, &allowance, window).await?))
}

/// `POST /api/v1/exceptions/{issueId}/reviews`: somebody revisited one exception — **a confirmation is the
/// call that matters, and it changes nothing** but the record that it was looked at. The register's head
/// as it now reads.
pub(in crate::routes) async fn review(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<SecurityLead>,
    Path(issue): Path<segment::Id>,
    Body(request): Body<ReviewRequest>,
) -> ApiResult<Json<Register>> {
    let actor = Actor::from(&caller);
    Ok(Json(
        service::review(&state, &actor, &allowance, &issue, &request).await?,
    ))
}

/// `POST /api/v1/vex/ingest`: an upstream VEX document — OpenVEX or CycloneDX, its shape found rather than
/// declared — whose `not_affected` statements are decided on the issues the caller sees, in the caller's name,
/// in one transaction; one audit entry for the import, written after it commits, signalling the SOC when
/// findings were settled (queued for approval, the import is a request and says nothing a SOC needs yet).
pub(in crate::routes) async fn ingest_vex(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<SecurityLead>,
    RawBody(payload): RawBody<{ vex_ingest::BODY_LIMIT }>,
) -> ApiResult<Json<IngestionResult>> {
    Ok(Json(
        service::ingest_vex(&state, &caller, &allowance, &payload).await?,
    ))
}

// ------------------------------------------------------------------ the four-eyes queue (lot I §4)

/// `GET /api/v1/exceptions/pending`: the exceptions waiting for a second person on the issues the reader sees,
/// newest request first, and the standing rules waiting for theirs whose scope the reader sees whole. Any
/// signed-in account: whoever asked follows their request, whoever approves finds it.
pub(in crate::routes) async fn pending(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
) -> ApiResult<Json<PendingApprovals>> {
    Ok(Json(
        service::pending(&state, caller.account.role, &allowance).await?,
    ))
}

/// `POST /api/v1/exceptions/{issueId}/approve`: the second person grants the request **as it was asked** — its
/// status, justification, comment and review date — and the issue settles from now on. A role that approves
/// triage (403 otherwise); never the request's author (400), nor, under four-eyes, an account the author
/// administered within the independence window (409 `approver-not-independent`); a request past its review date
/// is not approved (409): the expiry is about to take it back.
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<IssueView>> {
    let actor = Actor::from(&caller);
    Ok(Json(
        service::approve(&state, &actor, &allowance, &raw).await?,
    ))
}

/// `POST /api/v1/exceptions/{issueId}/refuse`: the request is turned down — by a role that approves triage, or
/// by its author withdrawing it (403 for anybody else). The issue goes back under review, the reason in its
/// history; it never hid anything.
pub(in crate::routes) async fn refuse(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<RefuseRequest>,
) -> ApiResult<Json<IssueView>> {
    let actor = Actor::from(&caller);
    let reason = body.and_then(|b| b.reason);
    Ok(Json(
        service::refuse(&state, &actor, &allowance, &raw, reason).await?,
    ))
}
