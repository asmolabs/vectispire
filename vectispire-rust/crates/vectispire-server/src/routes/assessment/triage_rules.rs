//! `/api/v1/triage-rules` — standing triage rules (decision 0050): a triage decision written in advance for
//! the issues a scan or an import has not created yet, applied by the sync to the issues it creates and to
//! nothing else (`vectispire_storage::triage_rules::apply_in`). Java's `TriageRulesController` and
//! `TriageRuleService`.
//!
//! **No integration key, on any route.** A rule is a person's judgement, approved by another person: every
//! extractor here is session-only.
//!
//! **A rule is approved like the decision it repeats** (§3). Under four-eyes, a rule proposed by somebody who
//! cannot approve waits for an approver who sees its scope — never the proposer, never an account the proposer
//! administered within the independence window. With four-eyes off, its proposer activates it, as a manual
//! triage would settle directly. **A `secret` rule always takes two people**, whatever the setting (§5), and
//! its two people must be independent both ways. The governor proposes and approves nothing: `Caller<Writer>`
//! refuses it before anything is read, as it refuses the auditor.
//!
//! **The scope is authorized, not the role**, here and not in the router: a rule over a repository is the
//! caller's when the repository is visible; a rule over a project is read by a caller who sees the project, and
//! changed only by one who sees **every** target filed in it — a gesture on it decides issues on each of them.
//! A rule whose scope the caller may not see does not exist for them: 404, "Triage rule not found.", the words
//! of an absent one, never 403.
//!
//! **Extract, call, answer**: each handler parses its input and calls one function of
//! [`crate::triage_rules_service`], which holds the reads, the refusals — decided in
//! `vectispire_domain::triage_rules::gestures` — and the writes. The caller comes as [`Scoped`]: what it may
//! see is resolved as the request is admitted and handed to the service, which reaches no rule without it.

use crate::auth::{Actor, AnyAccount, Scoped, Writer};
use crate::error::ApiResult;
use crate::extract::{Body, OptionalBody, Params};
use crate::segment;
use crate::state::AppState;
use crate::triage_rules_service as service;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::triage_rules::TriageRuleStateExt;
use vectispire_domain::triage_rules::{
    self as rules, EndTriageRuleRequest, ProposeTriageRuleRequest, TriageRuleMatches,
    TriageRuleState, TriageRuleView,
};

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct ListParams {
    /// One state — `pending_approval`, `active`, `retired`, `revoked`, `lapsed`, `refused` — or every one.
    state: Option<String>,
}

// ------------------------------------------------------------------ reads

/// `GET /api/v1/triage-rules?state=`: the rules whose scope the caller sees — a repository it sees, or a
/// project the solutions tree shows it — newest first, in one state or all of them (400 for another value).
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Params(params): Params<ListParams>,
) -> ApiResult<Json<Vec<TriageRuleView>>> {
    let wanted = TriageRuleState::filter(params.state.as_deref())?;
    Ok(Json(service::list(&state, &allowance, wanted).await?))
}

/// `GET /api/v1/triage-rules/{id}`: one rule — 404 for an absent one and one whose scope is hidden alike.
pub(in crate::routes) async fn get_one(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<TriageRuleView>> {
    Ok(Json(service::get_one(&state, &allowance, &raw).await?))
}

/// `GET /api/v1/triage-rules/{id}/matches`: the open issues under review the rule would have matched, within
/// what the caller sees, at most 500 by id (`truncated` says there are more). A list to read: the rule never
/// applies to an issue that already exists, and settling these is a person's bulk triage,
/// `POST /api/v1/issues/triage`.
pub(in crate::routes) async fn matches(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<TriageRuleMatches>> {
    Ok(Json(service::matches(&state, &allowance, &raw).await?))
}

// ------------------------------------------------------------------ gestures

/// `POST /api/v1/triage-rules`: proposes a rule, which waits for a second person whoever proposed it.
/// 400 for anything the rule may not say; 404 for a scope that does not exist or that the caller does not
/// see whole.
pub(in crate::routes) async fn propose(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Body(request): Body<ProposeTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let actor = Actor::from(&caller);
    Ok(Json(
        service::propose(&state, &actor, &allowance, &request).await?,
    ))
}

/// `POST /api/v1/triage-rules/{id}/approve`: grants a waiting rule as proposed — active from now on. Takes a
/// role that approves triage (403 otherwise); never the proposer (400); under four-eyes — and for a secret
/// rule whatever the setting — never an account the proposer administered within the independence window
/// (409, `approver-not-independent`); for a secret rule, never one that administered the proposer either; and,
/// where `four_eyes_champion_approves` keeps the security champions to developers' requests, never a champion
/// for a rule somebody else than a developer proposed (409, `approver-out-of-scope`).
pub(in crate::routes) async fn approve(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<TriageRuleView>> {
    let actor = Actor::from(&caller);
    Ok(Json(
        service::approve(&state, &actor, &allowance, &raw).await?,
    ))
}

/// `POST /api/v1/triage-rules/{id}/refuse`: turns a waiting rule down — by an approver, or by its proposer
/// withdrawing it (403 for anybody else). It never applied to anything.
pub(in crate::routes) async fn refuse(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<EndTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let why = rules::bounded_reason(body.and_then(|b| b.reason).as_deref())?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::refuse(&state, &actor, &allowance, &raw, why.as_deref()).await?,
    ))
}

/// `POST /api/v1/triage-rules/{id}/retire`: stops an active rule — it settles nothing new, and the issues it
/// settled keep their decision until their own review date, the rule's, which each took.
pub(in crate::routes) async fn retire(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<EndTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let why = rules::bounded_reason(body.and_then(|b| b.reason).as_deref())?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::retire(&state, &actor, &allowance, &raw, why.as_deref()).await?,
    ))
}

/// `POST /api/v1/triage-rules/{id}/revoke`: withdraws an active or retired rule — it settles nothing new, and
/// every issue still carrying its decision goes back under review now, each with a `review` entry naming the
/// rule. 409 `issue-changed-meanwhile` when a scan or a person wrote one of them meanwhile: nothing is revoked.
pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<Writer>,
    Path(raw): Path<segment::Id>,
    OptionalBody(body): OptionalBody<EndTriageRuleRequest>,
) -> ApiResult<Json<TriageRuleView>> {
    let why = rules::bounded_reason(body.and_then(|b| b.reason).as_deref())?;
    let actor = Actor::from(&caller);
    Ok(Json(
        service::revoke(&state, &actor, &allowance, &raw, why.as_deref()).await?,
    ))
}
