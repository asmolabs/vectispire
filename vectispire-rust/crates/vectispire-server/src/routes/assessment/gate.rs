//! `/api/v1/gate` (a CI contract, kept as Java answers it) and `/api/v1/gate/policies` (the
//! policies screen's).
//!
//! **A verdict is recorded, not only answered**: it joins the register the evidence bundle reads.
//! The only function here that evaluates is the one that records, so no route consults the gate
//! without its answer being kept.

use crate::auth::{Caller, GovernanceReader, ScanScope, SecurityLead, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::api::{
    GatePolicyView, GateRequest, GateResponse, PoliciesResponse, PolicyRequest,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::gate::GatePolicyViewGateExt;
use vectispire_domain::gate::{
    self, GatePolicy, Observation, PolicyScope, PolicyVersion, ResolveFor, VerdictQuery,
};
use vectispire_domain::issue::Severity;
use vectispire_domain::rule_set;
use vectispire_domain::target::{ScanTarget, TargetKind};
use vectispire_storage::gate::{self as store, VerdictRecord};
use vectispire_storage::rule_sets;

/// `BoundedText.TEXT_MAX`, in UTF-16 units as Java counts them.
const NOTE_MAX: usize = 16_000;
/// A policy outliving its target.
const DELETED: &str = "deleted target";

/// `POST /api/v1/gate`. A write account: the auditor, who changes nothing, and the governor, who
/// acts under no rule, write no verdict — nor does a pipeline's key acting for either. A key with the
/// `scan` scope is how a pipeline asks.
pub(in crate::routes) async fn evaluate(
    State(state): State<AppState>,
    caller: Caller<Writer, ScanScope>,
    Body(body): Body<GateRequest>,
) -> ApiResult<Json<GateResponse>> {
    let VerdictQuery { target, requested } = VerdictQuery::try_from(&body)?;
    // A verdict summarises a target's backlog: answering one for a target the caller may not see
    // hands over most of what the backlog would have said.
    caller.allowance(&state).await?.visibility.require(target)?;

    let db = &state.db;
    let stored = store::active_policies(db).await?;
    let stored_for = |scope| stored.iter().find(|v| v.scope == scope).map(|v| v.stored);
    let resolved = gate::resolve(
        stored_for(PolicyScope::Target(target)),
        stored_for(PolicyScope::Global),
        &requested,
        ResolveFor::Target,
    );

    let issues = store::open_issues(db, target).await?;
    let examination = Observation::of(store::latest_finished_scan(db, target).await?);
    // The coverage rule: the ecosystems of this target's inventory no installed rule reads. Asked only
    // when the policy applies it — the verdict reads it nowhere else.
    let uncovered = if resolved.policy.fail_on_uncovered_languages {
        let active = rule_sets::active_set(db).await?;
        rule_set::uncovered_ecosystems(
            &rule_set::installed(active.as_ref())?,
            &rule_sets::purl_types_of(db, target).await?,
        )
    } else {
        Vec::new()
    };
    let verdict = gate::evaluate(&issues, &resolved.policy, &uncovered, Some(examination));

    let count = |severity| {
        verdict
            .counts_by_severity
            .get(&severity)
            .map_or(0, |&c| i64::try_from(c).unwrap_or(i64::MAX))
    };
    // A key's verdict is its account's, with the key named beside it, as in the audit log.
    let decided_by = caller.actor();
    let record = VerdictRecord {
        target,
        passed: verdict.passed,
        evaluated: i32::try_from(verdict.evaluated).unwrap_or(i32::MAX),
        violations: i32::try_from(verdict.violations.len()).unwrap_or(i32::MAX),
        counts: [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
        ]
        .map(count),
        fail_on_severity: resolved.policy.fail_on_severity.map(Severity::wire_name),
        policy_source: resolved.source.wire_name(),
        policy_version: resolved.version.map(i64::from),
        relaxations_ignored: !resolved.ignored_relaxations.is_empty(),
        decided_at: state.clock.now(),
        decided_by: Some(&decided_by),
        ip_address: Some(&caller.client.address),
    };
    // A failure to record does not withhold the answer a pipeline is waiting on; it is logged at
    // error level, as Java does.
    // A refusal is a security event: the SIEM is told with the verdict, in its transaction.
    let refusal = (!verdict.passed).then(|| {
        vectispire_domain::siem::gate_refused(
            verdict.violations.len(),
            resolved.source,
            Some(&decided_by),
            Some(&caller.client.address),
            target,
            record.decided_at,
        )
    });
    if let Err(error) = store::record_verdict(db, &record, refusal.as_ref()).await {
        tracing::error!(%error, %target, "gate verdict could not be recorded");
    }
    Ok(Json(GateResponse::new(&verdict, &resolved)))
}

async fn view_of(state: &AppState, version: &PolicyVersion) -> ApiResult<GatePolicyView> {
    let names = store::target_names(&state.db).await?;
    Ok(version.view(name_of(&names, version.scope)))
}

fn name_of(
    names: &std::collections::HashMap<ScanTarget, String>,
    scope: PolicyScope,
) -> Option<String> {
    match scope {
        PolicyScope::Global => None,
        PolicyScope::Target(target) => Some(
            names
                .get(&target)
                .cloned()
                .unwrap_or_else(|| DELETED.to_owned()),
        ),
    }
}

/// `GET /api/v1/gate/policies`: the active versions by kind then target name, and the built-in one.
pub(in crate::routes) async fn policies(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<PoliciesResponse>> {
    let names = store::target_names(&state.db).await?;
    let mut policies: Vec<GatePolicyView> = store::active_policies(&state.db)
        .await?
        .iter()
        .map(|v| v.view(name_of(&names, v.scope)))
        .collect();
    // By the kind's spelling, as Java sorted the text: `container`, `global`, `repository`.
    policies.sort_by(|a, b| {
        (a.kind.wire_name(), &a.target_name).cmp(&(b.kind.wire_name(), &b.target_name))
    });
    Ok(Json(PoliciesResponse {
        policies,
        built_in: GatePolicyView::built_in(),
    }))
}

/// `repository` or `container` with its id.
fn target_scope(kind: &str, id: &str) -> ApiResult<PolicyScope> {
    let id: i64 = id.parse().map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid id: \"{}\".",
            id.chars().take(64).collect::<String>()
        ))
    })?;
    let kind = TargetKind::from_wire(kind).ok_or_else(|| {
        ApiError::bad_request(format!(
            "Unknown target kind: \"{}\". Use repository or container.",
            kind.chars().take(64).collect::<String>()
        ))
    })?;
    Ok(PolicyScope::Target(ScanTarget::of(kind, id)))
}

async fn store_policy(
    state: &AppState,
    caller: &Caller<SecurityLead>,
    scope: PolicyScope,
    body: &PolicyRequest,
) -> ApiResult<Json<GatePolicyView>> {
    let policy = GatePolicy::try_from(body)?;
    if body
        .note
        .as_deref()
        .is_some_and(|n| n.encode_utf16().count() > NOTE_MAX)
    {
        return Err(ApiError::bad_request(format!(
            "The note is longer than {NOTE_MAX} characters."
        )));
    }
    if let PolicyScope::Target(target) = scope
        && !store::target_exists(&state.db, target).await?
    {
        return Err(ApiError::not_found(format!(
            "No {} with id {}.",
            scope.kind(),
            scope.id()
        )));
    }
    let stored = store::store(
        &state.db,
        scope,
        &policy,
        body.note.as_deref(),
        &caller.account.username,
        state.clock.now(),
    )
    .await?;
    let what = match scope {
        PolicyScope::Global => "the global policy".to_owned(),
        PolicyScope::Target(_) => format!("{} {}", scope.kind(), scope.id()),
    };
    state
        .audit(caller.record(
            AuditOperation::GatePolicyUpdated,
            format!("{}:{}", scope.kind(), scope.id()),
            format!(
                "Gate policy for {what} set to version {}: {}.",
                stored.stored.version,
                policy.summary()
            ),
        ))
        .await;
    Ok(Json(view_of(state, &stored).await?))
}

/// `PUT /api/v1/gate/policies/global`.
pub(in crate::routes) async fn store_global(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<PolicyRequest>,
) -> ApiResult<Json<GatePolicyView>> {
    store_policy(&state, &caller, PolicyScope::Global, &body).await
}

/// `PUT /api/v1/gate/policies/{kind}/{id}`.
pub(in crate::routes) async fn store_for_target(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Body(body): Body<PolicyRequest>,
) -> ApiResult<Json<GatePolicyView>> {
    store_policy(&state, &caller, target_scope(&kind, &id)?, &body).await
}

/// `DELETE /api/v1/gate/policies/{kind}/{id}`: the target inherits again.
pub(in crate::routes) async fn clear(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((kind, id)): Path<(String, segment::Id)>,
) -> ApiResult<StatusCode> {
    let scope = target_scope(&kind, &id)?;
    if !store::clear(&state.db, scope).await? {
        return Err(ApiError::not_found(format!(
            "No policy stored for {} {}.",
            scope.kind(),
            scope.id()
        )));
    }
    let resource = format!("{}:{}", scope.kind(), scope.id());
    state
        .audit(caller.record(
            AuditOperation::GatePolicyUpdated,
            resource,
            "Gate policy removed; the target inherits again.",
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
