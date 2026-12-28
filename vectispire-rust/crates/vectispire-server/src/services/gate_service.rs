//! The CI gate's verdict and the gate's policies — what `routes::gate` calls (Java's `GateController`,
//! `GatePolicyService`). The register of verdicts the screens read is `gate_register_service`'s.
//!
//! **A verdict is recorded, not only answered**: it joins the register the evidence bundle reads.
//! The only function here that evaluates is the one that records, so no route consults the gate
//! without its answer being kept.

use crate::auth::Actor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::api::{GatePolicyView, GateResponse, PoliciesResponse, PolicyRequest};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::gate::GatePolicyViewGateExt;
use vectispire_domain::gate::{
    self, GatePolicy, Observation, PolicyScope, PolicyVersion, ResolveFor, VerdictQuery,
};
use vectispire_domain::issue::Severity;
use vectispire_domain::rule_set;
use vectispire_domain::target::ScanTarget;
use vectispire_storage::gate::{self as store, VerdictRecord};
use vectispire_storage::rule_sets;
use vectispire_storage::visibility::Allowance;

/// A policy outliving its target.
const DELETED: &str = "deleted target";

/// A pipeline's question answered, and the answer recorded.
pub(crate) async fn evaluate(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    query: VerdictQuery,
) -> ApiResult<GateResponse> {
    let VerdictQuery { target, requested } = query;
    // A verdict summarises a target's backlog: answering one for a target the caller may not see
    // hands over most of what the backlog would have said.
    allowance.visibility.require(target)?;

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
    let decided_by = actor.recorded_as.as_str();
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
        decided_by: Some(decided_by),
        ip_address: Some(&actor.client.address),
    };
    // A failure to record does not withhold the answer a pipeline is waiting on; it is logged at
    // error level, as Java does.
    // A refusal is a security event: the SIEM is told with the verdict, in its transaction.
    let refusal = (!verdict.passed).then(|| {
        vectispire_domain::siem::gate_refused(
            verdict.violations.len(),
            resolved.source,
            Some(decided_by),
            Some(&actor.client.address),
            target,
            record.decided_at,
        )
    });
    if let Err(error) = store::record_verdict(db, &record, refusal.as_ref()).await {
        tracing::error!(%error, %target, "gate verdict could not be recorded");
    }
    Ok(GateResponse::new(&verdict, &resolved))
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

/// The active versions by kind then target name, and the built-in one.
pub(crate) async fn policies(state: &AppState) -> ApiResult<PoliciesResponse> {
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
    Ok(PoliciesResponse {
        policies,
        built_in: GatePolicyView::built_in(),
    })
}

/// A policy stored for `scope` as a new version, audited: the rules judged, then the note's length, then the
/// target's existence — 404 for a target nobody filed.
pub(crate) async fn store_policy(
    state: &AppState,
    actor: &Actor,
    scope: PolicyScope,
    body: &PolicyRequest,
) -> ApiResult<GatePolicyView> {
    let policy = GatePolicy::try_from(body)?;
    gate::bounded_note(body.note.as_deref())?;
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
        &actor.username,
        state.clock.now(),
    )
    .await?;
    let what = match scope {
        PolicyScope::Global => "the global policy".to_owned(),
        PolicyScope::Target(_) => format!("{} {}", scope.kind(), scope.id()),
    };
    state
        .audit(actor.record(
            AuditOperation::GatePolicyUpdated,
            format!("{}:{}", scope.kind(), scope.id()),
            format!(
                "Gate policy for {what} set to version {}: {}.",
                stored.stored.version,
                policy.summary()
            ),
        ))
        .await;
    view_of(state, &stored).await
}

/// A target's policy removed, audited: the target inherits again. 404 when none was stored.
pub(crate) async fn clear(state: &AppState, actor: &Actor, scope: PolicyScope) -> ApiResult<()> {
    if !store::clear(&state.db, scope).await? {
        return Err(ApiError::not_found(format!(
            "No policy stored for {} {}.",
            scope.kind(),
            scope.id()
        )));
    }
    let resource = format!("{}:{}", scope.kind(), scope.id());
    state
        .audit(actor.record(
            AuditOperation::GatePolicyUpdated,
            resource,
            "Gate policy removed; the target inherits again.",
        ))
        .await;
    Ok(())
}
