//! `/api/v1/gate` and `/api/v1/gate/policies` — Java's `GateController` and `GatePoliciesController`.
//!
//! **A verdict is recorded, not only answered**: it joins the register the evidence bundle reads.
//! The only function here that evaluates is the one that records, so no route consults the gate
//! without its answer being kept.

use crate::auth::{Caller, GovernanceReader, SecurityLead, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::Body;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use std::collections::BTreeMap;
use vectispire_domain::api::{
    AppliedPolicy, GatePolicyView, GateRequest, GateResponse, PoliciesResponse, PolicyRequest,
    ViolationView,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::gate::{
    self, GatePolicy, Observation, PolicyFlag, PolicyScope as Resolution, PolicySource,
    RequestedPolicy, SeverityRequest,
};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget, TargetKind};
use vectispire_domain::text::{java_instant, java_strip};
use vectispire_storage::gate::{self as store, PolicyScope, StoredVersion, VerdictRecord};

const TARGET_NOT_FOUND: &str = "Target not found.";
/// `BoundedText.TEXT_MAX`, in UTF-16 units as Java counts them.
const NOTE_MAX: usize = 16_000;
/// `TargetNaming.DELETED`: a policy outliving its target.
const DELETED: &str = "deleted target";

/// Exactly one of the two ids — Java's `GateService.verdictTarget`.
fn verdict_target(repository: Option<i64>, container: Option<i64>) -> ApiResult<ScanTarget> {
    match (repository, container) {
        (Some(id), None) => Ok(ScanTarget::Repository(RepositoryId(id))),
        (None, Some(id)) => Ok(ScanTarget::Container(ContainerId(id))),
        _ => Err(ApiError::bad_request(
            "Give exactly one of \"repository_id\" or \"container_id\".",
        )),
    }
}

fn severity_request(value: &str) -> ApiResult<SeverityRequest> {
    SeverityRequest::parse(value).map_err(|e| ApiError::bad_request(e.to_string()))
}

fn requested(body: &GateRequest) -> ApiResult<RequestedPolicy> {
    let mut requested = RequestedPolicy::default();
    if let Some(severity) = &body.fail_on_severity {
        requested.fail_on_severity = severity_request(severity)?;
    }
    for (flag, value) in [
        (PolicyFlag::FailOnKev, body.fail_on_kev),
        (PolicyFlag::FixableOnly, body.fixable_only),
        (PolicyFlag::IncludeTriaged, body.include_triaged),
        (PolicyFlag::IncludeAiReview, body.include_ai_review),
        // The verdict's body does not carry `fail_on_uncovered_languages`: a pipeline asks for the
        // stored rule.
        (PolicyFlag::IncludePlugins, body.include_plugins),
    ] {
        if let Some(value) = value {
            requested.flags.insert(flag, value);
        }
    }
    Ok(requested)
}

const fn source_name(source: PolicySource) -> &'static str {
    match source {
        PolicySource::BuiltIn => "built-in",
        PolicySource::Target => "target",
        PolicySource::Global => "global",
    }
}

/// `POST /api/v1/gate`. A write account: the auditor, who changes nothing, and the governor, who
/// acts under no rule, write no verdict.
pub async fn evaluate(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Body(body): Body<GateRequest>,
) -> ApiResult<Json<GateResponse>> {
    let target = verdict_target(body.repository_id, body.container_id)?;
    // A verdict summarises a target's backlog: answering one for a target the caller may not see
    // hands over most of what the backlog would have said.
    caller
        .allowance(&state)
        .await?
        .visibility
        .require(target)
        .map_err(|_| ApiError::not_found(TARGET_NOT_FOUND))?;
    let requested = requested(&body)?;

    let db = &state.db;
    let stored = store::active_policies(db).await?;
    let for_target = stored
        .iter()
        .find(|v| v.scope == PolicyScope::Target(target))
        .map(|v| v.stored);
    let global = stored
        .iter()
        .find(|v| v.scope == PolicyScope::Global)
        .map(|v| v.stored);
    let resolved = gate::resolve(for_target, global, &requested, Resolution::Target);

    if resolved.policy.fail_on_uncovered_languages {
        // **Fail closed.** The rule asks which ecosystems no installed rule reads, and the rules
        // module that answers it is not ported. Evaluating with "nothing uncovered" would pass a
        // target the policy says to fail.
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemCode::Unavailable,
            "The applicable gate policy fails on uncovered languages, which this control plane cannot measure yet.",
        ));
    }

    let issues = store::open_issues(db, target).await?;
    let examination = Observation::of(store::latest_finished_scan(db, target).await?);
    let verdict = gate::evaluate(&issues, &resolved.policy, &[], Some(examination));

    let count = |severity| {
        verdict
            .counts_by_severity
            .get(&severity)
            .copied()
            .map_or(0, |c| i64::try_from(c).unwrap_or(i64::MAX))
    };
    use vectispire_domain::issue::Severity;
    let record = VerdictRecord {
        target,
        passed: verdict.passed,
        evaluated: i32::try_from(verdict.evaluated).unwrap_or(i32::MAX),
        violations: i32::try_from(verdict.violations.len()).unwrap_or(i32::MAX),
        counts: [
            count(Severity::Critical),
            count(Severity::High),
            count(Severity::Medium),
            count(Severity::Low),
        ],
        fail_on_severity: resolved.policy.fail_on_severity.map(Severity::wire_name),
        policy_source: resolved.source.wire_name(),
        policy_version: resolved.version.map(i64::from),
        relaxations_ignored: !resolved.ignored_relaxations.is_empty(),
        decided_at: state.clock.now(),
        decided_by: Some(&caller.account.username),
        ip_address: Some(&caller.client.address),
    };
    // Recorded, and a failure to record does not withhold the answer a pipeline is waiting on —
    // as in Java, which logs it at error level.
    if let Err(error) = store::record_verdict(db, &record).await {
        tracing::error!(%error, target = %target, "gate verdict could not be recorded");
    }

    let policy = &resolved.policy;
    Ok(Json(GateResponse {
        passed: verdict.passed,
        evaluated: verdict.evaluated as u64,
        counts_by_severity: verdict
            .counts_by_severity
            .iter()
            .map(|(s, c)| (s.wire_name().to_owned(), *c))
            .collect::<BTreeMap<_, _>>(),
        violations: verdict
            .violations
            .iter()
            .map(|v| ViolationView {
                rule: v.rule.wire_name().to_lowercase(),
                issue_id: v.issue_id,
                identifier: v.identifier.clone(),
                severity: v.severity.map(|s| s.wire_name().to_owned()),
                package_name: v.package_name.clone(),
                fix_versions: v.fix_versions.clone(),
                reason: v.reason.clone(),
            })
            .collect(),
        policy: AppliedPolicy {
            fail_on_severity: policy.fail_on_severity.map(|s| s.wire_name().to_owned()),
            fail_on_kev: policy.fail_on_kev,
            fixable_only: policy.fixable_only,
            include_triaged: policy.include_triaged,
            include_ai_review: policy.include_ai_review,
            include_plugins: policy.include_plugins,
            fail_on_uncovered_languages: policy.fail_on_uncovered_languages,
            source: source_name(resolved.source).to_owned(),
            version: resolved.version,
            description: resolved.describe_source(),
        },
        ignored_relaxations: resolved
            .ignored_relaxations
            .iter()
            .map(|r| (*r).to_owned())
            .collect(),
    }))
}

fn view(
    version: &StoredVersion,
    names: &std::collections::HashMap<ScanTarget, String>,
) -> GatePolicyView {
    let policy = &version.stored.policy;
    let (target_id, target_name) = match version.scope {
        PolicyScope::Global => (None, None),
        PolicyScope::Target(target) => (
            Some(target.id()),
            Some(
                names
                    .get(&target)
                    .cloned()
                    .unwrap_or_else(|| DELETED.to_owned()),
            ),
        ),
    };
    GatePolicyView {
        kind: version.scope.kind().to_owned(),
        target_id,
        target_name,
        version: version.stored.version,
        fail_on_severity: policy.fail_on_severity.map(|s| s.wire_name().to_owned()),
        fail_on_kev: policy.fail_on_kev,
        fixable_only: policy.fixable_only,
        include_triaged: policy.include_triaged,
        include_ai_review: policy.include_ai_review,
        fail_on_uncovered_languages: policy.fail_on_uncovered_languages,
        include_plugins: policy.include_plugins,
        note: version.note.clone(),
        created_by: version.created_by.clone(),
        created_at: Some(java_instant(version.created_at)),
    }
}

fn built_in() -> GatePolicyView {
    let policy = GatePolicy::BUILT_IN;
    GatePolicyView {
        kind: "built_in".to_owned(),
        target_id: None,
        target_name: None,
        version: 0,
        fail_on_severity: policy.fail_on_severity.map(|s| s.wire_name().to_owned()),
        fail_on_kev: policy.fail_on_kev,
        fixable_only: policy.fixable_only,
        include_triaged: policy.include_triaged,
        include_ai_review: policy.include_ai_review,
        fail_on_uncovered_languages: policy.fail_on_uncovered_languages,
        include_plugins: policy.include_plugins,
        note: None,
        created_by: None,
        created_at: None,
    }
}

/// `GET /api/v1/gate/policies`: the active versions by kind then target name, and the built-in one.
pub async fn policies(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<PoliciesResponse>> {
    let names = store::target_names(&state.db).await?;
    let mut views: Vec<GatePolicyView> = store::active_policies(&state.db)
        .await?
        .iter()
        .map(|v| view(v, &names))
        .collect();
    views.sort_by(|a, b| {
        a.kind.cmp(&b.kind).then_with(|| {
            a.target_name
                .as_deref()
                .unwrap_or("")
                .cmp(b.target_name.as_deref().unwrap_or(""))
        })
    });
    Ok(Json(PoliciesResponse {
        policies: views,
        built_in: built_in(),
    }))
}

/// `repository` or `container` with its id — Java's `PolicyScope.of(kind, id)`.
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

/// Java's `GatePolicyFields.asReplacement`: a stored policy states every rule.
fn replacement(body: &PolicyRequest) -> ApiResult<GatePolicy> {
    let severity = body
        .fail_on_severity
        .as_deref()
        .filter(|s| !java_strip(s).is_empty())
        .ok_or_else(|| ApiError::bad_request("\"fail_on_severity\" is required — a severity, or \"none\" to switch the rule off."))?;
    let required = |value: Option<bool>, field: &str| {
        value.ok_or_else(|| ApiError::bad_request(format!("\"{field}\" is required.")))
    };
    Ok(GatePolicy {
        fail_on_severity: match severity_request(severity)? {
            SeverityRequest::Threshold(severity) => Some(severity),
            SeverityRequest::Disabled | SeverityRequest::Unset => None,
        },
        fail_on_kev: required(body.fail_on_kev, "fail_on_kev")?,
        fixable_only: required(body.fixable_only, "fixable_only")?,
        include_triaged: required(body.include_triaged, "include_triaged")?,
        include_ai_review: required(body.include_ai_review, "include_ai_review")?,
        fail_on_uncovered_languages: body.fail_on_uncovered_languages.unwrap_or(false),
        include_plugins: body.include_plugins.unwrap_or(false),
    })
}

/// Java's `GatePolicyAdministrationService.describe`.
fn describe(policy: &GatePolicy) -> String {
    let mut parts = vec![format!(
        "fail on {}",
        policy
            .fail_on_severity
            .map_or("no severity", |s| s.wire_name())
    )];
    for (on, text) in [
        (policy.fail_on_kev, "fail on actively exploited"),
        (policy.fixable_only, "fixable only"),
        (policy.include_triaged, "triaged findings counted"),
        (policy.include_ai_review, "model review counted"),
        (
            policy.fail_on_uncovered_languages,
            "fail when no rule covers the target",
        ),
        (
            policy.include_plugins,
            "plugin and imported findings counted",
        ),
    ] {
        if on {
            parts.push(text.to_owned());
        }
    }
    parts.join(", ")
}

async fn store_policy(
    state: &AppState,
    caller: &Caller<SecurityLead>,
    scope: PolicyScope,
    body: &PolicyRequest,
) -> ApiResult<Json<GatePolicyView>> {
    let policy = replacement(body)?;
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
                describe(&policy)
            ),
        ))
        .await;
    let names = store::target_names(&state.db).await?;
    Ok(Json(view(&stored, &names)))
}

/// `PUT /api/v1/gate/policies/global`.
pub async fn store_global(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(body): Body<PolicyRequest>,
) -> ApiResult<Json<GatePolicyView>> {
    store_policy(&state, &caller, PolicyScope::Global, &body).await
}

/// `PUT /api/v1/gate/policies/{kind}/{id}`.
pub async fn store_for_target(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((kind, id)): Path<(String, String)>,
    Body(body): Body<PolicyRequest>,
) -> ApiResult<Json<GatePolicyView>> {
    let scope = target_scope(&kind, &id)?;
    store_policy(&state, &caller, scope, &body).await
}

/// `DELETE /api/v1/gate/policies/{kind}/{id}`: the target inherits again.
pub async fn clear(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((kind, id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let scope = target_scope(&kind, &id)?;
    if !store::clear(&state.db, scope).await? {
        return Err(ApiError::not_found(format!(
            "No policy stored for {kind} {}.",
            scope.id()
        )));
    }
    state
        .audit(caller.record(
            AuditOperation::GatePolicyUpdated,
            format!("{}:{}", scope.kind(), scope.id()),
            "Gate policy removed; the target inherits again.",
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
