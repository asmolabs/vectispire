//! `/api/v1/agent/*` — the agent protocol. **An external contract**: an agent of the previous
//! release keeps working against this, so every path, body, status and sentence is Java's.

use crate::agent_auth::AgentCaller;
use crate::dispatch;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params, RawBody};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use vectispire_crypto::attestation::{self, Report};
use vectispire_crypto::sealing;
use vectispire_domain::agent::{self, Executors, concurrency};
use vectispire_domain::api::{
    ExecutorsReport, FailureReportRequest, FailureReportResponse, HelloRequest, HelloResponse,
    SealingKeyRequest,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::failure::{self, FailureKind};
use vectispire_domain::ingest;
use vectispire_domain::instant::Duration;
use vectispire_domain::outbox::{Outgoing, agent_result_audit};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::queue::Abandoned;
use vectispire_domain::rules::{self, RuleSetResponse};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_domain::target::{ContainerId, RepositoryId, ScanTarget};
use vectispire_domain::text::java_trim;
use vectispire_storage::agents::{self, Announcement};
use vectispire_storage::audit::Record;
use vectispire_storage::queue;
use vectispire_storage::{results, settings, threat_intel};

/// A sign of life is written at most this often.
const SEEN_GRANULARITY: Duration = Duration::seconds(15);

fn conflict(detail: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, ProblemCode::Conflict, detail)
}

/// Java's `text`: trimmed, and empty is absent.
fn text(value: Option<&str>) -> Option<&str> {
    value.map(java_trim).filter(|v| !v.is_empty())
}

fn executors(listed: Option<Vec<Option<vectispire_domain::agent::Executor>>>) -> Option<Executors> {
    listed.map(|list| Executors(list.into_iter().flatten().collect()).bounded())
}

/// The scan id of a path, as Java's `@PathVariable long` reads it.
fn scan_id(raw: &str) -> ApiResult<i64> {
    raw.parse().map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid scan id: \"{}\".",
            raw.chars().take(32).collect::<String>()
        ))
    })
}

async fn heard_from(state: &AppState, caller: &AgentCaller) -> ApiResult<()> {
    let now = state.clock.now();
    let stale_before = now - SEEN_GRANULARITY;
    if caller
        .agent
        .last_seen_at
        .is_none_or(|seen| seen < stale_before)
    {
        agents::record_seen(&state.db, caller.agent.id, now, stale_before).await?;
    }
    Ok(())
}

/// `POST /api/v1/agent/hello`: the contract checked, the agent's description recorded.
pub async fn hello(
    State(state): State<AppState>,
    caller: AgentCaller,
    Body(body): Body<HelloRequest>,
) -> ApiResult<Json<HelloResponse>> {
    let announced = body.contract_version.as_deref().unwrap_or("");
    if !agent::is_compatible(announced) {
        // 409 and not 400: the request is well formed, the two sides disagree about the protocol,
        // and the fix is a deployment.
        let shown = if announced.is_empty() {
            "unknown"
        } else {
            announced
        };
        return Err(conflict(format!(
            "This agent speaks contract \"{shown}\" and Vectispire serves contract {}. {}",
            agent::served(),
            agent::remedy(announced)
        )));
    }
    let contract = java_trim(announced);
    // Clipped to the columns, never refused: a refusal would drop the heartbeat over a display field.
    let executors = executors(body.executors).map(|e| e.to_stored());
    let said = Announcement {
        hostname: text(body.hostname.as_deref()),
        platform: text(body.platform.as_deref()),
        version: text(body.version.as_deref()),
        scanner_engine: text(body.scanner_engine.as_deref()),
        capabilities: text(body.capabilities.as_deref()),
        contract_version: contract,
        executors: executors.as_deref(),
    };
    agents::record_heartbeat(&state.db, caller.agent.id, state.clock.now(), &said).await?;
    let agent = caller.agent;
    Ok(Json(HelloResponse {
        id: agent.id.0,
        name: agent.name,
        contract_version: contract.to_owned(),
        max_concurrent: concurrency::effective(agent.max_concurrent),
        credentials_mode: agent.credentials_mode,
    }))
}

/// `POST /api/v1/agent/sealing-key`: the key credentials are sealed for, believed only when the
/// agent's pinned key signed it. Each refusal has its own status because each has its own fix: 412 —
/// nothing pinned, an administrator's to do; 403 — the signature does not verify, the agent's
/// configuration; 409 — older than the key held, a clock put back. The last two are audited, since
/// they may be somebody trying. An older control plane answers 404 here, which the agent reads as
/// "not supported".
pub async fn announce_sealing_key(
    State(state): State<AppState>,
    caller: AgentCaller,
    Body(body): Body<SealingKeyRequest>,
) -> ApiResult<StatusCode> {
    let agent = &caller.agent;
    let key = text(body.public_key.as_deref());
    let (Some(key), Some(generation)) = (
        key.filter(|k| sealing::is_usable_public_key(k)),
        body.generation.filter(|g| *g > 0),
    ) else {
        return Err(ApiError::bad_request(
            "A sealing key announcement needs an X25519 public key, a positive generation and a signature.",
        ));
    };
    let Some(pinned) = &agent.signing_public_key else {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            ProblemCode::PreconditionFailed,
            format!(
                "No signing key is pinned for agent \"{}\", so its sealing key cannot be verified and no credential will be \
                 delegated to it. Pin one from the agents administration screen and configure its private half as \
                 vectispire.agent.signing-key.",
                agent.name
            ),
        ));
    };
    let record = |description: String| {
        Record::new(
            AuditOperation::AgentSealingKeyRefused,
            agent.id.to_string(),
            description,
        )
        .by(agent.name.clone())
        .from_client(
            Some(caller.client.address.clone()),
            caller.client.user_agent.clone(),
        )
    };
    let signature = body.signature.as_deref();
    if !sealing::verify_announcement(pinned, agent.id, generation, key, signature) {
        // Named, and still refused: an agent not yet updated is not somebody forging an announcement.
        let cause = if sealing::signed_by_a_previous_agent(
            pinned, agent.id, generation, key, signature,
        ) {
            "it was signed by an agent older than this control plane, which opens envelopes bound to nothing. Update the agent."
        } else {
            "its signature does not verify against the pinned signing key."
        };
        state
            .audit(record(format!(
                "Sealing key refused for agent \"{}\": {cause} No credential is sealed for it.",
                agent.name
            )))
            .await;
        return Err(ApiError::forbidden(format!(
            "The sealing key's signature does not verify against the signing key pinned for \"{}\". No credential will be sealed for it.",
            agent.name
        )));
    }
    if !agents::accept_sealing_key(&state.db, agent.id, key, generation).await? {
        state
            .audit(record(format!(
                "Sealing key refused for agent \"{}\": generation {generation} is not newer than the key already accepted. \
                 No credential is sealed for it.",
                agent.name
            )))
            .await;
        return Err(conflict(format!(
            "This sealing key is older than the one already accepted for \"{}\". Check the agent's clock, or have an \
             administrator reset its sealing key.",
            agent.name
        )));
    }
    if agent.sealing_public_key.as_deref() != Some(key) {
        let accepted = Record::new(
            AuditOperation::AgentSealingKeyAccepted,
            agent.id.to_string(),
            format!(
                "Sealing key accepted for agent \"{}\", signed with its pinned key (generation {generation}). Credentials \
                 delegated to it are sealed for this key.",
                agent.name
            ),
        )
        .by(agent.name.clone())
        .from_client(Some(caller.client.address.clone()), caller.client.user_agent.clone());
        state.audit(accepted).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/agent/rules/{hash}`: the rules a task named, by content — never "the active set", which
/// may have changed since the task was built. 404 rather than an empty set: the agent must fail its
/// SAST step, not scan with the bundled rules alone and hand back a shorter list that reads as
/// "analyzed, these issues are gone".
pub async fn rule_set(
    State(state): State<AppState>,
    _caller: AgentCaller,
    Path(hash): Path<String>,
) -> ApiResult<Json<RuleSetResponse>> {
    let Some(stored) = vectispire_storage::tasks::rules_by_hash(&state.db, &hash).await? else {
        return Err(ApiError::not_found(format!(
            "No rule set with hash {hash}."
        )));
    };
    let files = rules::read_files(&stored.files).ok_or_else(|| {
        ApiError::bad_request(format!(
            "The stored rules of set {} cannot be read back.",
            stored.id
        ))
    })?;
    Ok(Json(RuleSetResponse {
        content_hash: stored.content_hash,
        files,
    }))
}

/// `PUT /api/v1/agent/executors`: what the agent can run now — the next claim follows it.
pub async fn report_executors(
    State(state): State<AppState>,
    caller: AgentCaller,
    Body(body): Body<ExecutorsReport>,
) -> ApiResult<StatusCode> {
    let executors = executors(body.executors)
        .ok_or_else(|| ApiError::bad_request("An executors report needs an \"executors\" list."))?;
    agents::record_executors(
        &state.db,
        caller.agent.id,
        &executors.to_stored(),
        state.clock.now(),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/agent/jobs/{scanId}/heartbeat`: the lease renewed, or 409 — the agent must give up
/// rather than hand back a result that would overwrite its successor's.
pub async fn heartbeat(
    State(state): State<AppState>,
    caller: AgentCaller,
    Path(raw): Path<String>,
) -> ApiResult<StatusCode> {
    let scan = scan_id(&raw)?;
    heard_from(&state, &caller).await?;
    let until = state.clock.now() + state.queue.lease;
    if !queue::renew_lease(&state.db, scan, &caller.worker(), until).await? {
        return Err(conflict(
            "This scan is no longer yours: its lease was taken over.",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// An agent's result carries the SBOM, and a large image's runs to tens of megabytes: Java's ceiling,
/// in the domain because the agent holds itself to it before sending.
pub const AGENT_RESULT_LIMIT: usize = vectispire_domain::scan_artifacts::MAX_RESULT_BYTES;

/// `POST /api/v1/agent/jobs/{scanId}/result`: what the scan found, folded into the target's backlog.
/// **The body arrives as bytes, and that is what the signature covers**: parsing first and verifying
/// a re-serialization would verify what this side chose to write. An agent whose key is pinned must
/// sign it — present-and-empty artifacts resolve a target's whole backlog of that type.
pub async fn submit_result(
    State(state): State<AppState>,
    caller: AgentCaller,
    Path(raw): Path<String>,
    headers: HeaderMap,
    RawBody(body): RawBody<AGENT_RESULT_LIMIT>,
) -> ApiResult<Json<serde_json::Value>> {
    let scan = scan_id(&raw)?;
    let agent = &caller.agent;
    let record = |operation, description: String| {
        Record::new(operation, scan.to_string(), description)
            .by(agent.name.clone())
            .from_client(
                Some(caller.client.address.clone()),
                caller.client.user_agent.clone(),
            )
    };

    let signature = headers
        .get(attestation::HEADER)
        .and_then(|v| v.to_str().ok());
    if let Some(pinned) = &agent.signing_public_key
        && !attestation::verify(Report::Result, pinned, scan, &body, signature)
    {
        let how = if signature.is_none_or(|s| s.trim().is_empty()) {
            "Result submitted with no attestation"
        } else {
            "Result submitted with an attestation that does not verify"
        };
        state
            .audit(record(
                AuditOperation::AgentResultRefused,
                format!(
                    "{how} by agent \"{}\", whose signing key is pinned.",
                    agent.name
                ),
            ))
            .await;
        // 403 rather than 401: the key was accepted, and authenticating again changes nothing.
        return Err(ApiError::forbidden(format!(
            "This agent's results must be signed: the {} header is absent or does not verify against the key pinned for \"{}\".",
            attestation::HEADER,
            agent.name
        )));
    }

    let artifacts = ScanArtifacts::read(&body).map_err(|unreadable| {
        tracing::info!(scan, agent = %agent.name, reason = %unreadable.reason(), "an unreadable result");
        // 400 and not 500: the agent sent something, and what it sent is the problem.
        ApiError::bad_request(unreadable.to_string())
    })?;
    let no_longer_yours = || conflict("This scan is no longer yours: its results were discarded.");
    let target = match queue::scan_target(&state.db, scan).await? {
        Some(queue::ScanTarget {
            repo_id: Some(id), ..
        }) => ScanTarget::Repository(RepositoryId(id)),
        Some(queue::ScanTarget {
            container_id: Some(id),
            ..
        }) => ScanTarget::Container(ContainerId(id)),
        _ => return Err(no_longer_yours()),
    };

    // Looked up before the transaction opens, never inside it: a write must not hold the scan's row
    // for as long as a read of the feeds takes. And before the write, not after: findings written
    // without their exploited-in-the-wild flag are a green verdict on an actively exploited flaw.
    let identifiers = ingest::vulnerability_identifiers(&artifacts);
    let enrichment = if identifiers.is_empty()
        || settings::get(&state.db, "enrichment_enabled")
            .await?
            .is_some_and(|v| v != "true")
    {
        None
    } else {
        let found = threat_intel::enrichment(&state.db, &identifiers).await?;
        Some(ingest::Enrichment {
            epss_scores: found.epss_scores,
            exploited: found.exploited,
        })
    };
    // End of life asks a public catalogue and licences read the SBOM: both before the transaction,
    // and each declared examined only when Java declares it — a failed lookup is not "nothing found".
    let prepared = crate::prepare::prepare(&state, &state.end_of_life, &artifacts).await?;
    let observed = ingest::observe_with(
        scan,
        target,
        &artifacts,
        enrichment.as_ref(),
        prepared.extra(),
    );

    // The audit entry is queued in the result's transaction (decision 0033) and appended by the relay:
    // written after the commit, a stop in between lost it, and a re-sent result is answered "no longer
    // yours", so nothing ever wrote it again. The moment of acceptance is in the description, since the
    // entry is dated when the relay writes it.
    let now = state.clock.now();
    let attested = if agent.signing_public_key.is_some() {
        ", attestation verified."
    } else {
        " (not attested)."
    };
    let queued = agent_result_audit::Queued {
        scan_id: scan,
        description: format!(
            "Result accepted from agent \"{}\" at {now}{attested}",
            agent.name
        ),
        agent_name: agent.name.clone(),
        ip_address: Some(caller.client.address.clone()),
        user_agent: caller.client.user_agent.clone(),
    };
    let audit = Outgoing::new(agent_result_audit::TYPE, &queued)
        .map_err(|error| ApiError::internal(&error))?;
    let submission = results::Submission {
        scan_id: scan,
        worker: &caller.worker(),
        artifacts: &artifacts,
        observed: &observed,
        alongside: &[audit],
        lease_until: now + state.queue.lease,
        mail_relay: state.mail_relay(),
    };
    let recorded = results::record(&state.db, &submission, now)
        .await
        .map_err(|error| ApiError::internal(&error))?;
    match recorded {
        results::Recorded::NoLongerYours => Err(no_longer_yours()),
        results::Recorded::Accepted { .. } => Ok(Json(serde_json::json!({"accepted": true}))),
    }
}

/// `POST /api/v1/agent/jobs/{scanId}/failure`: the agent could not run the attempt. Signed when the
/// agent's key is pinned; the scan goes back in the queue or fails, and the report is audited.
pub async fn report_failure(
    State(state): State<AppState>,
    caller: AgentCaller,
    Path(raw): Path<String>,
    headers: HeaderMap,
    RawBody(body): RawBody<{ super::DEFAULT_BODY_LIMIT }>,
) -> ApiResult<Json<FailureReportResponse>> {
    let scan = scan_id(&raw)?;
    let agent = &caller.agent;
    let record = |operation, description: String| {
        Record::new(operation, scan.to_string(), description)
            .by(agent.name.clone())
            .from_client(
                Some(caller.client.address.clone()),
                caller.client.user_agent.clone(),
            )
    };

    let signature = headers
        .get(attestation::HEADER)
        .and_then(|v| v.to_str().ok());
    if let Some(pinned) = &agent.signing_public_key
        && !attestation::verify(Report::Failure, pinned, scan, &body, signature)
    {
        let how = if signature.is_none_or(|s| s.trim().is_empty()) {
            "Failure report submitted with no attestation"
        } else {
            "Failure report submitted with an attestation that does not verify"
        };
        state
            .audit(record(
                AuditOperation::AgentResultRefused,
                format!("{how} by agent \"{}\", whose signing key is pinned. The scan was left as it was.", agent.name),
            ))
            .await;
        return Err(ApiError::forbidden(format!(
            "This agent's reports must be signed: the {} header is absent or does not verify against the key pinned for \"{}\".",
            attestation::HEADER,
            agent.name
        )));
    }

    let report: FailureReportRequest = serde_json::from_slice(&body).unwrap_or_default();
    let Some(attempt) = report.attempt.filter(|a| *a >= 1) else {
        return Err(ApiError::bad_request(
            "A failure report needs a JSON body naming the attempt, from 1.",
        ));
    };
    // A sign of life: the agent is up, it simply could not run this one.
    heard_from(&state, &caller).await?;
    let reason = failure::scrub(report.reason.as_deref().unwrap_or(""), &[]);
    let kind = FailureKind::reported(report.kind.as_deref());
    let not_yours = || {
        conflict(
            "This scan is not yours at that attempt: the report was already applied, or the lease was taken over.",
        )
    };

    let worker = caller.worker();
    if queue::held_attempt(&state.db, scan, &worker).await? != Some(attempt) {
        return Err(not_yours());
    }
    let now = state.clock.now();
    let done = Abandoned {
        next: state.queue.after_failure(attempt, kind, now),
        attempt,
        max_attempts: state.queue.max_attempts,
    };
    let to = if done.retried() {
        ScanStatus::Pending
    } else {
        ScanStatus::Failed
    };
    let place = format!("on agent \"{}\"", agent.name);
    let error = done.sentence(
        &place,
        if reason.is_empty() {
            "the agent gave no reason."
        } else {
            &reason
        },
    );
    if !queue::release_attempt(
        &state.db,
        scan,
        &worker,
        attempt,
        to,
        &error,
        done.not_before(),
    )
    .await?
    {
        return Err(not_yours());
    }

    let attested = if agent.signing_public_key.is_some() {
        ", attestation verified"
    } else {
        " (not attested)"
    };
    let next = match done.not_before() {
        Some(at) => format!(
            "; back in the queue, not before {}.",
            at.truncated_to_seconds()
        ),
        None => "; the scan failed.".to_owned(),
    };
    state
        .audit(record(
            AuditOperation::AgentScanFailed,
            format!(
                "Agent \"{}\" reported it could not run attempt {} of {} of the scan, a {} failure{attested}{next}",
                agent.name, done.attempt, done.max_attempts, kind
            ),
        ))
        .await;
    Ok(Json(FailureReportResponse {
        retried: done.retried(),
        attempt: done.attempt,
        max_attempts: done.max_attempts,
        permanent: done.permanent(),
        retry_at: done.not_before(),
    }))
}

/// Every answer of a poll names the limit the claim was held to, the 204 above all: an agent that
/// polls only when it has room learns a lowered limit from the answer that hands it nothing.
const MAX_CONCURRENT_HEADER: &str = "x-vectispire-max-concurrent";
/// Unbounded waiting would hold a connection for ever, proxies included.
const MAX_WAIT_SECONDS: i32 = 30;
/// The queue is asked again at this rate: faster costs queries, slower makes work wait.
const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Debug, serde::Deserialize)]
pub struct PollQuery {
    #[serde(default)]
    wait: i32,
}

/// `GET /api/v1/agent/jobs?wait=…`: a task (200), or 204 once the wait — at most thirty seconds —
/// ran out. The wait costs a timer, not a thread; an agent that hangs up stops it.
pub async fn claim_job(
    State(state): State<AppState>,
    caller: AgentCaller,
    Params(query): Params<PollQuery>,
) -> ApiResult<Response> {
    let limit = HeaderValue::from(concurrency::effective(caller.agent.max_concurrent));
    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_secs(
            query.wait.clamp(0, MAX_WAIT_SECONDS).unsigned_abs().into(),
        );
    // Once per poll: the re-checks are this same request, and an agent that polls is alive whether
    // or not the queue has anything for it.
    heard_from(&state, &caller).await?;
    loop {
        if let Some(claimed) = dispatch::claim(&state, &caller).await? {
            let mut response = Json(&claimed.task).into_response();
            response.headers_mut().insert(MAX_CONCURRENT_HEADER, limit);
            claimed.delivered();
            return Ok(response);
        }
        // As Java's scheduler does: re-checked every interval, answered at the first check past
        // the deadline — so a wait of one second is about a second, never an instant answer.
        if tokio::time::Instant::now() >= deadline {
            let mut response = StatusCode::NO_CONTENT.into_response();
            response.headers_mut().insert(MAX_CONCURRENT_HEADER, limit);
            return Ok(response);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}
