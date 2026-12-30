//! `/api/v1/agent/*` — the agent protocol. **An external contract**: an agent of the previous
//! release keeps working against this, so every path, body, status and sentence is Java's.

use crate::agent_auth::AgentCaller;
use crate::dispatch;
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params, RawBody, SpooledBody};
use crate::segment;
use crate::services::agent_protocol_service::{self as protocol, Announcement, Record};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Extension, Path, State};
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
use vectispire_domain::outbox::{Outgoing, agent_result_audit};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::queue::Abandoned;
use vectispire_domain::rules::{self, RuleSetResponse};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_kernel::instant::Duration;
use vectispire_kernel::text::java_trim;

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
        protocol::record_seen(state, caller.agent.id, now, stale_before).await?;
    }
    Ok(())
}

/// `POST /api/v1/agent/hello`: the contract checked, the agent's description recorded.
pub(in crate::routes) async fn hello(
    State(state): State<AppState>,
    caller: AgentCaller,
    Body(body): Body<HelloRequest>,
) -> ApiResult<Json<HelloResponse>> {
    // 409 and not 400: the request is well formed, the two sides disagree about the protocol, and
    // the fix is a deployment — of the agent, or of this control plane first (`Refusal::remedy`).
    let contract = agent::served(body.contract_version.as_deref())
        .map_err(|refused| conflict(refused.at_hello()))?;
    // Recorded as the number it reads, not as sent: the claim reads it back through `agent::served`.
    let contract = contract.number().to_string();
    // Clipped to the columns, never refused: a refusal would drop the heartbeat over a display field.
    let executors = executors(body.executors).map(|e| e.to_stored());
    let said = Announcement {
        hostname: text(body.hostname.as_deref()),
        platform: text(body.platform.as_deref()),
        version: text(body.version.as_deref()),
        scanner_engine: text(body.scanner_engine.as_deref()),
        capabilities: text(body.capabilities.as_deref()),
        contract_version: &contract,
        executors: executors.as_deref(),
    };
    protocol::record_heartbeat(&state, caller.agent.id, &said).await?;
    // Said when the agent that makes the fleet mixed arrives, before it scans: the administration
    // screen says it too, but nobody is looking at it when an agent starts.
    let platforms = protocol::enabled_platforms(&state).await?;
    let unpinned = vectispire_domain::agent_admin::unpinned_architectures(
        state.work.scanning.image_platform.as_deref(),
        platforms.iter().map(String::as_str),
    );
    if !unpinned.is_empty() {
        tracing::warn!(
            architectures = ?unpinned,
            "the enabled agents run on different architectures and VECTISPIRE_IMAGE_SCAN_PLATFORM is not set: \
             each scans its own variant of an image, and the issues of its system packages are kept once per \
             architecture — set the platform that runs in production"
        );
    }
    let agent = caller.agent;
    Ok(Json(HelloResponse {
        id: agent.id.0,
        name: agent.name,
        contract_version: contract,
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
pub(in crate::routes) async fn announce_sealing_key(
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
    if !protocol::accept_sealing_key(&state, agent.id, key, generation).await? {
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
pub(in crate::routes) async fn rule_set(
    State(state): State<AppState>,
    _caller: AgentCaller,
    Path(hash): Path<String>,
) -> ApiResult<Json<RuleSetResponse>> {
    let Some(stored) = protocol::rules_by_hash(&state, &hash).await? else {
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
pub(in crate::routes) async fn report_executors(
    State(state): State<AppState>,
    caller: AgentCaller,
    Body(body): Body<ExecutorsReport>,
) -> ApiResult<StatusCode> {
    let executors = executors(body.executors)
        .ok_or_else(|| ApiError::bad_request("An executors report needs an \"executors\" list."))?;
    protocol::record_executors(&state, caller.agent.id, &executors.to_stored()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/agent/jobs/{scanId}/heartbeat`: the lease renewed, or 409 — the agent must give up
/// rather than hand back a result that would overwrite its successor's.
pub(in crate::routes) async fn heartbeat(
    State(state): State<AppState>,
    caller: AgentCaller,
    Path(raw): Path<segment::Id>,
) -> ApiResult<StatusCode> {
    let scan = scan_id(&raw)?;
    heard_from(&state, &caller).await?;
    let until = state.clock.now() + state.work.queue.lease;
    if !protocol::renew_lease(&state, scan, &caller.worker(), until).await? {
        return Err(conflict(
            "This scan is no longer yours: its lease was taken over.",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// An agent's result carries the SBOM, and a large image's runs to tens of megabytes: Java's ceiling,
/// in the domain because the agent holds itself to it before sending.
pub(in crate::routes) const AGENT_RESULT_LIMIT: usize =
    vectispire_domain::scan_artifacts::MAX_RESULT_BYTES;

/// `POST /api/v1/agent/jobs/{scanId}/result`: what the scan found, folded into the target's backlog.
/// **The signature covers the bytes as they arrived**: parsing first and verifying a re-serialization
/// would verify what this side chose to write. An agent whose key is pinned must sign it —
/// present-and-empty artifacts resolve a target's whole backlog of that type.
///
/// **The body is never held whole** (S-14): it is written to a file as it arrives
/// ([`SpooledBody`]), its SHA-256 taken on the way — which is all the signed message ever held of it —
/// and the document is parsed from the file once the signature has verified. A result refused for its
/// signature cost a frame of memory, not 256 MiB.
pub(in crate::routes) async fn submit_result(
    State(state): State<AppState>,
    caller: AgentCaller,
    Path(raw): Path<segment::Id>,
    headers: HeaderMap,
    SpooledBody(mut body): SpooledBody<AGENT_RESULT_LIMIT>,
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
        && !attestation::verify_digest(Report::Result, pinned, scan, body.sha256(), signature)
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

    // Off the runtime's threads: reading a file blocks, and so did parsing a document this size.
    let read = tokio::task::spawn_blocking(move || {
        let reader = body.reader()?;
        ScanArtifacts::read_from(reader)
    })
    .await
    .map_err(|e| ApiError::internal(&e))?
    .map_err(|e| ApiError::internal(&e))?;
    let artifacts = read.map_err(|unreadable| {
        tracing::info!(scan, agent = %agent.name, reason = %unreadable.reason(), "an unreadable result");
        // 400 and not 500: the agent sent something, and what it sent is the problem.
        ApiError::bad_request(unreadable.to_string())
    })?;
    let no_longer_yours = || conflict("This scan is no longer yours: its results were discarded.");
    // The audit entry is queued in the result's transaction (decision 0033) and appended by the relay:
    // written after the commit, a stop in between lost it, and a re-sent result is answered "no longer
    // yours", so nothing ever wrote it again. The moment of acceptance is in the description, since the
    // entry is dated when the relay writes it.
    let attested = if agent.signing_public_key.is_some() {
        ", attestation verified."
    } else {
        " (not attested)."
    };
    let command_entries = artifacts
        .evidence
        .as_ref()
        .map(vectispire_domain::scan_evidence::audit_command_entries)
        .unwrap_or_default();
    let audit = |now| {
        let mut messages = Vec::with_capacity(1 + command_entries.len());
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
        messages.push(
            Outgoing::new(agent_result_audit::TYPE, &queued).map_err(|e| ApiError::internal(&e))?,
        );
        for entry in &command_entries {
            let cmd = agent_result_audit::Queued {
                scan_id: scan,
                description: entry.clone(),
                agent_name: agent.name.clone(),
                ip_address: Some(caller.client.address.clone()),
                user_agent: caller.client.user_agent.clone(),
            };
            messages.push(
                Outgoing::new(agent_result_audit::TYPE, &cmd)
                    .map_err(|e| ApiError::internal(&e))?,
            );
        }
        Ok(messages)
    };
    match crate::results::take(&state, scan, &caller.worker(), &artifacts, audit).await? {
        crate::results::Taken::NoLongerYours => Err(no_longer_yours()),
        crate::results::Taken::Accepted => Ok(Json(serde_json::json!({"accepted": true}))),
    }
}

/// `POST /api/v1/agent/jobs/{scanId}/failure`: the agent could not run the attempt. Signed when the
/// agent's key is pinned; the scan goes back in the queue or fails, and the report is audited.
pub(in crate::routes) async fn report_failure(
    State(state): State<AppState>,
    caller: AgentCaller,
    Path(raw): Path<segment::Id>,
    headers: HeaderMap,
    RawBody(body): RawBody<{ crate::routes::DEFAULT_BODY_LIMIT }>,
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
    if protocol::held_attempt(&state, scan, &worker).await? != Some(attempt) {
        return Err(not_yours());
    }
    let now = state.clock.now();
    let done = Abandoned {
        next: state.work.queue.after_failure(attempt, kind, now),
        attempt,
        max_attempts: state.work.queue.max_attempts,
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
    if !protocol::release_attempt(
        &state,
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

/// A poll's answer: a task, or nothing before the wait ran out — each with the number of scans the agent may run
/// at once. A type rather than a hand-built `Response`, so the contract says what an agent reads here: the one
/// route every agent calls was the one the published schema left untyped.
#[derive(Debug)]
pub(in crate::routes) enum Claim {
    Task(Box<vectispire_domain::task::AgentTask>, HeaderValue),
    Idle(HeaderValue),
}

impl IntoResponse for Claim {
    fn into_response(self) -> Response {
        let (mut response, limit) = match self {
            Self::Task(task, limit) => (Json(task).into_response(), limit),
            Self::Idle(limit) => (StatusCode::NO_CONTENT.into_response(), limit),
        };
        response.headers_mut().insert(MAX_CONCURRENT_HEADER, limit);
        response
    }
}

impl crate::openapi::Responds for Claim {
    fn describe(
        operation: &mut crate::openapi::Operation,
        schemas: &mut crate::openapi::Generators,
    ) {
        let limit = serde_json::json!({ "type": "integer", "minimum": 1 });
        operation.respond(
            "200",
            "A scan claimed for this agent.",
            Some((
                "application/json",
                schemas.written::<vectispire_domain::task::AgentTask>(),
            )),
        );
        operation.response_header(
            "200",
            MAX_CONCURRENT_HEADER,
            "Scans this agent may run at once.",
            limit.clone(),
        );
        operation.respond("204", "Nothing to run before the wait ran out.", None);
        operation.response_header(
            "204",
            MAX_CONCURRENT_HEADER,
            "Scans this agent may run at once.",
            limit,
        );
    }
}
/// Unbounded waiting would hold a connection for ever, proxies included.
pub(crate) const MAX_WAIT_SECONDS: i32 = 30;
/// The queue is asked again at this rate: faster costs queries, slower makes work wait.
const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct PollQuery {
    #[serde(default)]
    wait: i32,
}

/// `GET /api/v1/agent/jobs?wait=…`: a task (200), or 204 once the wait — at most thirty seconds —
/// ran out. The wait costs a timer, not a thread; an agent that hangs up stops it. **Nor a load permit**
/// ([`crate::pipeline::Hold`]): the poll holds one of the agents' own bound while it looks at the queue, not while it
/// sleeps — fifty idle agents held fifty general permits for their thirty seconds and were shed with the people
/// once the bound fit the pool.
pub(in crate::routes) async fn claim_job(
    State(state): State<AppState>,
    caller: AgentCaller,
    hold: Option<Extension<crate::pipeline::Hold>>,
    Params(query): Params<PollQuery>,
) -> ApiResult<Claim> {
    // The number its last hello recorded, checked again here: an agent left running across an upgrade
    // that raised `OLDEST_SERVED` said hello to the previous release and would be handed a form it
    // cannot read. Refused before anything is taken from the queue, so no scan is leased to it. Every
    // number served reads the one task form today; a second form is chosen here from this `Contract`.
    let _contract = agent::served(caller.agent.contract_version.as_deref())
        .map_err(|refused| conflict(refused.at_claim()))?;
    let limit = HeaderValue::from(concurrency::effective(caller.agent.max_concurrent));
    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_secs(
            query.wait.clamp(0, MAX_WAIT_SECONDS).unsigned_abs().into(),
        );
    let mut heard = false;
    loop {
        // A look waits its turn for a permit of the agents' bound, a second at most; none free by then — the agents
        // are looking faster than the instance serves their claims — it is skipped rather than answered 503: this
        // one's claim can wait, and an agent shed would only come back, after its back-off, to the same queue.
        let looks = match &hold {
            Some(Extension(hold)) => hold.retake(POLL_INTERVAL).await,
            None => true,
        };
        if looks && !heard {
            // Once per poll, at its first look: the re-checks are this same request, and an agent that polls is
            // alive whether or not the queue has anything for it. A write, so under a permit like the claim.
            heard_from(&state, &caller).await?;
            heard = true;
        }
        if looks && let Some(claimed) = dispatch::claim(&state, &caller).await? {
            let response = Claim::Task(Box::new(claimed.task.clone()), limit);
            claimed.delivered();
            return Ok(response);
        }
        // As Java's scheduler does: re-checked every interval, answered at the first check past
        // the deadline — so a wait of one second is about a second, never an instant answer.
        if tokio::time::Instant::now() >= deadline {
            return Ok(Claim::Idle(limit));
        }
        // A skipped look has already waited its interval for a permit.
        if looks {
            if let Some(Extension(hold)) = &hold {
                hold.release();
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}
