//! `/api/v1/admin/agents` — the agents' administration screen. **A screen's routes**: camelCase,
//! `ListWindow` paging and the summary returned after a change; the rules, the refusals and the audit
//! sentences are Java's (`AgentAdministrationService`).

use crate::auth::{Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vectispire_crypto::attestation;
use vectispire_domain::agent::concurrency;
use vectispire_domain::agent_admin::{
    self, AgentSummary, ChangeRequest, Declaration, DeclareRequest, DeclaredAgent,
    PinnedSigningKey, SEALING_KEY_FORGOTTEN, Settings, SigningKeyRequest,
};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::lenient::Lenient;
use vectispire_storage::agent_admin::{self as store, Listed};

const DEFAULT_LIMIT: u32 = 100;

impl From<agent_admin::AgentInputError> for ApiError {
    fn from(error: agent_admin::AgentInputError) -> Self {
        Self::bad_request(error.to_string())
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("Agent not found.")
}

fn agent_id(raw: &str) -> ApiResult<AgentId> {
    uuid::Uuid::parse_str(raw).map(AgentId).map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid agent id: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

/// The architectures of a fleet that would each scan its own variant of an image, empty when they
/// agree or the platform to pull is set (`agent_admin::unpinned_architectures`).
async fn unpinned(state: &AppState) -> ApiResult<Vec<String>> {
    let platforms = store::enabled_platforms(&state.db).await?;
    Ok(agent_admin::unpinned_architectures(
        state.work.scanning.image_platform.as_deref(),
        platforms.iter().map(String::as_str),
    )
    .into_iter()
    .map(str::to_owned)
    .collect())
}

fn summary(agent: Listed, state: &AppState, unpinned: &[String]) -> AgentSummary {
    AgentSummary {
        scans_another_variant: agent.enabled
            && agent_admin::architecture(agent.platform.as_deref())
                .is_some_and(|own| unpinned.iter().any(|other| other == own)),
        id: agent.id.0,
        online: agent_admin::is_online(agent.last_seen_at, state.clock.now()),
        max_concurrent: concurrency::effective(agent.max_concurrent),
        seals_credentials: agent.sealing_public_key.is_some(),
        signs_results: agent.signing_public_key.is_some(),
        running_scans: agent.running,
        executors_reported_at: agent.executors.as_ref().and(agent.executors_reported_at),
        executors: agent.executors.map(|e| e.0),
        name: agent.name,
        description: agent.description,
        kind: agent.kind,
        enabled: agent.enabled,
        credentials_mode: Lenient::read(agent.credentials_mode),
        labels: agent.labels,
        hostname: agent.hostname,
        platform: agent.platform,
        version: agent.version,
        contract_version: agent.contract_version,
        last_seen_at: agent.last_seen_at,
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct ListQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

/// `GET /api/v1/admin/agents`: the fleet, by name.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<AgentSummary>>> {
    let window = ListWindow::with_default(query.limit, query.offset, DEFAULT_LIMIT)?;
    let fleet = store::list(&state.db, window).await?;
    let unpinned = unpinned(&state).await?;
    Ok(Json(
        fleet
            .into_iter()
            .map(|agent| summary(agent, &state, &unpinned))
            .collect(),
    ))
}

/// `POST /api/v1/admin/agents`: an agent and its key — the key's only appearance in the clear.
pub(in crate::routes) async fn declare(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<DeclareRequest>,
) -> ApiResult<Json<DeclaredAgent>> {
    let declaration = Declaration::try_from(&body)?;
    let issued = vectispire_crypto::issue_api_key().map_err(|e| ApiError::internal(&e))?;
    let hash = state.hash_password(issued.key.clone()).await?;
    let id = store::declare(
        &state.db,
        &declaration,
        &hash,
        &issued.prefix,
        state.clock.now(),
    )
    .await?;
    state
        .audit(caller.record(
            AuditOperation::AgentUpdated,
            id.to_string(),
            format!(
                "Agent declared: {} ({})",
                declaration.name,
                declaration.credentials_mode.wire_name()
            ),
        ))
        .await;
    Ok(Json(DeclaredAgent {
        id: id.0,
        name: declaration.name,
        secret: issued.key,
    }))
}

/// `PATCH /api/v1/admin/agents/{id}`: enabled, labels, concurrency — each audited when it moves.
pub(in crate::routes) async fn change(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
    Body(body): Body<ChangeRequest>,
) -> ApiResult<Json<AgentSummary>> {
    let id = agent_id(&raw)?;
    let agent = store::find(&state.db, id).await?.ok_or_else(not_found)?;
    let before = Settings {
        enabled: agent.enabled,
        labels: agent.labels.clone(),
        max_concurrent: agent.max_concurrent,
    };
    let after = before.changed_by(&body)?;
    for said in after.changes_since(&before, &agent.name) {
        state
            .audit(caller.record(AuditOperation::AgentUpdated, id.to_string(), said))
            .await;
    }
    store::change(&state.db, id, &after).await?;
    let agent = store::find(&state.db, id).await?.ok_or_else(not_found)?;
    let unpinned = unpinned(&state).await?;
    Ok(Json(summary(agent, &state, &unpinned)))
}

/// `PUT /api/v1/admin/agents/{id}/signing-key`: a key pinned, one made here (`"generate"` — its seed
/// shown once), or none. Generated only when asked by name: a malformed key silently replaced by a
/// working one nobody's agent holds would refuse every result with a message pointing at the agent.
pub(in crate::routes) async fn pin_signing_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
    Body(body): Body<SigningKeyRequest>,
) -> ApiResult<Json<PinnedSigningKey>> {
    let id = agent_id(&raw)?;
    let agent = store::find(&state.db, id).await?.ok_or_else(not_found)?;
    let supplied =
        vectispire_kernel::text::java_trim(body.public_key.as_deref().unwrap_or("")).to_owned();
    let (pinned, private_key, said) = if supplied.is_empty() {
        let said = format!(
            "Result-signing key removed for agent {}: its results are accepted on its API key alone, and it is handed no \
             delegated credential until a key is pinned again.{SEALING_KEY_FORGOTTEN}",
            agent.name
        );
        (None, None, said)
    } else if supplied == "generate" {
        let (seed, public) = attestation::generate();
        (
            Some(public),
            Some(seed),
            format!(
                "Result-signing key generated and pinned for agent {}.{SEALING_KEY_FORGOTTEN}",
                agent.name
            ),
        )
    } else if attestation::is_usable_public_key(&supplied) {
        (
            Some(supplied),
            None,
            format!(
                "Result-signing key pinned for agent {}.{SEALING_KEY_FORGOTTEN}",
                agent.name
            ),
        )
    } else {
        return Err(agent_admin::AgentInputError::SigningKey.into());
    };
    store::pin_signing_key(&state.db, id, pinned.as_deref()).await?;
    state
        .audit(caller.record(AuditOperation::AgentSigningKeyPinned, id.to_string(), said))
        .await;
    Ok(Json(PinnedSigningKey {
        id: id.0,
        signs_results: pinned.is_some(),
        private_key,
    }))
}

/// `DELETE /api/v1/admin/agents/{id}/sealing-key`: no credential is handed to it until it announces a
/// new key signed with its pinned one.
pub(in crate::routes) async fn reset_sealing_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    let id = agent_id(&raw)?;
    let agent = store::find(&state.db, id).await?.ok_or_else(not_found)?;
    store::forget_sealing_key(&state.db, id).await?;
    state
        .audit(caller.record(
            AuditOperation::AgentSealingKeyReset,
            id.to_string(),
            format!(
                "Sealing key reset for agent {}: no delegated credential is handed to it until it announces a new key \
                 signed with its pinned signing key.",
                agent.name
            ),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/admin/agents/{id}`: refused while it runs scans — deleted now, they would be
/// ownerless until their lease lapsed, "running" with nobody running them.
pub(in crate::routes) async fn remove(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    let id = agent_id(&raw)?;
    let agent = store::find(&state.db, id).await?.ok_or_else(not_found)?;
    if agent.running > 0 {
        return Err(ApiError::bad_request(format!(
            "This agent is running {} scan(s). Disable it and wait for it to finish.",
            agent.running
        )));
    }
    store::remove(&state.db, id, agent.api_key_id.as_deref()).await?;
    state
        .audit(caller.record(
            AuditOperation::AgentUpdated,
            id.to_string(),
            format!("Agent deleted: {}", agent.name),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
