//! `/api/v1/admin/agents` — the agents' administration screen. **A screen's routes**: camelCase,
//! `ListWindow` paging and the summary returned after a change; the rules, the refusals and the audit
//! sentences are Java's (`AgentAdministrationService`), held by [`crate::agents_admin_service`] with the
//! reads and the writes.

use crate::agents_admin_service as service;
use crate::auth::{Actor, Administrator, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, Params};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vectispire_domain::agent_admin::{
    AgentSummary, ChangeRequest, Declaration, DeclareRequest, DeclaredAgent, PinnedSigningKey,
    SigningKeyRequest,
};
use vectispire_domain::paging::ListWindow;
use vectispire_kernel::ids::AgentId;

const DEFAULT_LIMIT: u32 = 100;

fn agent_id(raw: &str) -> ApiResult<AgentId> {
    uuid::Uuid::parse_str(raw).map(AgentId).map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid agent id: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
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
    Ok(Json(service::list(&state, window).await?))
}

/// `POST /api/v1/admin/agents`: an agent and its key — the key's only appearance in the clear.
pub(in crate::routes) async fn declare(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Body(body): Body<DeclareRequest>,
) -> ApiResult<Json<DeclaredAgent>> {
    let declaration = Declaration::try_from(&body)?;
    Ok(Json(
        service::declare(&state, &Actor::from(&caller), declaration).await?,
    ))
}

/// `PATCH /api/v1/admin/agents/{id}`: enabled, labels, concurrency — each audited when it moves.
pub(in crate::routes) async fn change(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
    Body(body): Body<ChangeRequest>,
) -> ApiResult<Json<AgentSummary>> {
    let id = agent_id(&raw)?;
    Ok(Json(
        service::change(&state, &Actor::from(&caller), id, &body).await?,
    ))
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
    Ok(Json(
        service::pin_signing_key(&state, &Actor::from(&caller), id, &body).await?,
    ))
}

/// `DELETE /api/v1/admin/agents/{id}/sealing-key`: no credential is handed to it until it announces a
/// new key signed with its pinned one.
pub(in crate::routes) async fn reset_sealing_key(
    State(state): State<AppState>,
    caller: Caller<Administrator>,
    Path(raw): Path<segment::Uuid>,
) -> ApiResult<StatusCode> {
    let id = agent_id(&raw)?;
    service::reset_sealing_key(&state, &Actor::from(&caller), id).await?;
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
    service::remove(&state, &Actor::from(&caller), id).await?;
    Ok(StatusCode::NO_CONTENT)
}
