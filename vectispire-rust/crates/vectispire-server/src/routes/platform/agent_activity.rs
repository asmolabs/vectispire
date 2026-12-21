//! `/api/v1/admin/agents/activity|built-in-worker|credentialed-backlog|non-routables` — what the queue is
//! doing and why a scan waits (Java's `AgentsAdminController`, `AgentAdministrationService`,
//! `CredentialedBacklog`). The administrator's, as the rest of the agents' administration.
//!
//! The reads, and the judgement of which agent can be handed a credential, are
//! [`crate::agent_activity_service`]'s — the log's watch reads the same backlog with no request.

use crate::agent_activity_service as service;
use crate::auth::{Administrator, Caller};
use crate::error::ApiResult;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::agent_activity::{
    Activity, BuiltInWorkerState, UnroutableLabel, UnservedCredentialedScans,
};

/// `GET /api/v1/admin/agents/activity`: the running and pending scans, each pending one with whether anybody
/// could take it, and the queue's figures.
pub(in crate::routes) async fn activity(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<Activity>> {
    Ok(Json(service::activity(&state).await?))
}

/// `GET /api/v1/admin/agents/non-routables`: the pending scans requiring a label no enabled agent carries.
pub(in crate::routes) async fn non_routables(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<Vec<UnroutableLabel>>> {
    Ok(Json(service::non_routables(&state).await?))
}

/// `GET /api/v1/admin/agents/credentialed-backlog`: the scans needing a credential that no executor able to
/// be handed one can take, and the agents a pinned signing key and an updated agent would bring back.
pub(in crate::routes) async fn credentialed_backlog(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<UnservedCredentialedScans>> {
    Ok(Json(service::unserved_now(&state).await?))
}

/// `GET /api/v1/admin/agents/built-in-worker`: whether this instance's built-in worker runs, and what its
/// executor answered at its last round — so a scan waiting on it says why.
pub(in crate::routes) async fn built_in_worker(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> Json<BuiltInWorkerState> {
    Json(state.work.worker.state())
}
