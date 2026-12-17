//! `/api/v1/admin/agents/activity|built-in-worker|credentialed-backlog|non-routables` — what the queue is
//! doing and why a scan waits (Java's `AgentsAdminController`, `AgentAdministrationService`,
//! `CredentialedBacklog`). The administrator's, as the rest of the agents' administration.
//!
//! Whether an agent can be handed a credential is judged here, where the sealing key's reader is: it receives
//! none, or it holds a usable sealing key — the claim's own rule ([`crate::dispatch`]). The built-in worker
//! counts while it runs ([`crate::worker::BuiltInWorker::taker`]), as the queue counts it.

use crate::auth::{Administrator, Caller};
use crate::error::ApiResult;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_crypto::sealing;
use vectispire_domain::agent::CredentialsMode;
use vectispire_domain::agent_activity::ActivityExt;
use vectispire_domain::agent_activity::{
    Activity, AgentRow, BuiltInWorkerState, UnroutableLabel, UnservedCredentialedScans,
    last_day_since, unroutable, unserved,
};
use vectispire_kernel::instant::Instant;
use vectispire_storage::agent_activity as store;

async fn agents(state: &AppState) -> ApiResult<Vec<AgentRow>> {
    Ok(store::agents(&state.db)
        .await?
        .into_iter()
        .map(|row| AgentRow {
            seals_credentials: !CredentialsMode::read(&row.credentials_mode).delivers_credentials()
                || row
                    .sealing_public_key
                    .as_deref()
                    .is_some_and(sealing::is_usable_public_key),
            id: row.id,
            name: row.name,
            enabled: row.enabled != 0,
            labels: row.labels,
            executors: row.executors,
            last_seen_at: row.last_seen_at.map(Instant::from),
        })
        .collect())
}

/// `GET /api/v1/admin/agents/activity`: the running and pending scans, each pending one with whether anybody
/// could take it, and the queue's figures.
pub(in crate::routes) async fn activity(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<Activity>> {
    let now = state.clock.now();
    let fleet = agents(&state).await?;
    let names = vectispire_storage::targets::names(&state.db).await?;
    let scans = store::active_scans(&state.db, &names).await?;
    let last_day = store::last_day(&state.db, last_day_since(now)).await?;
    let worker = state.work.worker.taker();
    Ok(Json(Activity::of(
        &fleet,
        worker.as_ref(),
        scans,
        last_day,
        now,
    )))
}

/// `GET /api/v1/admin/agents/non-routables`: the pending scans requiring a label no enabled agent carries.
pub(in crate::routes) async fn non_routables(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<Vec<UnroutableLabel>>> {
    let fleet = agents(&state).await?;
    let pending = store::pending_by_label(&state.db).await?;
    Ok(Json(unroutable(
        &fleet,
        state.work.worker.taker().as_ref(),
        &pending,
    )))
}

/// `GET /api/v1/admin/agents/credentialed-backlog`: the scans needing a credential that no executor able to
/// be handed one can take, and the agents a pinned signing key and an updated agent would bring back.
pub(in crate::routes) async fn credentialed_backlog(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> ApiResult<Json<UnservedCredentialedScans>> {
    Ok(Json(unserved_now(&state).await?))
}

/// The credentialed scans no capable executor serves, now — what the route answers and the log's watch reads
/// ([`crate::credentialed_backlog`]).
pub(crate) async fn unserved_now(state: &AppState) -> ApiResult<UnservedCredentialedScans> {
    let fleet = agents(state).await?;
    let waiting = store::waiting_repositories(&state.db).await?;
    Ok(unserved(
        &fleet,
        state.work.worker.taker().as_ref(),
        &waiting,
    ))
}

/// `GET /api/v1/admin/agents/built-in-worker`: whether this instance's built-in worker runs, and what its
/// executor answered at its last round — so a scan waiting on it says why.
pub(in crate::routes) async fn built_in_worker(
    State(state): State<AppState>,
    _caller: Caller<Administrator>,
) -> Json<BuiltInWorkerState> {
    Json(state.work.worker.state())
}
