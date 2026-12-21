//! `GET /api/v1/agent/plugins/{id}/{digest}` — the agent protocol's plugin fetch. **An external
//! contract**: Java's `AgentsController.plugin`, path, answer and sentence.
//!
//! The task carries a plugin's reference; the agent fetches exactly that manifest — the current one
//! or an older one a queued task still names — and checks it hashes to the digest before running it.
//! A reference no plugin ever had, or a row edited in the database, is a 404: the agent then reports
//! the plugin absent, and never runs something else in its place. The read is
//! [`crate::plugins_service::manifest`]'s.

use crate::agent_auth::AgentCaller;
use crate::error::ApiResult;
use crate::plugins_service as service;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::plugins::PluginManifest;

/// The manifest `{id}` and `{digest}` name together, as Jackson writes it.
pub(in crate::routes) async fn manifest(
    State(state): State<AppState>,
    _caller: AgentCaller,
    Path((id, digest)): Path<(String, String)>,
) -> ApiResult<Json<PluginManifest>> {
    Ok(Json(service::manifest(&state, &id, &digest).await?))
}
