//! `GET /api/v1/agent/plugins/{id}/{digest}` — the agent protocol's plugin fetch. **An external
//! contract**: Java's `AgentsController.plugin`, path, answer and sentence.
//!
//! The task carries a plugin's reference; the agent fetches exactly that manifest — the current one
//! or an older one a queued task still names — and checks it hashes to the digest before running it.
//! A reference no plugin ever had, or a row edited in the database, is a 404: the agent then reports
//! the plugin absent, and never runs something else in its place.

use crate::agent_auth::AgentCaller;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::plugins::{PluginManifest, UnreadableManifest};
use vectispire_storage::plugins;

/// A stored row that is not a manifest at all was written by no Vectispire: Java answers it with
/// a 500 (`IllegalStateException`), and so does this — the cause in the log, not in the answer.
impl From<UnreadableManifest> for ApiError {
    fn from(error: UnreadableManifest) -> Self {
        Self::internal(&error)
    }
}

/// The manifest `{id}` and `{digest}` name together, as Jackson writes it.
pub(in crate::routes) async fn manifest(
    State(state): State<AppState>,
    _caller: AgentCaller,
    Path((id, digest)): Path<(String, String)>,
) -> ApiResult<Json<PluginManifest>> {
    let stored = plugins::manifest(&state.db, &id, &digest).await?;
    let manifest = match stored {
        Some(stored) => PluginManifest::named_by(&stored, &digest)?,
        None => None,
    };
    manifest
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("No plugin {id} with manifest {digest}.")))
}
