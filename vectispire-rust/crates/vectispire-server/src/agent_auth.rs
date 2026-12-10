//! Who is calling the agent protocol: an agent, by the integration key issued to it.
//!
//! The agent routes are open at the edge and authenticate here, so every refusal reads the same —
//! no credential, a session, an integration key without the `agent` scope, an unknown or expired
//! key: one 401, with Java's sentence. A disabled agent is named, since its operator has a fix.

use crate::auth::{Client, resolve_key};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::{header, request::Parts};
use vectispire_domain::api_key::ApiKeyScope;
use vectispire_domain::session::bearer_token;
use vectispire_storage::agents::{self, Agent};

const NOT_AN_AGENT: &str = "API key absent, invalid, or without the \"agent\" scope.";
/// The alias the contract has always announced, for clients that cannot set `Authorization`.
const API_KEY_HEADER: &str = "x-api-key";

/// An enabled agent, authenticated.
#[derive(Debug)]
pub struct AgentCaller {
    pub agent: Agent,
    pub client: Client,
}

impl AgentCaller {
    /// The worker id the queue records in `claimed_by`.
    #[must_use]
    pub fn worker(&self) -> String {
        self.agent.id.to_string()
    }
}

impl FromRequestParts<AppState> for AgentCaller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header_value = |name| parts.headers.get(name).and_then(|v| v.to_str().ok());
        let token = match header_value(header::AUTHORIZATION) {
            Some(authorization) => bearer_token(authorization),
            None => header_value(header::HeaderName::from_static(API_KEY_HEADER))
                .filter(|v| !v.trim().is_empty()),
        };
        let unauthorized = || ApiError::unauthorized(NOT_AN_AGENT);
        let key = match token {
            Some(token) => resolve_key(state, token).await?.ok_or_else(unauthorized)?,
            None => return Err(unauthorized()),
        };
        if !key.scopes.contains(ApiKeyScope::Agent) {
            return Err(unauthorized());
        }
        let agent = agents::agent_for_key(&state.db, &key.id)
            .await?
            .ok_or_else(unauthorized)?;
        // An agent, enabled or not, is somebody for the bearer ceiling — as Java's filter finds it. A refusal
        // above is left for the ceiling to classify, since a session on this route is somebody too.
        crate::bearer_ceiling::resolved(parts, true);
        if !agent.enabled {
            return Err(ApiError::unauthorized(format!(
                "Agent \"{}\" is disabled.",
                agent.name
            )));
        }
        crate::pipeline::record_caller(&format_args!("agent:{}", agent.id));
        let client = Client::from_parts(parts);
        Ok(Self { agent, client })
    }
}
