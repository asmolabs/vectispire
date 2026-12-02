//! Who is calling the agent protocol: an agent, by the integration key issued to it.
//!
//! The agent routes are open at the edge and authenticate here, so every refusal reads the same —
//! no credential, a session, an integration key without the `agent` scope, an unknown or expired
//! key: one 401, with Java's sentence. A disabled agent is named, since its operator has a fix.

use crate::auth::Client;
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::{header, request::Parts};
use vectispire_domain::session::bearer_token;
use vectispire_storage::agents::{self, Agent, KeyCandidate};

const NOT_AN_AGENT: &str = "API key absent, invalid, or without the \"agent\" scope.";
/// `zsk_` and eight characters: what an integration key is looked up by before its hash is checked.
const KEY_PREFIX_LENGTH: usize = 12;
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

/// The key a presented token is, verified against its Argon2id hash under the derivation bound;
/// `None` for anything else, an expired key included.
pub async fn resolve_key(
    state: &AppState,
    presented: &str,
) -> Result<Option<KeyCandidate>, ApiError> {
    let token = vectispire_domain::text::java_trim(presented);
    let Some(prefix) = token
        .get(..KEY_PREFIX_LENGTH)
        .filter(|_| token.len() > KEY_PREFIX_LENGTH)
    else {
        return Ok(None);
    };
    let now = state.clock.now();
    for candidate in agents::key_candidates(&state.db, prefix).await? {
        if !state
            .verify_password(token.to_owned(), Some(candidate.key_hash.clone()))
            .await?
        {
            continue;
        }
        if candidate.expires_at.is_some_and(|expiry| expiry <= now) {
            return Ok(None);
        }
        agents::mark_key_used(&state.db, &candidate.id, now).await?;
        return Ok(Some(candidate));
    }
    Ok(None)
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
        if !key.has_scope("agent") {
            return Err(unauthorized());
        }
        let agent = agents::agent_for_key(&state.db, &key.id)
            .await?
            .ok_or_else(unauthorized)?;
        if !agent.enabled {
            return Err(ApiError::unauthorized(format!(
                "Agent \"{}\" is disabled.",
                agent.name
            )));
        }
        let client = Client::from_parts(parts);
        Ok(Self { agent, client })
    }
}
