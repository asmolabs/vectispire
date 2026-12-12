//! The ids that cross a crate: a row's or a session's, each a type of its own so one cannot be passed for
//! another. Minted by storage, the server or crypto's random source; held by the domain's views.

use serde::{Deserialize, Serialize};

/// A repository's row id. A type of its own so a container's id cannot be passed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct RepositoryId(pub i64);

/// A container image's row id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct ContainerId(pub i64);

/// An agent's id: a UUID, written in `t_agent.id` as its 36 characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct AgentId(pub uuid::Uuid);

impl std::fmt::Display for AgentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The id a session is named by on the "my sessions" screen: 128 random bits in lower-case hexadecimal,
/// `t_session.public_id`. **Never the token's hash** — the table's key —, which a log or a screenshot would
/// otherwise carry to whoever could replay it against a copy of the table, and which says what the token
/// is a hash of to nobody.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct SessionId(String);

/// A session id that is not 32 lower-case hexadecimal characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("A session id is 32 lower-case hexadecimal characters.")]
pub struct InvalidSessionId;

impl SessionId {
    const LENGTH: usize = 32;

    /// From sixteen random bytes (`vectispire_crypto::issue_session_id`).
    #[must_use]
    pub fn from_random(bytes: [u8; 16]) -> Self {
        Self(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// A presented or stored id.
    ///
    /// # Errors
    /// [`InvalidSessionId`] for anything but 32 lower-case hexadecimal characters.
    pub fn parse(raw: &str) -> Result<Self, InvalidSessionId> {
        if raw.len() == Self::LENGTH && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidSessionId)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
