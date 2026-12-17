//! The ids that cross a crate: a row's or a session's, each a type of its own so one cannot be passed for
//! another. Minted by storage, the server or crypto's random source; held by the domain's views.

use serde::{Deserialize, Serialize};

/// A repository's row id. A type of its own so a container's id cannot be passed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct RepositoryId(pub i64);

macro_rules! integer_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        #[serde(transparent)]
        pub struct $name(pub i64);

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

integer_id!(
    /// A project's database id.
    ProjectId
);
integer_id!(
    /// A scan's database id.
    ScanId
);
integer_id!(
    /// An issue's database id.
    IssueId
);
integer_id!(
    /// A user account's database id.
    UserId
);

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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct SessionId(String);

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_deserialization_accepts_only_32_lowercase_hex_characters() {
        let valid = "\"0123456789abcdef0123456789abcdef\"";
        let id: SessionId = serde_json::from_str(valid).expect("32 lower-hex characters");
        assert_eq!(id.as_str(), "0123456789abcdef0123456789abcdef");
        assert_eq!(serde_json::to_string(&id).expect("writes"), valid);

        for invalid in [
            "\"\"",
            "\"0123456789abcdef0123456789abcde\"",
            "\"0123456789abcdef0123456789abcdef0\"",
            "\"0123456789ABCDEF0123456789abcdef\"",
            "\"0123456789abcdef0123456789abcdeg\"",
            "\" 0123456789abcdef0123456789abcdef\"",
            "\"01234567-89ab-cdef-0123-456789abcdef\"",
        ] {
            let err = serde_json::from_str::<SessionId>(invalid)
                .expect_err("non-32-lower-hex must be rejected");
            assert!(
                err.to_string().contains("32 lower-case hexadecimal"),
                "{invalid}: {err}"
            );
        }
    }
}
