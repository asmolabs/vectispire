//! The clone credentials' administration — Java's `SshKeyAdministrationService` and
//! `GitTokenAdministrationService` (decision 0022): SSH deployment keys and HTTPS tokens, **stored
//! encrypted and never read back out**. The screen sees a name, a host, a public key and whether the
//! configured keys still open the secret; the secret itself is typed once.
//!
//! **Screen routes** (`/api/v1/ssh-keys`, `/api/v1/git-tokens` are not in `contracts/external-routes.txt`):
//! camelCase bodies, `ListWindow` paging, 201 on a creation. What stays Java's is what another program
//! reads: the ciphertext (`vectispire-crypto`, `Context::ssh_private_key` and `Context::git_token`, proven
//! against the JVM), the secret as sealed — trimmed by `String.trim`, since Java's dispatcher may open it —,
//! a token's host as `RepositoryUrl.normalizeHost` writes it (a repository's URL is compared with it), and
//! the refusals' sentences and the audit's.

use crate::instant::Instant;
use crate::repository_url::{HostError, HostName};
use crate::text::{is_java_whitespace, java_trim};
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

/// The width of a credential's name and a token's username (`varchar(255)`).
pub const NAME_LENGTH: usize = 255;

/// `BoundedText.TEXT_MAX`: a private key of 16,384 bits is under 13,000 characters in PEM; the ceiling
/// keeps every key that exists and refuses the paste of a file tree. Sealed, it still fits MySQL's
/// 65,535-byte `text`.
pub const KEY_LENGTH: usize = 16_000;

/// No forge issues a token within two orders of magnitude of this; sealed, it fits MySQL's `text`.
pub const TOKEN_LENGTH: usize = 8_192;

/// A secret as typed: never printed, never serialized back. `Debug` writes a placeholder, so a request
/// logged by accident leaks nothing.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The plain text, for the one place that seals it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// `POST /api/v1/ssh-keys`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshKeyRequest {
    pub name: Option<String>,
    pub private_key: Option<Secret>,
    pub public_key: Option<String>,
}

/// `POST /api/v1/git-tokens`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GitTokenRequest {
    pub name: Option<String>,
    /// The only host the token will ever be presented to.
    pub host: Option<String>,
    pub username: Option<String>,
    pub token: Option<Secret>,
}

/// A field bounded by its column, as the refusal names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    PrivateKey,
    PublicKey,
    Username,
    Token,
}

impl Field {
    const fn label(self) -> &'static str {
        match self {
            Self::Name => "The name",
            Self::PrivateKey => "The private key",
            Self::PublicKey => "The public key",
            Self::Username => "The username",
            Self::Token => "The token",
        }
    }
}

/// Why a credential's form is refused — each a 400 carrying Java's sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialInputError {
    #[error("A name is required.")]
    NameRequired,
    #[error("The private key is required.")]
    PrivateKeyRequired,
    #[error("The token is required.")]
    TokenRequired,
    #[error("{} is longer than {max} characters.", .field.label())]
    TooLong { field: Field, max: usize },
    /// Refused on entry: otherwise the error shows at the first clone, in an agent's log, looking like
    /// a network problem.
    #[error(
        "This does not look like a private key: expected a \"-----BEGIN … PRIVATE KEY-----\" block."
    )]
    NotAPrivateKey,
    /// A pasted line break or a `Bearer ` prefix, which the forge would refuse at the first clone.
    #[error("The token contains spaces or line breaks: paste the token alone.")]
    TokenWithSpaces,
    #[error(transparent)]
    Host(#[from] HostError),
}

/// `String.trim`, then within `max` characters. The secret keeps what Java would seal; the length is
/// counted in characters, as the screen's other fields are (`ARCHITECTURE.md`).
fn bounded(value: Option<&str>, field: Field, max: usize) -> Result<&str, CredentialInputError> {
    let trimmed = java_trim(value.unwrap_or_default());
    if trimmed.chars().count() > max {
        return Err(CredentialInputError::TooLong { field, max });
    }
    Ok(trimmed)
}

/// `^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`, at the start.
fn looks_like_private_key(value: &str) -> bool {
    value
        .strip_prefix("-----BEGIN ")
        .and_then(|rest| rest.split_once("PRIVATE KEY-----"))
        .is_some_and(|(kind, _)| {
            kind.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
        })
}

/// A deployment key ready to be sealed and stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSshKey {
    pub name: String,
    pub private_key: Secret,
    pub public_key: Option<String>,
}

impl TryFrom<&SshKeyRequest> for NewSshKey {
    type Error = CredentialInputError;

    /// Java's order: the name, the key's presence, the three lengths, the key's header.
    fn try_from(request: &SshKeyRequest) -> Result<Self, Self::Error> {
        let name = java_trim(request.name.as_deref().unwrap_or_default());
        let private_key = java_trim(
            request
                .private_key
                .as_ref()
                .map(Secret::expose)
                .unwrap_or_default(),
        );
        if name.is_empty() {
            return Err(CredentialInputError::NameRequired);
        }
        if private_key.is_empty() {
            return Err(CredentialInputError::PrivateKeyRequired);
        }
        let name = bounded(Some(name), Field::Name, NAME_LENGTH)?;
        let private_key = bounded(Some(private_key), Field::PrivateKey, KEY_LENGTH)?;
        let public_key = bounded(request.public_key.as_deref(), Field::PublicKey, KEY_LENGTH)?;
        if !looks_like_private_key(private_key) {
            return Err(CredentialInputError::NotAPrivateKey);
        }
        Ok(Self {
            name: name.to_owned(),
            private_key: Secret::new(private_key),
            public_key: (!public_key.is_empty()).then(|| public_key.to_owned()),
        })
    }
}

/// An HTTPS token ready to be sealed and stored, bound to its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGitToken {
    pub name: String,
    pub host: HostName,
    pub username: Option<String>,
    pub token: Secret,
}

impl TryFrom<&GitTokenRequest> for NewGitToken {
    type Error = CredentialInputError;

    /// Java's order: the name, the token's presence, the three lengths, whitespace in the token, the host.
    fn try_from(request: &GitTokenRequest) -> Result<Self, Self::Error> {
        let name = java_trim(request.name.as_deref().unwrap_or_default());
        let token = java_trim(
            request
                .token
                .as_ref()
                .map(Secret::expose)
                .unwrap_or_default(),
        );
        if name.is_empty() {
            return Err(CredentialInputError::NameRequired);
        }
        if token.is_empty() {
            return Err(CredentialInputError::TokenRequired);
        }
        let name = bounded(Some(name), Field::Name, NAME_LENGTH)?;
        let username = bounded(request.username.as_deref(), Field::Username, NAME_LENGTH)?;
        let token = bounded(Some(token), Field::Token, TOKEN_LENGTH)?;
        if token.chars().any(is_java_whitespace) {
            return Err(CredentialInputError::TokenWithSpaces);
        }
        let host = HostName::parse(request.host.as_deref().unwrap_or_default())?;
        Ok(Self {
            name: name.to_owned(),
            host,
            username: (!username.is_empty()).then(|| username.to_owned()),
            token: Secret::new(token),
        })
    }
}

wire_enum! {
    /// Whether the configured keys still open a stored secret. A column and not a log line: a secret
    /// only the previous key opens has not finished being rotated, and one no key opens fails the next
    /// clone that needs it — hours later, in an agent.
    pub enum EncryptionState {
        Current => "current",
        PreviousKey => "previous_key",
        Unreadable => "unreadable",
    }
}

/// A deployment key as the screen lists it — never the private half.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeySummary {
    pub id: Uuid,
    pub name: String,
    pub public_key: Option<String>,
    pub created_at: Instant,
    pub encryption_state: EncryptionState,
    pub used_by_repositories: i64,
}

/// An HTTPS token as the screen lists it — never the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitTokenSummary {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub username: Option<String>,
    pub created_at: Instant,
    pub encryption_state: EncryptionState,
    pub used_by_repositories: i64,
}

/// Which credential a sentence names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    SshKey,
    HttpsToken,
}

impl CredentialKind {
    /// The 404 of an absent one.
    #[must_use]
    pub const fn not_found(self) -> &'static str {
        match self {
            Self::SshKey => "Key not found.",
            Self::HttpsToken => "Token not found.",
        }
    }

    /// The audit entry of an addition — the name, and a token's host.
    #[must_use]
    pub fn added(self, name: &str, host: Option<&str>) -> String {
        match (self, host) {
            (Self::SshKey, _) => format!("SSH key added: {name}"),
            (Self::HttpsToken, Some(host)) => format!("HTTPS token added: {name} ({host})"),
            (Self::HttpsToken, None) => format!("HTTPS token added: {name}"),
        }
    }

    /// The audit entry of a deletion.
    #[must_use]
    pub fn deleted(self, name: &str) -> String {
        match self {
            Self::SshKey => format!("SSH key deleted: {name}"),
            Self::HttpsToken => format!("HTTPS token deleted: {name}"),
        }
    }
}

/// A credential a repository still uses: deleting it would break that repository's next scan — the
/// foreign key would silently detach it — far from here. The refusal says how many to detach first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("This {} is used by {count} repository(ies). Detach it from them first.", .kind.noun())]
pub struct InUse {
    pub kind: CredentialKind,
    pub count: i64,
}

impl CredentialKind {
    const fn noun(self) -> &'static str {
        match self {
            Self::SshKey => "key",
            Self::HttpsToken => "token",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----";

    fn key(name: &str, private_key: &str) -> SshKeyRequest {
        SshKeyRequest {
            name: Some(name.to_owned()),
            private_key: Some(Secret::new(private_key)),
            public_key: None,
        }
    }

    #[test]
    fn a_key_is_named_and_looks_like_one() {
        let parsed = NewSshKey::try_from(&key(" deploy ", &format!("  {PEM}\n"))).expect("key");
        assert_eq!(parsed.name, "deploy");
        assert_eq!(parsed.private_key.expose(), PEM);
        assert_eq!(parsed.public_key, None);
        assert_eq!(
            NewSshKey::try_from(&key("", PEM)),
            Err(CredentialInputError::NameRequired)
        );
        assert_eq!(
            NewSshKey::try_from(&key("deploy", "  ")),
            Err(CredentialInputError::PrivateKeyRequired)
        );
        assert_eq!(
            NewSshKey::try_from(&key("deploy", "ssh-ed25519 AAAA")),
            Err(CredentialInputError::NotAPrivateKey)
        );
        assert_eq!(
            NewSshKey::try_from(&key("deploy", "-----BEGIN rsa PRIVATE KEY-----")),
            Err(CredentialInputError::NotAPrivateKey)
        );
        assert!(NewSshKey::try_from(&key("deploy", "-----BEGIN PRIVATE KEY-----")).is_ok());
        assert_eq!(
            NewSshKey::try_from(&key(&"n".repeat(256), PEM))
                .map_err(|e| e.to_string())
                .unwrap_err(),
            "The name is longer than 255 characters."
        );
    }

    #[test]
    fn a_token_is_bound_to_a_host_and_has_no_spaces() {
        let request = |token: &str, host: &str| GitTokenRequest {
            name: Some("forge".to_owned()),
            host: Some(host.to_owned()),
            username: Some("  ".to_owned()),
            token: Some(Secret::new(token)),
        };
        let parsed =
            NewGitToken::try_from(&request(" glpat-x ", " GitLab.Example.com. ")).expect("token");
        assert_eq!(parsed.host.as_str(), "gitlab.example.com");
        assert_eq!(parsed.token.expose(), "glpat-x");
        assert_eq!(parsed.username, None);
        assert_eq!(
            NewGitToken::try_from(&request("Bearer x", "h.example")),
            Err(CredentialInputError::TokenWithSpaces)
        );
        assert_eq!(
            NewGitToken::try_from(&request("x", "https://h.example/")),
            Err(CredentialInputError::Host(HostError::NotAHostName))
        );
        assert_eq!(
            NewGitToken::try_from(&request("x", "169.254.169.254")),
            Err(CredentialInputError::Host(HostError::LinkLocal))
        );
    }

    #[test]
    fn a_secret_is_never_printed() {
        let request = key("deploy", PEM);
        assert!(!format!("{request:?}").contains("OPENSSH"));
        assert_eq!(
            InUse {
                kind: CredentialKind::HttpsToken,
                count: 2
            }
            .to_string(),
            "This token is used by 2 repository(ies). Detach it from them first."
        );
    }
}
