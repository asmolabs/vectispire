//! The wire side of the domain's `credentials`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::credentials`.

use serde::Deserialize;
use serde::Serialize;
use uuid::Uuid;
use vectispire_kernel::encryption::EncryptionState;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;

/// `POST /api/v1/ssh-keys`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshKeyRequest {
    pub name: Option<String>,
    pub private_key: Option<Secret>,
    pub public_key: Option<String>,
}

/// `POST /api/v1/git-tokens`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GitTokenRequest {
    pub name: Option<String>,
    /// The only host the token will ever be presented to.
    pub host: Option<String>,
    pub username: Option<String>,
    pub token: Option<Secret>,
}

/// A deployment key as the screen lists it — never the private half.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
