//! The wire side of the domain's `agent_admin`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::agent_admin`.

use crate::agent::CredentialsMode;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::secret::Secret;

/// `POST /api/v1/admin/agents`. **An unknown member is refused**, as on every request of this screen: every
/// member is optional, so Java's `credentials_mode` read as absent declared a `local` agent where a `delegated`
/// one was asked for — and the managed key it was declared for was then never handed to it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclareRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub credentials_mode: Option<String>,
    #[serde(default)]
    pub labels: Option<String>,
    #[serde(default)]
    pub max_concurrent: Option<i32>,
}

/// `PATCH /api/v1/admin/agents/{id}`: each field absent when the caller leaves it as it was — the
/// enable toggle sends only `enabled`. An unknown member is refused: read as absent, `max_concurrent` would
/// leave the limit as it was and answer 200.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub labels: Option<String>,
    #[serde(default)]
    pub max_concurrent: Option<i32>,
}

/// One agent as the administration screen lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AgentSummary {
    pub id: uuid::Uuid,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub enabled: bool,
    /// As stored; only an exact `delegated` is handed credentials (`CredentialsMode::read`).
    pub credentials_mode: Lenient<CredentialsMode>,
    pub labels: Option<String>,
    /// A sealing key its pinned key vouched for is held: it can be handed a credential.
    pub seals_credentials: bool,
    /// A signing key is pinned: its reports must be signed.
    pub signs_results: bool,
    pub max_concurrent: i32,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    /// No platform is set for image scans (`VECTISPIRE_IMAGE_SCAN_PLATFORM`) and another enabled agent
    /// runs on another architecture than this one: each pulls its own variant of an image, whose
    /// packages are then fingerprinted once per architecture, the triage staying on one of them.
    #[serde(default)]
    pub scans_another_variant: bool,
    pub version: Option<String>,
    pub contract_version: Option<String>,
    pub last_seen_at: Option<Instant>,
    pub online: bool,
    pub running_scans: i64,
    /// What it last said it can run; `None` when it never said.
    pub executors: Option<Vec<crate::agent::Executor>>,
    pub executors_reported_at: Option<Instant>,
}

/// A declared agent, with **the only occurrence of its key in the clear**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DeclaredAgent {
    pub id: uuid::Uuid,
    pub name: String,
    pub secret: Secret,
}

/// `PUT /api/v1/admin/agents/{id}/signing-key`: a base64 Ed25519 public key, `"generate"`, or blank
/// to remove the one pinned. **An unknown member is refused**: absent means "remove", so Java's
/// `{"public_key": "generate"}` read leniently took the agent's key away and answered 200.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningKeyRequest {
    #[serde(default)]
    pub public_key: Option<String>,
}

/// What pinning did; `private_key` only when the pair was generated here — shown once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PinnedSigningKey {
    pub id: uuid::Uuid,
    pub signs_results: bool,
    pub private_key: Option<Secret>,
}
