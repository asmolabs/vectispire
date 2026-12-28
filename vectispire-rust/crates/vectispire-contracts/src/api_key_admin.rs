//! The wire side of the domain's `api_key_admin`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::api_key_admin`.

use crate::api_key::ApiKeyScope;
use crate::target::TargetKind;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::secret::Secret;

/// `POST /api/v1/api-keys`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct KeyRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// Absent or empty: the defaults — `read`, `scan`, `export`.
    #[serde(default)]
    pub scopes: Option<Vec<Option<String>>>,
    #[serde(default)]
    pub target_kind: Option<String>,
    #[serde(default)]
    pub target_id: Option<i64>,
    /// Absent: the key does not expire.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

/// A key on the screen: **never its hash**. The prefix is shown; it is not a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ApiKeySummary {
    pub id: uuid::Uuid,
    pub name: String,
    pub prefix: Option<String>,
    /// As stored, split on commas: each member its scope, or the text a scope this version does not know
    /// was stored as.
    pub scopes: Vec<Lenient<ApiKeyScope>>,
    pub target_kind: Option<Lenient<TargetKind>>,
    pub target_id: Option<i64>,
    /// The target's name now, `repository 4 (deleted)` once it is gone.
    pub target_label: Option<String>,
    /// The account it acts for; `None` for a key issued before keys had one, which authenticates nowhere
    /// and is listed so it can be revoked.
    pub owner: Option<String>,
    pub created_at: Instant,
    pub last_used_at: Option<Instant>,
    pub expires_at: Option<Instant>,
    /// Decided by the server: an expired key is refused by the server, and two notions of "expired"
    /// would come to disagree by a timezone.
    pub expired: bool,
}

/// A key just issued, with **the only occurrence of its secret**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssuedKey {
    pub key: ApiKeySummary,
    pub secret: Secret,
}

/// A target a key may be restricted to, named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct KeyTargetOption {
    pub id: i64,
    pub label: String,
}

/// `GET /api/v1/api-keys/targets`: so the screen offers names rather than numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct KeyTargets {
    pub repositories: Vec<KeyTargetOption>,
    pub containers: Vec<KeyTargetOption>,
}
