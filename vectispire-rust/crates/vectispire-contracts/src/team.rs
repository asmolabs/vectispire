//! The wire side of the domain's `team`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::team`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

/// `POST` and `PATCH /api/v1/teams…`: on a change, a member left out is left as it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TeamRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// `PUT /api/v1/teams/{id}/webhook`: the channel, or empty to remove it. **Write-only by construction**:
/// no route answers it back, so an account that should not hold the capability cannot read it out of the
/// screen that sets it.
#[derive(Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WebhookRequest {
    #[serde(default)]
    pub url: Option<String>,
}

impl std::fmt::Debug for WebhookRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookRequest")
            .field("url", &self.url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// A team on the screen. **Never its webhook's URL** — a bearer capability: whoever reads it can post in
/// the channel where the team awaits Vectispire's alerts. Whether it has one, only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TeamSummary {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Instant,
    /// With `target_count`, "four people, two repositories" without a request per team: a team with no
    /// target grants nothing, which is worth seeing at a glance.
    pub member_count: i64,
    pub target_count: i64,
    pub notified: bool,
}
