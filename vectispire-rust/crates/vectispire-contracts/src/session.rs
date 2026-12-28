//! The wire side of the domain's `session`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::session`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::ids::SessionId;
use vectispire_kernel::instant::Instant;

/// `GET /api/v1/me/sessions`: a live session, and whether it is the one asking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub id: SessionId,
    pub created_at: Instant,
    pub last_seen_at: Instant,
    pub expires_at: Instant,
    pub client_address: Option<String>,
    pub user_agent: Option<String>,
    pub current: bool,
}

/// `DELETE /api/v1/me/sessions?others=true`'s answer: how many were ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SessionsEnded {
    pub ended: u64,
}
