//! The wire side of the domain's `tickets::links`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::tickets::links`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

/// `POST /api/v1/issues/{id}/tickets`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "TicketLinkRequest"))]
pub struct LinkRequest {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub ticket_key: Option<String>,
    #[serde(default)]
    pub ticket_url: Option<String>,
}

/// A link as the issue's screen lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssueTicketView {
    pub id: i64,
    pub issue_id: i64,
    pub provider: String,
    pub ticket_key: String,
    pub ticket_url: String,
    pub status: String,
    pub created_at: Instant,
    pub updated_at: Instant,
}

/// `PUT /api/v1/issues/{id}/ticket`: the reference the issue carries, which the sweep leaves alone and the
/// webhook finds the issue by.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachTicketRequest {
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}
