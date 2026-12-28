//! The wire side of the domain's `siem::config`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::siem::config`.

use super::endpoint::SiemProtocol;
use serde::Deserialize;
use serde::Serialize;

use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;

use vectispire_kernel::wire_enum;

/// The connection test's outcome: delivered, refused by the policy, not delivered. `statusCode` is 200
/// for a webhook that took the event, 0 otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(rename = "SiemTestResult"))]
pub struct TestResult {
    pub success: bool,
    pub message: String,
    pub status_code: u16,
}

impl TestResult {
    #[must_use]
    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            success: false,
            message: message.into(),
            status_code: 0,
        }
    }

    #[must_use]
    pub fn delivered(protocol: SiemProtocol) -> Self {
        Self {
            success: true,
            message: format!("Event delivered over {}.", protocol.wire_name()),
            status_code: if protocol.carries_headers() { 200 } else { 0 },
        }
    }
}

/// `POST /api/v1/siem/test`. `protocol` absent tests the stored one — so the button tests what the export
/// will use, a protocol changed on screen and not saved included.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SiemTestRequest {
    pub protocol: Option<String>,
    pub endpoint: Option<String>,
    pub auth_header: Option<Secret>,
    /// Absent tests the stored CA, blank the default trust store.
    pub tls_ca_pem: Option<String>,
}

/// What the screen reads. **The header is not here, only whether one is set**; the pinned CA is, being
/// public, with its first subject and earliest expiry — read without the dates, so a lapsed one is shown to
/// be replaced, and `null` for a stored text that no longer reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SiemConfigView {
    pub enabled: bool,
    pub protocol: String,
    pub endpoint: Option<String>,
    pub has_auth_header: bool,
    pub min_severity: String,
    pub tls_ca_pem: Option<String>,
    pub tls_ca_subject: Option<String>,
    pub tls_ca_not_after: Option<Instant>,
    pub updated_at: Option<Instant>,
}

impl Default for SiemConfigView {
    /// No row yet: off, the webhook, `HIGH`.
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: SiemProtocol::Webhook.wire_name().to_owned(),
            endpoint: None,
            has_auth_header: false,
            min_severity: MinimumSeverity::High.wire_name().to_owned(),
            tls_ca_pem: None,
            tls_ca_subject: None,
            tls_ca_not_after: None,
            updated_at: None,
        }
    }
}

/// `PUT /api/v1/siem/config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SiemConfigRequest {
    #[serde(default)]
    pub enabled: bool,
    /// Blank is the webhook.
    pub protocol: Option<String>,
    pub endpoint: Option<String>,
    /// Blank keeps the stored header (unless the endpoint moves).
    pub auth_header: Option<Secret>,
    /// Blank is `HIGH`.
    pub min_severity: Option<String>,
    /// Absent keeps the stored CA, blank removes it.
    pub tls_ca_pem: Option<String>,
}

wire_enum! {
    /// The four minimums the screen offers, stored by their Java constant's name.
    pub enum MinimumSeverity {
        Critical => "CRITICAL",
        High => "HIGH",
        Medium => "MEDIUM",
        Low => "LOW",
    }
}
