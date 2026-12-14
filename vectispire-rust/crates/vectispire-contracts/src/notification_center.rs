//! The wire side of the domain's `notification_center`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::notification_center`.

use crate::notification_channel::ChannelKind;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::instant::Instant;

/// The sentence a failed test answers.
pub const NOT_DELIVERED: &str = "The test message was not delivered: the destination is refused by the outbound \
                                 policy, could not be reached, or did not accept it. The cause is in the server log.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChannelStatus {
    pub kind: ChannelKind,
    pub name: String,
    /// Masked: the start and the end of a URL, never the token in between.
    pub destination: String,
    pub configured: bool,
    pub supported_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(rename = "NotificationTestResult"))]
pub struct TestResult {
    pub kind: ChannelKind,
    pub success: bool,
    pub message: String,
    pub tested_at: Instant,
}
