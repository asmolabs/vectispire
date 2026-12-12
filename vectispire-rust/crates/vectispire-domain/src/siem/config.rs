//! The export's configuration — the singleton row of `t_siem_config`, what a save may write onto it,
//! and the rules Java's `SiemExporterService`, `SiemEvents`, `SiemSeverityFilter` and
//! `SiemTransportInUse` hold about it.
//!
//! **The screen's types are this module's own** (`/api/v1/siem/*` is called by the interface alone):
//! camelCase, an instant as an instant.

use super::cef::CefEvent;
use super::endpoint::{InvalidEndpoint, SiemEndpoint, SiemProtocol};
use super::event_type::SecurityEventType;
use crate::audit::AuditOperation;
use crate::pinned_ca::{PinnedCa, Refused, Subject};
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_kernel::text::{java_strip, java_trim};
use vectispire_kernel::wire_enum;

/// The row's id: the configuration is a singleton.
pub const SINGLETON_ID: i64 = 1;

/// The width of `endpoint`.
const MAX_ENDPOINT_LENGTH: usize = 1024;
/// Encrypted, 1,500 ASCII characters become at most 2,043: V32 gave the column 2,048.
const MAX_AUTH_HEADER_LENGTH: usize = 1_500;

/// The connection test's answer when the guard refused the destination — an outcome, never the
/// guard's own words to a security lead.
pub const REFUSED_BY_POLICY: &str = "Refused by the outbound policy: this destination is not allowed. A collector on the internal network needs an administrator to enable “Allow a private SIEM destination”; Vectispire's own database, its Docker daemon and the instance metadata endpoint are refused in every case.";

/// The connection test's answer for anything else. "Connection refused", "Read timed out" and "HTTP
/// 404" tell a closed port from a filtered one from a listening server: answered to a security lead,
/// that was a scanner of whatever network the policy lets the export reach.
pub const NOT_DELIVERED: &str = "The event was not delivered: the collector could not be reached, or did not accept it. The cause is in the server log.";

/// Why the governor may not switch off the transport an enabled export sends over (decision 0040 §3) —
/// the sentence the refusal ends with.
pub const TRANSPORT_IN_USE: &str = "it is the transport the SIEM export sends over. Change the SIEM configuration first — another transport, or the export switched off: the security events queued in the outbox would otherwise have nowhere to go, and be lost in silence.";

/// The singleton row as stored. `protocol` and `min_severity` are kept as written: a row edited by hand
/// must still be shown, and each reader decides what an unreadable value means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredConfig {
    pub enabled: bool,
    pub protocol: String,
    pub endpoint: Option<String>,
    /// The ciphertext (`v2:…`), or a header stored in the clear before V32 — a `Secret` for that second case:
    /// the row derives `Debug`, and a pre-V32 header printed with it is the collector's credential.
    pub auth_header: Option<Secret>,
    pub tls_ca_pem: Option<String>,
    pub min_severity: String,
    pub created_at: Instant,
    pub updated_at: Instant,
}

impl StoredConfig {
    /// Whether events are exported at all: switched on, with an endpoint.
    #[must_use]
    pub fn exports(&self) -> bool {
        self.enabled && non_blank(self.endpoint.as_deref())
    }

    /// Whether `event` is queued under this configuration. **Nothing is queued when the export is off,
    /// has no endpoint, or the event is below the minimum**: a queue nobody will send is one an operator
    /// learns to ignore. The connection test and the stop notice are never queued — each is sent at once
    /// by its route, and queued it would reach the collector a minute later, or none.
    #[must_use]
    pub fn queues(&self, event: &CefEvent) -> bool {
        !matches!(
            event.event_type(),
            SecurityEventType::PingTest | SecurityEventType::SiemExportStopped
        ) && self.exports()
            && admits(event, Some(&self.min_severity))
    }

    #[must_use]
    pub fn protocol(&self) -> Option<SiemProtocol> {
        SiemProtocol::by_name(&self.protocol)
    }

    /// Whether an enabled export sends over the transport `integration_key` names — Java's
    /// `SiemTransportInUse`. A disabled export uses none, whatever protocol its row still names.
    #[must_use]
    pub fn uses_transport(&self, integration_key: &str) -> bool {
        self.enabled
            && self
                .protocol()
                .is_some_and(|p| p.integration_key() == integration_key)
    }

    /// Whether a collector CA is pinned.
    #[must_use]
    pub fn pins_a_ca(&self) -> bool {
        non_blank(self.tls_ca_pem.as_deref())
    }

    /// `SiemDelivery.pinnedCa`: the collector CA `protocol` verifies against, **checked current now** — the
    /// save checked it once, and a CA expires while its row sits unchanged. `None` for another protocol or
    /// when none is pinned.
    ///
    /// # Errors
    /// The stored bundle no longer reads, or is no longer valid.
    pub fn trust(&self, protocol: SiemProtocol, now: Instant) -> Result<Option<PinnedCa>, Refused> {
        if protocol != SiemProtocol::SyslogTls || !self.pins_a_ca() {
            return Ok(None);
        }
        PinnedCa::parse(
            self.tls_ca_pem.as_deref().unwrap_or_default(),
            now,
            Subject::COLLECTOR,
        )
        .map(Some)
    }

    /// The row a checked save leaves, over `previous` (`None`: the first save). `sealed_header` is the
    /// header typed with this save, already encrypted.
    #[must_use]
    pub fn next(
        previous: Option<&Self>,
        checked: &CheckedConfig,
        sealed_header: Option<String>,
        now: Instant,
    ) -> Self {
        let mut row = previous.cloned().unwrap_or_else(|| Self {
            enabled: false,
            protocol: SiemProtocol::Webhook.wire_name().to_owned(),
            endpoint: None,
            auth_header: None,
            tls_ca_pem: None,
            min_severity: MinimumSeverity::High.wire_name().to_owned(),
            created_at: now,
            updated_at: now,
        });
        // **A new destination does not inherit the old credential**: "blank keeps the header" also held
        // when the endpoint changed, and the stored header left for whatever collector the new URL named
        // — the security lead's own host included — without anyone having typed it again.
        let before = row.endpoint.as_deref().map(java_trim).unwrap_or_default();
        let after = checked.endpoint.as_deref().unwrap_or_default();
        if before != after && sealed_header.is_none() {
            row.auth_header = None;
        }
        row.enabled = checked.enabled;
        row.protocol = checked.protocol.wire_name().to_owned();
        // Stored as it was checked: trimmed. Checked trimmed and stored as typed, 1,024 characters and a
        // space each side passed the check and were refused by the column, as a 500.
        row.endpoint.clone_from(&checked.endpoint);
        // **Blank keeps the stored header**: the screen says so, and the answer never sends it back.
        if let Some(sealed) = sealed_header {
            row.auth_header = Some(Secret::new(sealed));
        }
        // Leaving TLS drops the CA with it: kept, it would come back unannounced the day TLS is chosen
        // again, for a collector it was perhaps never issued for.
        match &checked.ca {
            CaChange::Keep => {}
            CaChange::Remove => row.tls_ca_pem = None,
            CaChange::Pin(pem) => row.tls_ca_pem = Some(pem.clone()),
        }
        // In capitals, as the screen sends it and the default has always been written.
        row.min_severity = checked.minimum.wire_name().to_owned();
        row.updated_at = now;
        row
    }
}

/// Whether `event` passes a stored minimum — Java's `SiemSeverityFilter.admits`, on **the event's**
/// severity. **Absent, blank or unreadable sends everything**: for a security feed the failure worth
/// having is noise in a SOC, not silence nobody sees. The connection test always passes.
#[must_use]
pub fn admits(event: &CefEvent, stored_minimum: Option<&str>) -> bool {
    if event.event_type() == SecurityEventType::PingTest {
        return true;
    }
    floor_of(stored_minimum).is_none_or(|floor| event.cef_severity() >= floor)
}

/// The CEF band's lower edge for a stored minimum: `CRITICAL` 9, `HIGH` 7, `MEDIUM` 4; `LOW`,
/// `NEGLIGIBLE`, `UNKNOWN` and anything else, none.
fn floor_of(stored: Option<&str>) -> Option<u8> {
    let normalized = java_trim(stored?).to_uppercase();
    match normalized.as_str() {
        "CRITICAL" => Some(9),
        "HIGH" => Some(7),
        "MEDIUM" => Some(4),
        _ => None,
    }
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

/// What happens to the stored collector CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaChange {
    Keep,
    Remove,
    /// A pasted bundle, read and checked (`CollectorCa.parsePasted`), stored as it was read: trimmed.
    Pin(String),
}

/// A save every field of which was checked — **before the row is touched**, so a refusal leaves the
/// stored configuration exactly as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedConfig {
    pub enabled: bool,
    pub protocol: SiemProtocol,
    /// Trimmed, as stored; `Some("")` for an endpoint given blank.
    pub endpoint: Option<String>,
    /// The header typed, trimmed, to be encrypted; `None` keeps the stored one.
    pub header: Option<Secret>,
    pub minimum: MinimumSeverity,
    pub ca: CaChange,
}

/// Why a save is refused — Java's sentences.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidConfig {
    #[error(
        "Unknown SIEM protocol \"{0}\". Expected one of: WEBHOOK, SYSLOG_UDP, SYSLOG_TCP, SYSLOG_TLS."
    )]
    UnknownProtocol(String),
    #[error("Unknown minimum severity \"{0}\". Expected one of: CRITICAL, HIGH, MEDIUM, LOW.")]
    UnknownSeverity(String),
    #[error("The endpoint is longer than 1024 characters.")]
    EndpointTooLong,
    #[error(transparent)]
    Endpoint(#[from] InvalidEndpoint),
    /// It would have queued nothing and said so to nobody.
    #[error("An enabled SIEM export needs an endpoint.")]
    EndpointRequired,
    /// A credential kept for a transport that cannot send it is a secret at rest with no purpose.
    #[error(
        "The authorization header applies to the webhook protocol only: a syslog frame has nowhere to carry it."
    )]
    HeaderForSyslog,
    #[error("The authorization header is longer than 1500 characters.")]
    HeaderTooLong,
    /// A line break in a field value is a header injection on every export.
    #[error(
        "The authorization header may hold printable ASCII only: no line break, no control or accented character."
    )]
    HeaderNotPrintable,
    #[error(
        "A collector CA applies to syslog over TLS only: the other protocols do not verify a collector's certificate against it."
    )]
    CaForOtherProtocol,
    /// The bundle pasted is not one: `CollectorCa`'s sentence.
    #[error(transparent)]
    Ca(#[from] Refused),
}

impl SiemConfigRequest {
    /// The protocol asked for, blank being the webhook — read first, since the transport's switch is
    /// asked before the form's other words (a refusal for the endpoint would not help).
    ///
    /// # Errors
    /// A value that names no protocol.
    pub fn protocol(&self) -> Result<SiemProtocol, InvalidConfig> {
        protocol_of(self.protocol.as_deref())
    }

    /// Every other field, checked for `protocol` — a pasted CA read and checked current at `now`.
    ///
    /// # Errors
    /// The first field refused, in Java's order: the minimum, the endpoint's length and form, the
    /// header, the collector CA.
    pub fn check(
        &self,
        protocol: SiemProtocol,
        now: Instant,
    ) -> Result<CheckedConfig, InvalidConfig> {
        let minimum = match self.min_severity.as_deref() {
            None => MinimumSeverity::High,
            Some(text) if java_strip(text).is_empty() => MinimumSeverity::High,
            // Java's `equalsIgnoreCase` on the trimmed value; ASCII here — no stored value depends on it,
            // since the canonical name is what is written.
            Some(text) => MinimumSeverity::ALL
                .iter()
                .copied()
                .find(|m| m.wire_name().eq_ignore_ascii_case(java_trim(text)))
                .ok_or_else(|| InvalidConfig::UnknownSeverity(java_trim(text).to_owned()))?,
        };
        let endpoint = self.endpoint.as_deref().map(java_trim);
        if endpoint.is_some_and(|e| e.encode_utf16().count() > MAX_ENDPOINT_LENGTH) {
            return Err(InvalidConfig::EndpointTooLong);
        }
        // **Read for its protocol at the save, not discovered at the first event**: a URL under a syslog
        // protocol was stored, then failed every delivery for four hours.
        match self.endpoint.as_deref() {
            Some(written) if non_blank(Some(written)) => {
                SiemEndpoint::parse(protocol, written)?;
            }
            _ if self.enabled => return Err(InvalidConfig::EndpointRequired),
            _ => {}
        }
        let header = match self.auth_header.as_ref().map(Secret::expose) {
            Some(header) if non_blank(Some(header)) => {
                if !protocol.carries_headers() {
                    return Err(InvalidConfig::HeaderForSyslog);
                }
                let header = java_trim(header);
                if header.encode_utf16().count() > MAX_AUTH_HEADER_LENGTH {
                    return Err(InvalidConfig::HeaderTooLong);
                }
                if !header.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                    return Err(InvalidConfig::HeaderNotPrintable);
                }
                Some(Secret::new(header))
            }
            _ => None,
        };
        let ca_given = non_blank(self.tls_ca_pem.as_deref());
        if ca_given && protocol != SiemProtocol::SyslogTls {
            return Err(InvalidConfig::CaForOtherProtocol);
        }
        let ca = if ca_given {
            let pem = self.tls_ca_pem.as_deref().unwrap_or_default();
            CaChange::Pin(
                PinnedCa::parse_pasted(pem, now, Subject::COLLECTOR)?
                    .pem()
                    .to_owned(),
            )
        } else if protocol != SiemProtocol::SyslogTls || self.tls_ca_pem.is_some() {
            CaChange::Remove
        } else {
            CaChange::Keep
        };
        Ok(CheckedConfig {
            enabled: self.enabled,
            protocol,
            endpoint: endpoint.map(str::to_owned),
            header,
            minimum,
            ca,
        })
    }
}

fn protocol_of(value: Option<&str>) -> Result<SiemProtocol, InvalidConfig> {
    match value {
        Some(text) if non_blank(Some(text)) => SiemProtocol::by_name(text)
            .ok_or_else(|| InvalidConfig::UnknownProtocol(java_trim(text).to_owned())),
        _ => Ok(SiemProtocol::Webhook),
    }
}

/// The collector a stored configuration exports to — or `None` when it exports nowhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collector {
    pub protocol: SiemProtocol,
    /// The endpoint as written, trimmed: what "the same destination" compares.
    pub written: String,
    pub endpoint: SiemEndpoint,
    /// The stored header, still sealed — or in the clear, before V32; read only for a webhook.
    pub sealed_header: Option<Secret>,
    /// The collector CA syslog over TLS verifies it against, checked current.
    pub trust: Option<PinnedCa>,
}

/// Why the collector being left cannot be read — and so is not told.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnreadableCollector {
    #[error(transparent)]
    Endpoint(#[from] InvalidEndpoint),
    /// A lapsed CA must not vouch for the collector, even for a last message.
    #[error(transparent)]
    Ca(#[from] Refused),
}

impl Collector {
    /// # Errors
    /// The stored endpoint no longer reads for its protocol, or its CA is no longer valid at `now`: there is
    /// no collector to tell, and the delivery would refuse it too.
    pub fn of(row: &StoredConfig, now: Instant) -> Result<Option<Self>, UnreadableCollector> {
        let (Some(protocol), Some(endpoint)) = (row.protocol(), row.endpoint.as_deref()) else {
            return Ok(None);
        };
        if !row.exports() {
            return Ok(None);
        }
        Ok(Some(Self {
            protocol,
            written: java_trim(endpoint).to_owned(),
            endpoint: SiemEndpoint::parse(protocol, endpoint)?,
            sealed_header: row
                .auth_header
                .clone()
                .filter(|_| protocol.carries_headers()),
            trust: row.trust(protocol, now)?,
        }))
    }

    /// The same transport to the same endpoint as written: a new severity or header does not leave it.
    #[must_use]
    pub fn same_destination_as(&self, row: &StoredConfig) -> bool {
        SiemProtocol::from_wire(&row.protocol) == Some(self.protocol)
            && row
                .endpoint
                .as_deref()
                .is_some_and(|e| java_trim(e) == self.written)
    }
}

/// `VECTI-SEC-028`, for the collector being left. **The new destination is not named**: the collector
/// left behind has no business learning where the feed went.
#[must_use]
pub fn stop_notice(
    redirected: bool,
    user: Option<&str>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    at: Instant,
) -> CefEvent {
    let message = if redirected {
        "The SIEM export was pointed at another collector: this one will receive no further events."
    } else {
        "The SIEM export was switched off: no further events will be sent until it is switched back on."
    };
    CefEvent::builder(SecurityEventType::SiemExportStopped, at)
        .message(Some(message))
        .user(user)
        .source_ip(ip_address)
        .action(Some(AuditOperation::SettingUpdated.wire_name()))
        .target(Some(&SINGLETON_ID.to_string()))
        .user_agent(user_agent)
        .build()
}

/// The save's audit entry: never the header — a credential, and the audit log is never purged — and
/// whether the collector being left heard it (`notice`, empty when nobody was left).
#[must_use]
pub fn audit_description(saved: &StoredConfig, notice: &str) -> String {
    format!(
        "SIEM configuration updated (enabled={}, protocol={}, minimum severity={}{}){notice}",
        saved.enabled,
        saved.protocol,
        saved.min_severity,
        if saved.tls_ca_pem.is_some() {
            ", collector CA pinned"
        } else {
            ""
        }
    )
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

impl From<&StoredConfig> for SiemConfigView {
    fn from(row: &StoredConfig) -> Self {
        let ca = row
            .tls_ca_pem
            .as_deref()
            .filter(|pem| non_blank(Some(pem)))
            .and_then(|pem| PinnedCa::read(pem, Subject::COLLECTOR).ok());
        Self {
            enabled: row.enabled,
            protocol: row.protocol.clone(),
            endpoint: row.endpoint.clone(),
            has_auth_header: non_blank(row.auth_header.as_ref().map(Secret::expose)),
            min_severity: row.min_severity.clone(),
            tls_ca_pem: row.tls_ca_pem.clone(),
            tls_ca_subject: ca.as_ref().map(|ca| ca.subject().to_owned()),
            tls_ca_not_after: ca.as_ref().map(PinnedCa::not_after),
            updated_at: Some(row.updated_at),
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

impl SiemTestRequest {
    /// The protocol to test: the one given, else the stored one, else the webhook.
    ///
    /// # Errors
    /// A protocol given that names none.
    pub fn protocol(&self, stored: Option<&StoredConfig>) -> Result<SiemProtocol, InvalidConfig> {
        match self.protocol.as_deref() {
            Some(text) if non_blank(Some(text)) => protocol_of(Some(text)),
            _ => Ok(stored
                .and_then(StoredConfig::protocol)
                .unwrap_or(SiemProtocol::Webhook)),
        }
    }

    /// The CA the test verifies against: the one on the form — a paste — else the stored one, read as it was
    /// accepted; `None` for another protocol, or when none is given or stored (blank on the form: the
    /// default store).
    ///
    /// # Errors
    /// The bundle does not read, or is not valid at `now`.
    pub fn trust(
        &self,
        protocol: SiemProtocol,
        stored: Option<&StoredConfig>,
        now: Instant,
    ) -> Result<Option<PinnedCa>, Refused> {
        if protocol != SiemProtocol::SyslogTls {
            return Ok(None);
        }
        match self.tls_ca_pem.as_deref() {
            Some(pem) if non_blank(Some(pem)) => {
                PinnedCa::parse_pasted(pem, now, Subject::COLLECTOR).map(Some)
            }
            Some(_) => Ok(None),
            None => stored.map_or(Ok(None), |row| row.trust(protocol, now)),
        }
    }
}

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

/// Java's `isBlank`, negated.
fn non_blank(value: Option<&str>) -> bool {
    value.is_some_and(|v| !java_strip(v).is_empty())
}
