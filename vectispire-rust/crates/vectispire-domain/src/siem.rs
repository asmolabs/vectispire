//! The security events a SOC receives — Java's `common.domain.siem` (`SecurityEventType`, `CefEvent`,
//! `SiemSeverityFilter`, `SiemProtocol`, `SiemEndpoint`, `SyslogMessage`) and the rules of the SIEM
//! export's configuration (`SiemExporterService`, `SiemEvents.QueuedEvent`).
//!
//! **Three data contracts live here.** The signature identifier (`VECTI-SEC-0xx`) is what a SOC writes
//! its correlation rules against, in somebody else's SIEM: changing one disarms them silently. The
//! queued event ([`QueuedEvent`], outbox type [`TYPE`]) is a row Java's relay may deliver and the
//! reverse. And the CEF line and its syslog framing are what a collector parses — escaping there is a
//! security control (a forged second event), not formatting. Each is proven against JVM values
//! (`parity/Siem.java`, [`java_parity`]).
//!
//! **Pure.** The moment, the product's version and the host's name are parameters; nothing here
//! reads a clock, a socket or a key.

mod cef;
mod config;
pub use config::{SiemConfigRequestExt, SiemTestRequestExt};
mod endpoint;
mod event_type;
mod queued;
mod signals;
mod syslog;

#[cfg(test)]
mod java_parity;
#[cfg(test)]
mod tests;

pub use cef::{AuditedEntry, Builder, CefEvent, Extensions, InvalidEvent};
pub use config::{
    CaChange, CheckedConfig, Collector, InvalidConfig, MinimumSeverity, NOT_DELIVERED,
    REFUSED_BY_POLICY, SINGLETON_ID, SiemConfigRequest, SiemConfigView, SiemTestRequest,
    StoredConfig, TRANSPORT_IN_USE, TestResult, admits, audit_description, stop_notice,
};
pub use endpoint::{InvalidEndpoint, SiemEndpoint, SiemProtocol};
pub use event_type::{FixedSeverity, Outcome, SecurityEventType, cef_severity_of, signalled_by};
pub use queued::{QueuedEvent, TYPE, UnreadableEvent};
pub use signals::{LateIssue, gate_refused, secret_leak, sla_breach};
pub use syslog::{format as syslog_message, octet_counted, priority, syslog_severity};

/// What every refusal and log line calls the export — Java's `SiemSender.LABEL`.
pub const LABEL: &str = "SIEM export";

/// The setting that lets the export reach a private destination — an administrator's alone, off by
/// default. **The SIEM's own**: the notifications' private switch, which a security lead may set, once
/// opened the internal network to the export too.
pub const ALLOW_PRIVATE_DESTINATION: &str = "siem_allow_private_destination";
