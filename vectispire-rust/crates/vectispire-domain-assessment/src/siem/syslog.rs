//! A CEF event as an RFC 5424 syslog message, and its framing on a stream — Java's `SyslogMessage`.
//!
//! `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`
//!
//! - **Facility 10** (security/authorization), the severity derived from the CEF one, so a collector
//!   filtering on the header and one reading the CEF agree about what is urgent.
//! - **MSGID is the signature identifier**, so a collector can route without parsing the payload.
//! - **No BOM before MSG**: CEF parsers read `CEF:0|` at the first byte.
//!
//! On TCP and TLS, **octet counting** (RFC 6587 §3.4.1): newline framing is exactly what a log injection
//! needs, and the framing must not depend on CEF's escaping of line breaks.

use super::cef::CefEvent;

/// Security/authorization messages, RFC 5424 §6.2.1.
const FACILITY: u8 = 10;
const APP_NAME: &str = "vectispire";
const NIL: &str = "-";
/// RFC 5424 limits HOSTNAME to 255 printable characters.
const MAX_HOSTNAME: usize = 255;
const MAX_MSGID: usize = 32;

/// The syslog message carrying one CEF line, at the event's own severity and stamped with its time
/// in UTC milliseconds — what CEF's `rt` carries, so the two agree. `hostname` keeps printable US-ASCII
/// only, and nothing left is the NILVALUE: a space in the header would shift every field after it.
#[must_use]
pub fn format(event: &CefEvent, hostname: Option<&str>, cef: &str) -> String {
    format!(
        "<{}>1 {} {} {APP_NAME} {NIL} {} {NIL} {cef}",
        priority(event.cef_severity()),
        event.timestamp().canonical_millis(),
        header_token(hostname, MAX_HOSTNAME),
        header_token(Some(event.event_type().signature_id()), MAX_MSGID),
    )
}

/// `MSG-LEN SP SYSLOG-MSG`, the length counted in **bytes** of the UTF-8 encoding: a character count
/// would cut the frame short and the receiver read the rest as the start of the next one.
#[must_use]
pub fn octet_counted(message: &str) -> Vec<u8> {
    let mut frame = format!("{} ", message.len()).into_bytes();
    frame.extend_from_slice(message.as_bytes());
    frame
}

/// `facility × 8 + severity`.
#[must_use]
pub const fn priority(cef_severity: u8) -> u8 {
    FACILITY * 8 + syslog_severity(cef_severity)
}

/// The CEF band as a syslog severity: very high is critical, high is error, medium warning, low notice.
/// Nothing maps to alert or emergency — those page somebody at night.
#[must_use]
pub const fn syslog_severity(cef_severity: u8) -> u8 {
    match cef_severity {
        9.. => 2,
        7..=8 => 3,
        4..=6 => 4,
        _ => 5,
    }
}

fn header_token(value: Option<&str>, max: usize) -> String {
    let token: String = value
        .unwrap_or_default()
        .chars()
        .filter(|c| ('!'..='~').contains(c))
        .take(max)
        .collect();
    if token.is_empty() {
        NIL.to_owned()
    } else {
        token
    }
}
