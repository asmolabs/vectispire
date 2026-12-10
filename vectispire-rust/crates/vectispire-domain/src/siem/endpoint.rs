//! How events travel, and where to — Java's `SiemProtocol` and `SiemEndpoint`.
//!
//! **One format per protocol, and the protocol decides the transport.** A webhook is a URL; a syslog
//! destination is `host:port` — `[2001:db8::1]:6514` for an IPv6 literal — and nothing else. The port is
//! required: the defaults differ by transport, and a guessed port is a collector that receives nothing.
//!
//! Parsing is syntax only. Whether the host may be reached is the outbound guard's question, asked at
//! send time against what the name resolves to then.

use crate::net::parse_literal;
use crate::repository_url::java_uri;
use std::net::IpAddr;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// The four values the screen offers. **What is stored is what is spoken**: the protocol was stored
    /// and ignored once, and a syslog collector received nothing.
    pub enum SiemProtocol {
        Webhook => "WEBHOOK",
        SyslogUdp => "SYSLOG_UDP",
        SyslogTcp => "SYSLOG_TCP",
        SyslogTls => "SYSLOG_TLS",
    }
}

impl SiemProtocol {
    /// Whether a configured header travels with each event: only an HTTP request has headers.
    #[must_use]
    pub const fn carries_headers(self) -> bool {
        matches!(self, Self::Webhook)
    }

    /// The protocol a submitted or stored value names, case aside — Java's `byName`: `String.trim`,
    /// then `toUpperCase(Locale.ROOT)`.
    #[must_use]
    pub fn by_name(value: &str) -> Option<Self> {
        Self::from_wire(&java_trim(value).to_uppercase())
    }

    /// The transport's integration key, `siem.<protocol>` (decision 0040): the row the governor
    /// switches in `t_integration`. **A contract**: renaming it turns an enabled transport into one that
    /// reads disabled.
    #[must_use]
    pub const fn integration_key(self) -> &'static str {
        match self {
            Self::Webhook => "siem.webhook",
            Self::SyslogUdp => "siem.syslog_udp",
            Self::SyslogTcp => "siem.syslog_tcp",
            Self::SyslogTls => "siem.syslog_tls",
        }
    }

    /// The example a syslog refusal gives.
    const fn example(self) -> &'static str {
        match self {
            Self::SyslogTls => "collector.example.com:6514",
            _ => "collector.example.com:514",
        }
    }
}

/// Where events go, read for the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiemEndpoint {
    /// An HTTP(S) collector, reached through the pinned HTTP sender. The URL as written, trimmed.
    Webhook { url: String },
    /// A syslog collector. `host` as written, brackets removed from an IPv6 literal.
    Syslog {
        protocol: SiemProtocol,
        host: String,
        port: u16,
    },
}

/// Why an endpoint cannot be read — Java's sentences, worded for the person who typed it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidEndpoint {
    #[error("The endpoint is required.")]
    Required,
    #[error("The webhook endpoint is not a readable URL.")]
    UnreadableUrl,
    #[error("A webhook endpoint is an http(s) URL, for example https://collector.example.com/cef.")]
    NotHttp,
    #[error("The webhook endpoint names no host.")]
    NoHost,
    #[error("The webhook endpoint's port must be a number between 1 and 65535.")]
    WebhookPort,
    #[error(
        "A syslog endpoint is host:port, for example {0} — no scheme and no path: the protocol field already says how events travel."
    )]
    SchemeOrPath(&'static str),
    #[error("An IPv6 syslog endpoint is written [address]:port.")]
    Ipv6Form,
    #[error("\"{0}\" is not an IPv6 address.")]
    NotIpv6(String),
    #[error("A syslog endpoint needs its port, for example {0}.")]
    NoPort(&'static str),
    #[error("\"{0}\" is not a host name or an IPv4 address.")]
    NotHost(String),
    #[error("The port must be a number between 1 and 65535.")]
    Port,
}

impl SiemEndpoint {
    /// Reads an endpoint for a protocol.
    ///
    /// # Errors
    /// [`InvalidEndpoint`], worded for the person who typed it.
    pub fn parse(protocol: SiemProtocol, endpoint: &str) -> Result<Self, InvalidEndpoint> {
        let value = java_trim(endpoint);
        if value.is_empty() {
            return Err(InvalidEndpoint::Required);
        }
        match protocol {
            SiemProtocol::Webhook => webhook(value),
            SiemProtocol::SyslogUdp | SiemProtocol::SyslogTcp | SiemProtocol::SyslogTls => {
                syslog(protocol, value)
            }
        }
    }
}

fn webhook(value: &str) -> Result<SiemEndpoint, InvalidEndpoint> {
    let uri = java_uri::parse(value).map_err(|_| InvalidEndpoint::UnreadableUrl)?;
    let scheme = uri.scheme.as_deref().unwrap_or_default().to_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(InvalidEndpoint::NotHttp);
    }
    if uri
        .host
        .as_deref()
        .is_none_or(|host| vectispire_kernel::text::java_strip(host).is_empty())
    {
        return Err(InvalidEndpoint::NoHost);
    }
    // `URI` reads any run of digits as a port: 99999 was saved, and every delivery failed for four hours.
    if uri.port.is_some_and(|port| port == 0 || port > 65_535) {
        return Err(InvalidEndpoint::WebhookPort);
    }
    Ok(SiemEndpoint::Webhook {
        url: value.to_owned(),
    })
}

fn syslog(protocol: SiemProtocol, value: &str) -> Result<SiemEndpoint, InvalidEndpoint> {
    let example = protocol.example();
    if value.contains("://") || value.contains('/') {
        return Err(InvalidEndpoint::SchemeOrPath(example));
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        // The first `]`, and a `:` right after it: `[::1]` is refused here, `[::1]:` by the port.
        let (host, port) = rest
            .split_once(']')
            .and_then(|(host, after)| Some((host, after.strip_prefix(':')?)))
            .ok_or(InvalidEndpoint::Ipv6Form)?;
        if !parse_literal(host).is_some_and(|address| address.is_ipv6()) {
            return Err(InvalidEndpoint::NotIpv6(host.to_owned()));
        }
        (host, port)
    } else {
        let colon = value.rfind(':').ok_or(InvalidEndpoint::NoPort(example))?;
        if value.find(':') != Some(colon) {
            return Err(InvalidEndpoint::Ipv6Form);
        }
        let (host, port) = (&value[..colon], &value[colon + 1..]);
        let numeric = !host.is_empty() && host.chars().all(|c| c.is_ascii_digit() || c == '.');
        if !is_host_name(host) || (numeric && !is_ipv4_literal(host)) {
            return Err(InvalidEndpoint::NotHost(host.to_owned()));
        }
        (host, port)
    };
    Ok(SiemEndpoint::Syslog {
        protocol,
        host: host.to_owned(),
        port: port_of(port)?,
    })
}

/// Labels of ASCII letters, digits and hyphens, a trailing dot allowed — Java's `HOSTNAME` pattern.
/// Written out rather than as a case-insensitive regular expression: Rust's folds Unicode (the Kelvin
/// sign is a `k` to it), Java's without `UNICODE_CASE` folds ASCII only.
fn is_host_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    !name.is_empty()
        && name.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                && bytes[0] != b'-'
                && bytes[bytes.len() - 1] != b'-'
        })
}

/// The JDK's IPv4 literal, its short forms included (`10.1` is 10.0.0.1), with the one trailing dot a
/// fully qualified name may carry: exactly what was reachable before the numeric check existed.
fn is_ipv4_literal(text: &str) -> bool {
    let address = text.strip_suffix('.').unwrap_or(text);
    matches!(parse_literal(address), Some(IpAddr::V4(_)))
}

/// One to five ASCII digits, leading zeros kept: `00514` is 514, and a stored endpoint is read again at
/// every delivery.
fn port_of(text: &str) -> Result<u16, InvalidEndpoint> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidEndpoint::Port);
    }
    text.parse::<u16>()
        .ok()
        .filter(|port| *port >= 1)
        .ok_or(InvalidEndpoint::Port)
}
