//! The wire side of the domain's `siem::endpoint`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::siem::endpoint`.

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
    pub const fn example(self) -> &'static str {
        match self {
            Self::SyslogTls => "collector.example.com:6514",
            _ => "collector.example.com:514",
        }
    }
}
