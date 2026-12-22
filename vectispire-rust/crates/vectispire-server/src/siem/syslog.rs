//! Sends one syslog message to the addresses the guard checked, and to no other — Java's `SyslogSender`,
//! the syslog counterpart of [`crate::pinned::PinnedSender`] and bound by the same rule: it takes a
//! [`Destination`] and connects to its addresses, never to the name. A name resolved a second time here
//! could answer with the metadata endpoint, and the check before it would have decided nothing.
//!
//! **TLS** is layered on the pinned connection with the host **as written**, so SNI and the certificate's
//! verification are about the name the operator typed. Hostname verification is always on, TLS 1.3 and
//! 1.2 only, and the trust store is the webpki roots — the one the HTTP sender uses — or, for a collector
//! whose CA is pinned, that CA **alone** ([`SyslogSender::pinned`]). **One connection per
//! message**: at the relay's twenty a minute a pooled one would save little, and would turn "we checked
//! this destination" into "we checked it once".
//!
//! **Bounded in time**: the connect has the timeout, and so has everything after it — the handshake, the
//! write, the close. A collector that accepts a connection and stops reading would otherwise hold the
//! relay, and every message behind this one.

use crate::send::SendError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};
use vectispire_domain::outbound::Destination;
use vectispire_domain::siem::{LABEL, SiemProtocol, octet_counted};

/// The largest UDP payload IPv4 can carry. Past it the datagram is not truncated, it is not sent.
pub const MAX_DATAGRAM: usize = 65_507;

/// Long enough for a slow collector, short enough not to hold the relay — the HTTP sender's.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

/// The syslog transport. Cheap to build: the default trust store is read once per process.
#[derive(Debug, Clone)]
pub struct SyslogSender {
    roots: Arc<RootCertStore>,
    timeout: Duration,
}

impl Default for SyslogSender {
    fn default() -> Self {
        Self::new()
    }
}

impl SyslogSender {
    /// The webpki roots, the ten-second bound.
    #[must_use]
    pub fn new() -> Self {
        static WEBPKI: OnceLock<Arc<RootCertStore>> = OnceLock::new();
        Self {
            roots: Arc::clone(WEBPKI.get_or_init(|| {
                Arc::new(RootCertStore {
                    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                })
            })),
            timeout: TIMEOUT,
        }
    }

    /// **Whom to trust, and nothing about how**: hostname verification, the protocol floor and the
    /// pinning to the checked addresses hold whatever the roots. The real-socket tests stand up a
    /// collector with a certificate no public store holds.
    #[must_use]
    pub fn trusting(roots: RootCertStore) -> Self {
        Self {
            roots: Arc::new(roots),
            ..Self::new()
        }
    }

    /// This sender trusting the collector's pinned CA **in place of** its roots — Java's `pinnedTls`: the public
    /// CAs are exactly what the pin excludes. Built per message, so a CA just replaced is the one used.
    ///
    /// # Errors
    /// A certificate the TLS stack refuses as an anchor: "the pinned CA could not be loaded".
    pub(crate) fn pinned(
        &self,
        ca: &vectispire_domain::pinned_ca::PinnedCa,
    ) -> Result<Self, SendError> {
        let mut roots = RootCertStore::empty();
        for anchor in ca.anchors() {
            roots
                .add(tokio_rustls::rustls::pki_types::CertificateDer::from(
                    anchor.der.clone(),
                ))
                .map_err(|unusable| {
                    failure(format!("the pinned CA could not be loaded ({unusable})."))
                })?;
        }
        Ok(Self {
            roots: Arc::new(roots),
            timeout: self.timeout,
        })
    }

    /// A test's shorter bound.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sends an RFC 5424 `message`, framed for `protocol`, to `destination`'s addresses on `port`.
    ///
    /// # Errors
    /// [`SendError::Transport`] — no checked address, a datagram too large, no address accepting, the
    /// handshake, the write, or the time limit; the outbox retries it, the connection test reports it.
    pub async fn send(
        &self,
        protocol: SiemProtocol,
        destination: &Destination,
        port: u16,
        message: &str,
    ) -> Result<(), SendError> {
        if destination.addresses.is_empty() {
            // Refused rather than sent unpinned: with no checked address, the only way to send would be
            // to resolve the name again here.
            return Err(failure(format!(
                "the host {} does not resolve, so no checked address exists to send to.",
                destination.host
            )));
        }
        match protocol {
            SiemProtocol::SyslogUdp => datagram(destination, port, message).await,
            SiemProtocol::SyslogTcp => self.stream(destination, port, message, false).await,
            SiemProtocol::SyslogTls => self.stream(destination, port, message, true).await,
            SiemProtocol::Webhook => Err(failure(
                "a webhook is sent over HTTP, not syslog.".to_owned(),
            )),
        }
    }

    async fn stream(
        &self,
        destination: &Destination,
        port: u16,
        message: &str,
        encrypted: bool,
    ) -> Result<(), SendError> {
        let plain = self.connect(destination, port).await?;
        let frame = octet_counted(message);
        let exchange = async {
            if encrypted {
                let mut secured = self.handshake(plain, &destination.host).await?;
                secured.write_all(&frame).await?;
                secured.flush().await?;
                // close_notify: the collector reads the stream as complete, not cut.
                secured.shutdown().await
            } else {
                let mut plain = plain;
                plain.write_all(&frame).await?;
                plain.flush().await?;
                // A half-close tells the collector the stream is complete.
                plain.shutdown().await
            }
        };
        match tokio::time::timeout(self.timeout, exchange).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(failure(describe(&error))),
            Err(_) => Err(failure(format!(
                "the collector did not accept the event within {}s",
                self.timeout.as_secs()
            ))),
        }
    }

    /// The first checked address that accepts, in the order the guard resolved them: every one passed
    /// the policy, so trying the next is not a way around the check.
    async fn connect(&self, destination: &Destination, port: u16) -> Result<TcpStream, SendError> {
        let mut last = None;
        for address in &destination.addresses {
            match tokio::time::timeout(
                self.timeout,
                TcpStream::connect(SocketAddr::new(*address, port)),
            )
            .await
            {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last = Some(describe(&error)),
                Err(_) => last = Some("connect timed out".to_owned()),
            }
        }
        Err(failure(format!(
            "{} is unreachable ({}).",
            destination.url,
            last.as_deref().unwrap_or("no address")
        )))
    }

    /// TLS over the pinned connection, verified against the host as written.
    async fn handshake(
        &self,
        plain: TcpStream,
        host: &str,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(std::io::Error::other)?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        let name = ServerName::try_from(host.to_owned()).map_err(std::io::Error::other)?;
        TlsConnector::from(Arc::new(config))
            .connect(name, plain)
            .await
    }
}

/// One datagram, RFC 5426: no framing, the datagram is the message. **Fire and forget, and that is UDP's
/// contract**: nothing comes back to say a datagram was dropped, and the outbox marks it delivered. A SOC
/// that needs delivery uses TCP or TLS.
async fn datagram(destination: &Destination, port: u16, message: &str) -> Result<(), SendError> {
    let payload = message.as_bytes();
    if payload.len() > MAX_DATAGRAM {
        return Err(failure(format!(
            "a {}-byte event does not fit in one UDP datagram.",
            payload.len()
        )));
    }
    let Some(&address) = destination.addresses.first() else {
        return Err(failure("no checked address to send to.".to_owned()));
    };
    let local: IpAddr = match address {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind(SocketAddr::new(local, 0))
        .await
        .map_err(|e| failure(describe(&e)))?;
    socket
        .send_to(payload, SocketAddr::new(address, port))
        .await
        .map_err(|e| failure(describe(&e)))?;
    Ok(())
}

fn failure(reason: String) -> SendError {
    SendError::Transport {
        label: LABEL.to_owned(),
        reason,
    }
}

/// The system's sentence without its errno — `Connection refused`, as the JDK words it.
fn describe(error: &std::io::Error) -> String {
    let text = error.to_string();
    match text.find(" (os error ") {
        Some(at) => text[..at].to_owned(),
        None => text,
    }
}
