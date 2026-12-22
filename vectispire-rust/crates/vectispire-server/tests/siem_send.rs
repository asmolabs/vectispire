//! The SIEM export's transports against real sockets on 127.0.0.1 — Java's `SyslogSenderTest`, and the
//! sender's half of `SiemRoutesTest`: a UDP receiver, a TCP one, a TLS one, a webhook, each reached through
//! the guard that checked its destination.
//!
//! **How loopback is reached without weakening anything**: loopback is refused under the public-only
//! policy, the SIEM's default; these tests use `InternalAllowed` — the policy an administrator gets by
//! allowing a private destination — and a resolver answering the test names with 127.0.0.1, so no test
//! depends on the machine's DNS. The one seam is [`SyslogSender::trusting`]: a trust store holding the
//! certificate authority below, which no public store would.
//!
//! The certificates were generated once with OpenSSL 3.6 (P-256, a CA and a leaf for `localhost` and
//! 127.0.0.1, valid until 2126) and are pasted here: no certificate generator is in the dependency graph.

#![expect(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use base64::Engine as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{self, RootCertStore, ServerConfig};
use vectispire_domain::outbound::{
    Destination, Guard, Infrastructure, Policy, ReservedEndpoint, ReservedHost, ResolveWith,
};
use vectispire_domain::siem::{
    CefEvent, LABEL, SecurityEventType, SiemEndpoint, SiemProtocol, octet_counted,
};
use vectispire_kernel::instant::Instant;
use vectispire_server::outbound::{OutboundGuard, SharedResolver};
use vectispire_server::pinned::OutboundPost;
use vectispire_server::send::SendError;
use vectispire_server::siem::{MAX_DATAGRAM, SyslogSender, Transports};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(5);
const MESSAGE: &str =
    "<85>1 2026-09-26T10:00:00.000Z h vectispire - VECTI-SEC-999 - CEF:0|Vectispire|é";

const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBtTCCAVugAwIBAgIUBr9L9NF99NuHUtPpqjILwDDP53owCgYIKoZIzj0EAwIw
JzElMCMGA1UEAwwcVmVjdGlzcGlyZSB0ZXN0IGNvbGxlY3RvciBDQTAgFw0yNjEy
MDQxNjA5NDFaGA8yMTI2MTExMDE2MDk0MVowJzElMCMGA1UEAwwcVmVjdGlzcGly
ZSB0ZXN0IGNvbGxlY3RvciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFjy
zHrEyPFATsSFZEFmrZ9L5SxHgB8gDzZt4PiZhJcSQu5XywlfJs+HV+wURVpLEdeE
I9Aucg4x3P4gWTOY5ZajYzBhMB0GA1UdDgQWBBSuN4lOBGnavFxVyLuLxJTJ76Dr
5TAfBgNVHSMEGDAWgBSuN4lOBGnavFxVyLuLxJTJ76Dr5TAPBgNVHRMBAf8EBTAD
AQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA13PGDpCeGNGc
MpVC/exIQhoo2KI8HbWAOrAU2jJnCrsCIDauUakqTULrp47pdqcBGc2XPW9AXSM5
emOR9QkSkuGj
-----END CERTIFICATE-----";

const LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIB0jCCAXigAwIBAgIUB7AAyHF/65uR1oT/65zYu5Ab3rQwCgYIKoZIzj0EAwIw
JzElMCMGA1UEAwwcVmVjdGlzcGlyZSB0ZXN0IGNvbGxlY3RvciBDQTAgFw0yNjEy
MDQxNjA5NDFaGA8yMTI2MTExMDE2MDk0MVowFDESMBAGA1UEAwwJbG9jYWxob3N0
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEz8/C4lrsVpRUHzBoZZBYm0mXbHKk
YvOlgCpoS6ohLgTjZt8LJCc6DwEYxM1haftX2KeZbT3P4GIi5RVbFIoft6OBkjCB
jzAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEF
BQcDATAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwHQYDVR0OBBYEFN0gsart
D2ChCe82xTAzUcRD+IlzMB8GA1UdIwQYMBaAFK43iU4Eadq8XFXIu4vElMnvoOvl
MAoGCCqGSM49BAMCA0gAMEUCIBGzSRFRi18BBLyQ4Yci3bVyEPIunbcM2n1Zostj
gJECAiEA+5yqaw1oU8mkhuVKTYWMcYVbZsu6uFoQdTAtHOBfRlk=
-----END CERTIFICATE-----";

const LEAF_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgzTcu+iuy4okTXWD+
FI1xKJikrgZunjDuOvAE/3nNI8WhRANCAATPz8LiWuxWlFQfMGhlkFibSZdscqRi
86WAKmhLqiEuBONm3wskJzoPARjEzWFp+1fYp5ltPc/gYiLlFVsUih+3
-----END PRIVATE KEY-----";

fn der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("base64")
}

fn trusting_the_test_ca() -> SyslogSender {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der(CA))).expect("the CA");
    SyslogSender::trusting(roots).with_timeout(WAIT)
}

fn acceptor() -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(der(LEAF))],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der(LEAF_KEY))),
        )
        .expect("server config");
    TlsAcceptor::from(Arc::new(config))
}

/// Answers `localhost` and `collector.test` with 127.0.0.1, and nothing else.
fn guard(reserved: Vec<ReservedEndpoint>) -> OutboundGuard {
    let resolver: SharedResolver = Arc::new(ResolveWith(|host: &str| match host {
        "localhost" | "collector.test" => vec![LOOPBACK],
        _ => Vec::new(),
    }));
    Arc::new(Guard::new(resolver, reserved))
}

fn destination(host: &str, port: u16) -> Destination {
    guard(Vec::new())
        .validate_endpoint(host, u32::from(port), Policy::InternalAllowed, LABEL)
        .expect("checked")
}

async fn read_all(listener: TcpListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.expect("accept");
    let mut received = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut received))
        .await
        .expect("in time")
        .expect("read");
    received
}

async fn loopback() -> (TcpListener, u16) {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    (listener, port)
}

fn transport_failure(result: Result<(), SendError>) -> String {
    match result {
        Err(SendError::Transport { label, reason }) => {
            assert_eq!(label, LABEL);
            reason
        }
        other => panic!("a transport failure was expected, not {other:?}"),
    }
}

#[tokio::test]
async fn udp_sends_one_datagram_the_message_unframed() {
    let receiver = UdpSocket::bind((LOOPBACK, 0)).await.expect("bind");
    let port = receiver.local_addr().expect("address").port();

    SyslogSender::new()
        .send(
            SiemProtocol::SyslogUdp,
            &destination("localhost", port),
            port,
            MESSAGE,
        )
        .await
        .expect("sent");

    let mut packet = vec![0_u8; 70_000];
    let length = tokio::time::timeout(WAIT, receiver.recv(&mut packet))
        .await
        .expect("in time")
        .expect("received");
    assert_eq!(std::str::from_utf8(&packet[..length]).unwrap(), MESSAGE);
}

#[tokio::test]
async fn tcp_sends_the_message_octet_counted_then_closes_the_stream() {
    let (listener, port) = loopback().await;
    let received = tokio::spawn(read_all(listener));

    SyslogSender::new()
        .send(
            SiemProtocol::SyslogTcp,
            &destination("localhost", port),
            port,
            MESSAGE,
        )
        .await
        .expect("sent");

    assert_eq!(received.await.expect("joined"), octet_counted(MESSAGE));
}

#[tokio::test]
async fn tls_sends_the_frame_inside_a_verified_session_of_tls_1_2_or_later() {
    let (listener, port) = loopback().await;
    let acceptor = acceptor();
    let received = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut secured = acceptor.accept(stream).await.expect("handshake");
        let version = secured.get_ref().1.protocol_version();
        let mut bytes = Vec::new();
        let _ = tokio::time::timeout(WAIT, secured.read_to_end(&mut bytes)).await;
        (version, bytes)
    });

    trusting_the_test_ca()
        .send(
            SiemProtocol::SyslogTls,
            &destination("localhost", port),
            port,
            MESSAGE,
        )
        .await
        .expect("sent");

    let (version, bytes) = received.await.expect("joined");
    assert_eq!(bytes, octet_counted(MESSAGE));
    assert!(
        matches!(
            version,
            Some(rustls::ProtocolVersion::TLSv1_3 | rustls::ProtocolVersion::TLSv1_2)
        ),
        "{version:?}"
    );
}

#[tokio::test]
async fn tls_refuses_a_certificate_issued_to_another_name_even_from_a_trusted_issuer() {
    // The certificate is trusted and names `localhost`; the collector was configured as `collector.test`,
    // which resolves to the same address. Without hostname verification any certificate the CA ever
    // issued would do.
    let (listener, port) = loopback().await;
    let acceptor = acceptor();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });

    let refused = trusting_the_test_ca()
        .send(
            SiemProtocol::SyslogTls,
            &destination("collector.test", port),
            port,
            MESSAGE,
        )
        .await;
    let reason = transport_failure(refused);
    assert!(reason.contains("certificate"), "{reason}");
}

#[tokio::test]
async fn tls_refuses_a_certificate_the_default_trust_store_does_not_hold() {
    let (listener, port) = loopback().await;
    let acceptor = acceptor();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });

    let refused = SyslogSender::new()
        .with_timeout(WAIT)
        .send(
            SiemProtocol::SyslogTls,
            &destination("localhost", port),
            port,
            MESSAGE,
        )
        .await;
    let reason = transport_failure(refused);
    assert!(reason.contains("UnknownIssuer"), "{reason}");
}

#[tokio::test]
async fn a_collector_that_accepts_and_never_answers_is_abandoned_at_the_deadline() {
    // A TCP listener that never speaks TLS: the handshake would wait for ever.
    let (listener, port) = loopback().await;
    let held = tokio::spawn(async move { listener.accept().await.map(|(stream, _)| stream) });

    let reason = transport_failure(
        trusting_the_test_ca()
            .with_timeout(Duration::from_secs(1))
            .send(
                SiemProtocol::SyslogTls,
                &destination("localhost", port),
                port,
                MESSAGE,
            )
            .await,
    );
    assert_eq!(reason, "the collector did not accept the event within 1s");
    drop(held);
}

#[tokio::test]
async fn a_closed_port_is_a_failure_the_outbox_can_retry_and_it_says_where() {
    let (listener, port) = loopback().await;
    drop(listener);

    let reason = transport_failure(
        SyslogSender::new()
            .send(
                SiemProtocol::SyslogTcp,
                &destination("localhost", port),
                port,
                MESSAGE,
            )
            .await,
    );
    assert!(reason.contains(&format!("localhost:{port}")), "{reason}");
    assert!(reason.contains("unreachable"), "{reason}");
}

#[tokio::test]
async fn a_destination_with_no_checked_address_is_refused_rather_than_resolved_again() {
    let unresolved = Destination {
        url: "nowhere:514".to_owned(),
        host: "nowhere".to_owned(),
        addresses: Vec::new(),
    };
    for protocol in [
        SiemProtocol::SyslogUdp,
        SiemProtocol::SyslogTcp,
        SiemProtocol::SyslogTls,
    ] {
        let reason = transport_failure(
            SyslogSender::new()
                .send(protocol, &unresolved, 514, MESSAGE)
                .await,
        );
        assert!(reason.contains("does not resolve"), "{protocol}: {reason}");
    }
}

#[tokio::test]
async fn an_event_too_large_for_one_datagram_is_refused_not_truncated() {
    let huge = "x".repeat(MAX_DATAGRAM + 1);
    let reason = transport_failure(
        SyslogSender::new()
            .send(
                SiemProtocol::SyslogUdp,
                &destination("localhost", 9),
                9,
                &huge,
            )
            .await,
    );
    assert!(reason.contains("does not fit"), "{reason}");
}

// ---- through the guard: what the relay, the stop notice and the test button send ----

fn ping() -> CefEvent {
    CefEvent::builder(
        SecurityEventType::PingTest,
        Instant::parse("2026-09-26T10:00:00Z").unwrap(),
    )
    .message(Some("Vectispire SIEM health check"))
    .build()
}

async fn sent_over_udp(
    guard: &OutboundGuard,
    policy: Policy,
) -> (Result<(), SendError>, Vec<String>) {
    let receiver = UdpSocket::bind((LOOPBACK, 0)).await.expect("bind");
    let port = receiver.local_addr().expect("address").port();
    let http = OutboundPost::new(Arc::clone(guard));
    let syslog = SyslogSender::new();
    let transports = Transports {
        http: &http,
        guard,
        syslog: &syslog,
        host: None,
    };
    let endpoint = SiemEndpoint::Syslog {
        protocol: SiemProtocol::SyslogUdp,
        host: "collector.test".to_owned(),
        port,
    };
    let result = transports.send(&endpoint, None, policy, &ping()).await;
    let mut received = Vec::new();
    let mut packet = vec![0_u8; 70_000];
    while let Ok(Ok(length)) =
        tokio::time::timeout(Duration::from_millis(300), receiver.recv(&mut packet)).await
    {
        received.push(String::from_utf8_lossy(&packet[..length]).into_owned());
    }
    (result, received)
}

#[tokio::test]
async fn a_syslog_collector_on_loopback_is_refused_unless_private_destinations_are_allowed() {
    let guard = guard(Vec::new());
    let (refused, nothing) = sent_over_udp(&guard, Policy::PublicOnly).await;
    match refused {
        Err(SendError::Refused(sentence)) => assert_eq!(
            sentence,
            "SIEM export: the host resolves to a private or local address (127.0.0.1). A public destination is expected here."
        ),
        other => panic!("refused by the guard was expected, not {other:?}"),
    }
    assert!(nothing.is_empty(), "nothing left: {nothing:?}");

    let (sent, received) = sent_over_udp(&guard, Policy::InternalAllowed).await;
    sent.expect("allowed, it is sent");
    assert_eq!(received.len(), 1);
    assert!(
        received[0].starts_with("<85>1 2026-09-26T10:00:00.000Z ")
            && received[0].contains(" vectispire - VECTI-SEC-999 - CEF:0|Vectispire|ASPM|"),
        "{}",
        received[0]
    );
}

#[tokio::test]
async fn vectispires_own_endpoints_are_refused_whatever_the_policy() {
    // The database, reserved on every address of the loopback port the test listens on.
    let receiver = UdpSocket::bind((LOOPBACK, 0)).await.expect("bind");
    let port = receiver.local_addr().expect("address").port();
    let guard = guard(vec![ReservedEndpoint {
        host: ReservedHost::Named("127.0.0.1".to_owned()),
        port,
        what: Infrastructure::Database,
    }]);
    let http = OutboundPost::new(Arc::clone(&guard));
    let syslog = SyslogSender::new();
    let transports = Transports {
        http: &http,
        guard: &guard,
        syslog: &syslog,
        host: None,
    };
    let endpoint = SiemEndpoint::Syslog {
        protocol: SiemProtocol::SyslogUdp,
        host: "127.0.0.1".to_owned(),
        port,
    };
    let refused = transports
        .send(&endpoint, None, Policy::InternalAllowed, &ping())
        .await;
    assert_eq!(
        refused,
        Err(SendError::Refused(format!(
            "SIEM export: 127.0.0.1:{port} is the database, which no setting may send requests to."
        )))
    );
}

/// Reads one HTTP request — its head and its body — and answers 200.
async fn one_request(listener: TcpListener) -> (String, String) {
    let (mut stream, _): (TcpStream, _) = listener.accept().await.expect("accept");
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let end = loop {
        let read = stream.read(&mut chunk).await.expect("read");
        assert!(read > 0, "the request ended early");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
    let length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .unwrap_or(0);
    let mut body = buffer[end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).await.expect("read");
        body.extend_from_slice(&chunk[..read]);
    }
    let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
    (head, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn a_webhook_receives_the_cef_line_and_the_authorization_header() {
    let (listener, port) = loopback().await;
    let received = tokio::spawn(one_request(listener));
    let guard = guard(Vec::new());
    let http = OutboundPost::new(Arc::clone(&guard));
    let syslog = SyslogSender::new();
    let transports = Transports {
        http: &http,
        guard: &guard,
        syslog: &syslog,
        host: None,
    };
    let endpoint = SiemEndpoint::Webhook {
        url: format!("http://collector.test:{port}/cef"),
    };

    transports
        .send(
            &endpoint,
            Some("Bearer t0ken"),
            Policy::InternalAllowed,
            &ping(),
        )
        .await
        .expect("sent");

    let (head, body) = received.await.expect("joined");
    assert!(head.starts_with("POST /cef HTTP/1.1"), "{head}");
    assert!(head.contains("authorization: Bearer t0ken"), "{head}");
    let posted: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        posted["cef"].as_str().unwrap(),
        ping().to_cef_string(Some(env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(posted.as_object().unwrap().len(), 1, "{body}");
}

#[tokio::test]
async fn a_webhook_on_loopback_is_refused_under_the_public_policy() {
    let guard = guard(Vec::new());
    let http = OutboundPost::new(Arc::clone(&guard));
    let syslog = SyslogSender::new();
    let transports = Transports {
        http: &http,
        guard: &guard,
        syslog: &syslog,
        host: None,
    };
    let refused = transports
        .send(
            &SiemEndpoint::Webhook {
                url: "http://collector.test:9/cef".to_owned(),
            },
            None,
            Policy::PublicOnly,
            &ping(),
        )
        .await;
    assert!(matches!(refused, Err(SendError::Refused(_))), "{refused:?}");
}

#[test]
fn the_destination_of_a_test_is_written_as_the_guard_writes_it() {
    assert_eq!(destination("localhost", 514).url, "localhost:514");
    assert_eq!(destination("localhost", 514).addresses, [LOOPBACK]);
}
