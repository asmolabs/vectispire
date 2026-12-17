//! A tracker or a forge on a socket of 127.0.0.1, written by hand on a `TcpListener` so that a test controls
//! every byte it answers and sees every request it got — the claim under test is what crossed the network,
//! which a mocked client cannot show. Nothing leaves the machine.

#![allow(dead_code, unreachable_pub, clippy::expect_used)]

use base64::Engine as _;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{self, ServerConfig};

/// The authority the TLS server's certificate chains to — `tests/siem_send.rs`'s, generated once with
/// OpenSSL 3.6 (P-256, valid until 2126): a leaf for `localhost` and 127.0.0.1.
pub const CA: &str = "-----BEGIN CERTIFICATE-----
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

/// Another authority, which issued nothing these servers present — a pinned CA that must not vouch for them.
/// Made by `parity/PinnedCas.java` (`ROOT`), valid 2026-01-01 to 2036-01-01.
pub const OTHER_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBqDCCAU6gAwIBAgIBKjAKBggqhkjOPQQDAjBLMQswCQYDVQQGEwJCRTETMBEG\nA1UECgwKQWNtZSwgSW5jLjEQMA4GA1UECwwHU2VjK09wczEVMBMGA1UEAwwMQWNt\nZSBSb290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzELMAkG\nA1UEBhMCQkUxEzARBgNVBAoMCkFjbWUsIEluYy4xEDAOBgNVBAsMB1NlYytPcHMx\nFTATBgNVBAMMDEFjbWUgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBEs1sxWeT2U+INBX4gzVejZjkgjZvlBRWw0Ce2RGNVweeWQXhwNSakYIM8FCB3uF\nBPZOQ1wX1SQSBcNpP6yl+J+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCOcnmzkkygfGhp/QGM2zwgGIlfZi5T\n0GRwR+alBLmLuQIgcIoFhAqx/AF0UzvIjADa8FFoa8+iVF166E50pxC9JAA=\n-----END CERTIFICATE-----";

/// A CA that lapsed at 2026-12-08T10:00:00Z, made by `parity/PinnedCas.java` (`EXPIRED`).
pub const EXPIRED_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBOzCB4qADAgECAgEqMAoGCCqGSM49BAMCMBUxEzARBgNVBAMMCkV4cGlyZWQg\nQ0EwHhcNMTYwMTAxMDAwMDAwWhcNMjYxMjA4MTAwMDAwWjAVMRMwEQYDVQQDDApF\neHBpcmVkIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECc65p17/zAa81lvg\ncVIeVeTWlnDRMYcdGAf/7citK1cUQWK/khsmTqgKhuA+sXeXxVxrbB7lnctaAGjF\n4h3AoKMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZI\nzj0EAwIDSAAwRQIhAKPIKONBsI7gJtggGpxsBzNiulGLNDB9mZwoENkMg+IEAiAo\nZRN8kfJoTVrdnx5hin5HwlTQ+vFqsjnm/ElulRVQDA==\n-----END CERTIFICATE-----";

pub const LEAF: &str = "-----BEGIN CERTIFICATE-----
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

/// A TLS acceptor presenting the leaf [`CA`] issued for `localhost` and 127.0.0.1.
pub fn acceptor() -> TlsAcceptor {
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

/// One request as the server read it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    /// The request target as sent: the path and the query.
    pub target: String,
    /// Header lines, names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// An answer: status, extra headers, body.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Answer {
    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.to_string(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

type Route = dyn Fn(&Seen) -> Answer + Send + Sync;

/// A server answering each request by `route`, and remembering it.
pub struct FakeServer {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    pub async fn start(route: impl Fn(&Seen) -> Answer + Send + Sync + 'static) -> Self {
        Self::listen(route, None).await
    }

    /// The same over TLS, its certificate issued by [`CA`] to `localhost` and 127.0.0.1.
    pub async fn start_tls(route: impl Fn(&Seen) -> Answer + Send + Sync + 'static) -> Self {
        Self::listen(route, Some(acceptor())).await
    }

    async fn listen(
        route: impl Fn(&Seen) -> Answer + Send + Sync + 'static,
        tls: Option<TlsAcceptor>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let route: Arc<Route> = Arc::new(route);
        let recorded = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let route = Arc::clone(&route);
                let recorded = Arc::clone(&recorded);
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(stream).await {
                                serve(stream, route, recorded).await;
                            }
                        }
                        None => serve(stream, route, recorded).await,
                    }
                });
            }
        });
        Self { port, seen, task }
    }

    /// `http://127.0.0.1:<port>`.
    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// `https://127.0.0.1:<port>`, for a server started with [`Self::start_tls`].
    pub fn secure_origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    route: Arc<Route>,
    recorded: Arc<Mutex<Vec<Seen>>>,
) {
    loop {
        let Some(seen) = read_request(&mut stream).await else {
            return;
        };
        let answer = route(&seen);
        recorded.lock().expect("lock").push(seen);
        let reason = match answer.status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            _ => "Status",
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n",
            answer.status,
            answer.body.len()
        );
        for (name, value) in &answer.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).await.is_err()
            || stream.write_all(answer.body.as_bytes()).await.is_err()
        {
            return;
        }
    }
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Seen> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let end = loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Some(Seen {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}
