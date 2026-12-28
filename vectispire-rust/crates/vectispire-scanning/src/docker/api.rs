//! The Docker Engine API, the few calls a scan needs, spoken over the daemon's socket — or TCP, with the
//! TLS client certificates `DOCKER_TLS_VERIFY` asks for.
//!
//! **One request per connection**, as Java's `OneRequestPerConnection` settled it: a pooled connection
//! the daemon closed between two requests failed the next one, and a scan's requests are minutes apart.
//!
//! **Refused, never downgraded**: `DOCKER_TLS_VERIFY` set and the certificates missing stops the agent
//! rather than speak to the daemon in the clear.

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// Why the daemon could not be spoken to, or what it refused.
#[derive(Debug, Clone, thiserror::Error)]
pub enum DockerError {
    #[error("{0}")]
    Unreachable(String),
    /// The daemon answered with an error of its own — its `message`, and the status.
    #[error("{message}")]
    Refused { status: u16, message: String },
    #[error("{0}")]
    Configuration(String),
}

impl DockerError {
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        match self {
            Self::Refused { status, .. } => Some(*status),
            _ => None,
        }
    }
}

#[derive(Clone)]
enum Endpoint {
    Unix(PathBuf),
    Tcp {
        authority: String,
        tls: Option<(
            tokio_rustls::TlsConnector,
            tokio_rustls::rustls::pki_types::ServerName<'static>,
        )>,
    },
}

/// A handle on one daemon; cheap to clone.
#[derive(Clone)]
pub struct DockerApi {
    endpoint: Arc<Endpoint>,
}

impl std::fmt::Debug for DockerApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.endpoint.as_ref() {
            Endpoint::Unix(path) => write!(f, "DockerApi(unix://{})", path.display()),
            Endpoint::Tcp { authority, tls } => write!(
                f,
                "DockerApi({}://{authority})",
                if tls.is_some() { "https" } else { "http" }
            ),
        }
    }
}

/// The daemon's address, Java's `ContainerRunner.resolveDockerHost` order: `VECTISPIRE_DOCKER_HOST`,
/// `DOCKER_HOST`, the desktop runtimes' sockets under the home directory (OrbStack, Docker Desktop,
/// Colima, Rancher Desktop), Podman's and Docker's rootless sockets, then `/var/run/docker.sock`.
#[must_use]
pub fn resolve_host(env: &dyn Fn(&str) -> Option<String>) -> String {
    for name in ["VECTISPIRE_DOCKER_HOST", "DOCKER_HOST"] {
        if let Some(host) = env(name)
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty())
        {
            return host;
        }
    }
    let existing = |path: PathBuf| {
        path.exists()
            .then(|| format!("unix://{}", path.canonicalize().unwrap_or(path).display()))
    };
    if let Some(home) = env("HOME").filter(|h| !h.is_empty()) {
        for socket in [
            ".orbstack/run/docker.sock",
            ".docker/run/docker.sock",
            ".colima/default/docker.sock",
            ".rd/docker.sock",
        ] {
            if let Some(found) = existing(Path::new(&home).join(socket)) {
                return found;
            }
        }
    }
    if let Some(runtime) = env("XDG_RUNTIME_DIR").filter(|r| !r.is_empty()) {
        for socket in ["podman/podman.sock", "docker.sock"] {
            if let Some(found) = existing(Path::new(&runtime).join(socket)) {
                return found;
            }
        }
    }
    existing(PathBuf::from("/var/run/docker.sock"))
        .unwrap_or_else(|| "unix:///var/run/docker.sock".to_owned())
}

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl DockerApi {
    /// The daemon at `host` (`unix://…`, `tcp://…`), over TLS when `DOCKER_TLS_VERIFY` asks for it.
    ///
    /// # Errors
    /// A scheme this agent does not speak, or TLS asked for and its certificates unreadable.
    pub fn connect_to(
        host: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, DockerError> {
        let endpoint = if let Some(path) = host.strip_prefix("unix://") {
            Endpoint::Unix(PathBuf::from(path))
        } else if let Some(authority) = host.strip_prefix("tcp://") {
            let authority = authority.trim_end_matches('/').to_owned();
            let verify = env("DOCKER_TLS_VERIFY").is_some_and(|v| {
                !v.trim().is_empty() && v.trim() != "0" && !v.trim().eq_ignore_ascii_case("false")
            });
            let tls = if verify {
                let directory = env("DOCKER_CERT_PATH")
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from)
                    .or_else(|| env("HOME").map(|home| Path::new(&home).join(".docker")))
                    .unwrap_or_default();
                let host_name = authority
                    .rsplit_once(':')
                    .map_or(authority.as_str(), |(name, _)| name)
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned();
                Some(tls_client(&directory, host_name)?)
            } else {
                None
            };
            Endpoint::Tcp { authority, tls }
        } else {
            return Err(DockerError::Configuration(format!(
                "The Docker host {host} is neither unix:// nor tcp://; this agent speaks to a daemon over its socket or over TCP."
            )));
        };
        Ok(Self {
            endpoint: Arc::new(endpoint),
        })
    }

    /// Sends one request on a connection of its own and returns the answer, body unread, using the
    /// default connect and response-header timeouts.
    ///
    /// # Errors
    /// The daemon could not be reached.
    pub async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<serde_json::Value>,
        headers: &[(&str, String)],
    ) -> Result<Response<Incoming>, DockerError> {
        self.send_within(method, path_and_query, body, headers, HEADER_TIMEOUT)
            .await
    }

    /// Sends one request with an explicit response-header timeout (used by `/containers/{id}/wait`,
    /// which holds the headers until the container exits).
    ///
    /// # Errors
    /// The daemon could not be reached or did not answer within `header_timeout`.
    pub async fn send_within(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<serde_json::Value>,
        headers: &[(&str, String)],
        header_timeout: std::time::Duration,
    ) -> Result<Response<Incoming>, DockerError> {
        let mut request = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(http::header::HOST, "docker");
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        let payload = match body {
            Some(json) => {
                request = request.header(http::header::CONTENT_TYPE, "application/json");
                Bytes::from(serde_json::to_vec(&json).unwrap_or_default())
            }
            None => Bytes::new(),
        };
        let request = request.body(Full::new(payload)).map_err(|e| {
            DockerError::Unreachable(format!(
                "The request to the Docker daemon could not be built: {e}"
            ))
        })?;
        let unreachable = |e: std::io::Error| {
            DockerError::Unreachable(format!("The Docker daemon could not be reached: {e}"))
        };
        let connect_timed_out =
            || DockerError::Unreachable("Connecting to the Docker daemon timed out.".to_owned());
        match self.endpoint.as_ref() {
            #[cfg(unix)]
            Endpoint::Unix(path) => {
                let stream =
                    tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(path))
                        .await
                        .map_err(|_| connect_timed_out())?
                        .map_err(unreachable)?;
                exchange(stream, request, header_timeout).await
            }
            #[cfg(not(unix))]
            Endpoint::Unix(_) => Err(DockerError::Configuration(
                "A unix socket is not reachable on this platform.".to_owned(),
            )),
            Endpoint::Tcp { authority, tls } => {
                let stream = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    tokio::net::TcpStream::connect(authority.as_str()),
                )
                .await
                .map_err(|_| connect_timed_out())?
                .map_err(unreachable)?;
                match tls {
                    None => exchange(stream, request, header_timeout).await,
                    Some((connector, name)) => {
                        let stream = tokio::time::timeout(
                            CONNECT_TIMEOUT,
                            connector.connect(name.clone(), stream),
                        )
                        .await
                        .map_err(|_| connect_timed_out())?
                        .map_err(unreachable)?;
                        exchange(stream, request, header_timeout).await
                    }
                }
            }
        }
    }

    /// [`Self::send`], then a refusal for any status outside `accepted`, with the daemon's own message.
    ///
    /// # Errors
    /// Unreachable, or a status not accepted.
    pub async fn call(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<serde_json::Value>,
        accepted: &[u16],
    ) -> Result<Response<Incoming>, DockerError> {
        self.call_within(method, path_and_query, body, accepted, HEADER_TIMEOUT)
            .await
    }

    /// [`Self::send_within`], then a refusal for any status outside `accepted`.
    ///
    /// # Errors
    /// Unreachable, timed out, or a status not accepted.
    pub async fn call_within(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<serde_json::Value>,
        accepted: &[u16],
        header_timeout: std::time::Duration,
    ) -> Result<Response<Incoming>, DockerError> {
        let response = self
            .send_within(method, path_and_query, body, &[], header_timeout)
            .await?;
        expect(response, accepted).await
    }
}

/// The answer, or a refusal carrying the daemon's `message`.
///
/// # Errors
/// A status not in `accepted`.
pub(super) async fn expect(
    response: Response<Incoming>,
    accepted: &[u16],
) -> Result<Response<Incoming>, DockerError> {
    let status = response.status();
    if accepted.contains(&status.as_u16()) {
        return Ok(response);
    }
    let body = read_bounded(response.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    let message = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|json| {
            json.get("message")
                .and_then(|m| m.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| {
            let text = String::from_utf8_lossy(&body).trim().to_owned();
            if text.is_empty() {
                status_text(status)
            } else {
                text
            }
        });
    Err(DockerError::Refused {
        status: status.as_u16(),
        message: format!("Status {}: {message}", status.as_u16()),
    })
}

fn status_text(status: StatusCode) -> String {
    status.canonical_reason().unwrap_or("error").to_owned()
}

/// A body read to its end, or to `limit` bytes — `None` past it.
pub(super) async fn read_bounded(mut body: Incoming, limit: usize) -> Option<Vec<u8>> {
    let mut read = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.ok()?;
        if let Some(data) = frame.data_ref() {
            if read.len() + data.len() > limit {
                return None;
            }
            read.extend_from_slice(data);
        }
    }
    Some(read)
}

/// A body as JSON, bounded.
///
/// # Errors
/// Unreadable, or not the JSON expected.
pub(super) async fn json(response: Response<Incoming>) -> Result<serde_json::Value, DockerError> {
    let body = read_bounded(response.into_body(), 16 * 1024 * 1024)
        .await
        .ok_or_else(|| {
            DockerError::Unreachable("The Docker daemon's answer could not be read.".to_owned())
        })?;
    serde_json::from_slice(&body)
        .map_err(|_| DockerError::Unreachable("The Docker daemon's answer is not JSON.".to_owned()))
}

async fn exchange<S>(
    stream: S,
    request: Request<Full<Bytes>>,
    header_timeout: std::time::Duration,
) -> Result<Response<Incoming>, DockerError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| DockerError::Unreachable("The Docker daemon handshake timed out.".to_owned()))?
    .map_err(|e| {
        DockerError::Unreachable(format!("The Docker daemon could not be reached: {e}"))
    })?;
    // Driven until the response body is read to its end, then dropped with the connection.
    tokio::spawn(async move {
        let _ = connection.await;
    });
    tokio::time::timeout(header_timeout, sender.send_request(request))
        .await
        .map_err(|_| {
            DockerError::Unreachable("The Docker daemon did not answer in time.".to_owned())
        })?
        .map_err(|e| DockerError::Unreachable(format!("The Docker daemon did not answer: {e}")))
}

/// The client certificate and the daemon's CA, from `ca.pem`, `cert.pem` and `key.pem`.
fn tls_client(
    directory: &Path,
    host: String,
) -> Result<
    (
        tokio_rustls::TlsConnector,
        tokio_rustls::rustls::pki_types::ServerName<'static>,
    ),
    DockerError,
> {
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    let missing = || {
        DockerError::Configuration(
            "DOCKER_TLS_VERIFY is set, and DOCKER_CERT_PATH does not hold ca.pem, cert.pem and key.pem; the daemon is not spoken to in the clear instead.".to_owned(),
        )
    };
    let unreadable = |e: String| {
        DockerError::Configuration(format!(
            "DOCKER_TLS_VERIFY is set, and the certificates under DOCKER_CERT_PATH could not be read: {e}"
        ))
    };
    let (ca, cert, key) = (
        directory.join("ca.pem"),
        directory.join("cert.pem"),
        directory.join("key.pem"),
    );
    if !(ca.is_file() && cert.is_file() && key.is_file()) {
        return Err(missing());
    }
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(&ca).map_err(|e| unreadable(e.to_string()))? {
        roots
            .add(certificate.map_err(|e| unreadable(e.to_string()))?)
            .map_err(|e| unreadable(e.to_string()))?;
    }
    let chain = CertificateDer::pem_file_iter(&cert)
        .map_err(|e| unreadable(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| unreadable(e.to_string()))?;
    let key = PrivateKeyDer::from_pem_file(&key).map_err(|e| unreadable(e.to_string()))?;
    let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| unreadable(e.to_string()))?
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .map_err(|e| unreadable(e.to_string()))?;
    let name = ServerName::try_from(host).map_err(|e| unreadable(e.to_string()))?;
    Ok((tokio_rustls::TlsConnector::from(Arc::new(config)), name))
}

/// A query string's value, percent-encoded but for the unreserved characters.
#[must_use]
pub(super) fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// An image reference as the path of a daemon call (`/images/{reference}/json`): its own punctuation kept —
/// `/` between the registry and the repository, `:` before a tag or a port, `@` before a digest — and
/// every other byte percent-encoded, as [`encode`] does. A reference is validated where it is entered
/// (`target_admin`, the plugin catalogue); written into the path as it stood, one that slipped past with a
/// `?` or a `#` would have ended the path there and turned the rest into a query of its author's.
#[must_use]
pub(super) fn encode_reference(reference: &str) -> String {
    let mut out = String::with_capacity(reference.len());
    for byte in reference.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_keeps_its_punctuation_and_nothing_that_ends_a_path() {
        let digest = format!("registry.example:5000/team/app@sha256:{}", "a".repeat(64));
        for kept in ["alpine", "ghcr.io/org/app:1.2.3", digest.as_str()] {
            assert_eq!(encode_reference(kept), kept);
        }
        assert_eq!(
            encode_reference("app/json?all=1#x y%"),
            "app/json%3Fall%3D1%23x%20y%25"
        );
    }

    #[test]
    fn the_daemon_is_found_in_java_s_order() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(
            resolve_host(&env(&[
                ("VECTISPIRE_DOCKER_HOST", " tcp://a:2376 "),
                ("DOCKER_HOST", "unix:///b")
            ])),
            "tcp://a:2376"
        );
        assert_eq!(
            resolve_host(&env(&[("DOCKER_HOST", "unix:///b")])),
            "unix:///b"
        );
        assert!(resolve_host(&env(&[("HOME", "/nonexistent")])).starts_with("unix://"));
    }

    #[test]
    fn tls_asked_for_without_its_certificates_is_refused() {
        let refused = DockerApi::connect_to("tcp://daemon:2376", &|name| match name {
            "DOCKER_TLS_VERIFY" => Some("1".to_owned()),
            "DOCKER_CERT_PATH" => Some("/nonexistent".to_owned()),
            _ => None,
        })
        .expect_err("refused");
        assert!(
            refused.to_string().contains("not spoken to in the clear"),
            "{refused}"
        );
        assert!(DockerApi::connect_to("ssh://daemon", &|_| None).is_err());
        assert_eq!(
            encode("anchore/syft@sha256:ab"),
            "anchore%2Fsyft%40sha256%3Aab"
        );
    }
}
