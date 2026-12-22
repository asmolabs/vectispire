//! The Kubernetes API, the calls the executor makes — Java's `KubernetesApi`, `ExecChannels` and
//! `ClusterApiAddress`. HTTPS only, the cluster's own CA, the service account's token read for every
//! call (it is rotated on disk), no redirect followed.
//!
//! **`exec` speaks `v5.channel.k8s.io`** (Kubernetes 1.30+): each WebSocket message is one channel's —
//! 0 stdin, 1 stdout, 2 stderr, 3 the command's status — and v5 closes the standard input with
//! `[255, 0]`, so a `tar -x` sees its end. An exec whose end was not reported is a failure, never an exit
//! code of 0.

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use vectispire_domain::json_tree::JsonNode;

pub const EXEC_PROTOCOL: &str = "v5.channel.k8s.io";
const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const STDIN_CHUNK: usize = 64 * 1024;
const STDERR_BYTES: usize = 64 * 1024;
const STATUS_BYTES: usize = 64 * 1024;
/// The cluster's own service, which `KUBERNETES_SERVICE_HOST` must resolve within.
pub const SERVICE_NAME: &str = "kubernetes.default.svc";

/// What the API server refused, or why it could not be asked — Java's `KubernetesException`, its status
/// kept so a caller tells RBAC's refusal from an admission's by the number and the words the API wrote.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct KubernetesError {
    pub message: String,
    /// The HTTP status, `0` when none was answered.
    pub status: u16,
}

impl KubernetesError {
    fn new(message: impl Into<String>, status: u16) -> Self {
        Self {
            message: message.into(),
            status,
        }
    }
}

/// One API server.
#[derive(Clone)]
pub struct KubernetesApi {
    host: String,
    port: u16,
    name: rustls::pki_types::ServerName<'static>,
    tls: tokio_rustls::TlsConnector,
    /// Read for every call: the kubelet rotates it on disk.
    token: PathBuf,
}

impl std::fmt::Debug for KubernetesApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KubernetesApi(https://{}:{})", self.host, self.port)
    }
}

/// The outcome of one `exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub exit_code: i32,
    /// Standard output passed its ceiling: what was read is not the whole, and the exit code unknown.
    pub over_ceiling: bool,
}

/// Where an exec's standard output goes: kept in memory, or written to a file as it arrives.
#[derive(Debug)]
pub enum Sink<'a> {
    Memory,
    File(&'a mut tokio::fs::File),
}

/// The API server as this pod is told it, **checked before the token is sent there**: a variable of that
/// name in the pod's spec replaces the kubelet's, so `KUBERNETES_SERVICE_HOST` must resolve within the
/// The Kubernetes API client could not start inside the cluster or configure TLS from the mount.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KubernetesStartError(pub String);

/// addresses of the cluster's own service, and its port be a port.
///
/// # Errors
/// Not in a pod, or an address that is not the API server's.
pub async fn cluster_address(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(String, u16), KubernetesStartError> {
    let (Some(host), Some(port)) = (
        env("KUBERNETES_SERVICE_HOST").filter(|h| !h.trim().is_empty()),
        env("KUBERNETES_SERVICE_PORT").filter(|p| !p.trim().is_empty()),
    ) else {
        return Err(KubernetesStartError("The Kubernetes executor runs in a pod: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set.".to_owned()));
    };
    let host = host.trim().to_owned();
    let port = port.trim().to_owned();
    let number = port.parse::<u16>().ok().filter(|&p| p >= 1).ok_or_else(|| {
        KubernetesStartError(format!("KUBERNETES_SERVICE_PORT ({port}) is not a port number. The agent does not start: a variable of that name in the pod's spec replaces the kubelet's — remove it from agents.extraEnv."))
    })?;
    let resolve = |name: String, refusal: String| async move {
        let found: Vec<IpAddr> = tokio::net::lookup_host((name.as_str(), number))
            .await
            .map(|addresses| addresses.map(|a| a.ip()).collect())
            .unwrap_or_default();
        if found.is_empty() {
            Err(KubernetesStartError(format!(
                "{refusal}. The agent does not start."
            )))
        } else {
            Ok(found)
        }
    };
    let service = resolve(
        SERVICE_NAME.to_owned(),
        format!("the cluster's DNS does not answer for {SERVICE_NAME}, which the agent checks the API server's address against"),
    )
    .await?;
    let bare = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let named = resolve(
        bare.clone(),
        format!("KUBERNETES_SERVICE_HOST ({host}) does not resolve"),
    )
    .await?;
    if !named.iter().all(|address| service.contains(address)) {
        let text = |addresses: &[IpAddr]| {
            addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Err(KubernetesStartError(format!(
            "KUBERNETES_SERVICE_HOST ({host}, resolving to {}) is not the address of the cluster's API server, {SERVICE_NAME} ({}). The agent does not send its service account's token there and does not start: a variable of that name in the pod's spec replaces the kubelet's — remove it from agents.extraEnv.",
            text(&named),
            text(&service)
        )));
    }
    Ok((bare, number))
}

impl KubernetesApi {
    /// The API server this pod runs under, its CA and token from the service account's mount.
    ///
    /// # Errors
    /// Not in a pod, an address that is not the API server's, or a CA that cannot be read.
    pub async fn in_cluster(
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, KubernetesStartError> {
        let (host, port) = cluster_address(env).await?;
        let account = Path::new(SERVICE_ACCOUNT);
        Self::new(&host, port, &account.join("ca.crt"), account.join("token"))
    }

    /// The API server at `host:port`, trusted through the authority in `ca` alone, called with the token
    /// read from `token` at every call. [`Self::in_cluster`] is this with the pod's own; the k3s suite
    /// (`tests/kubernetes.rs`) calls it with the agent's service account of a cluster in a container.
    ///
    /// # Errors
    /// A CA that cannot be read or holds no certificate, a host TLS cannot check.
    pub fn new(
        host: &str,
        port: u16,
        ca: &Path,
        token: PathBuf,
    ) -> Result<Self, KubernetesStartError> {
        use rustls::pki_types::pem::PemObject;
        let unreadable = |e: String| {
            KubernetesStartError(format!(
                "The API server's authority could not be read from {}: {e}",
                ca.display()
            ))
        };
        let mut roots = rustls::RootCertStore::empty();
        for certificate in rustls::pki_types::CertificateDer::pem_file_iter(ca)
            .map_err(|e| unreadable(e.to_string()))?
        {
            roots
                .add(certificate.map_err(|e| unreadable(e.to_string()))?)
                .map_err(|e| unreadable(e.to_string()))?;
        }
        if roots.is_empty() {
            return Err(unreadable("no certificate in it".to_owned()));
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| unreadable(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| {
            KubernetesStartError(format!(
                "The API server's address {host} is not a name TLS can check: {e}"
            ))
        })?;
        Ok(Self {
            host: host.to_owned(),
            port,
            name,
            tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
            token,
        })
    }

    fn token(&self) -> Result<String, KubernetesError> {
        std::fs::read_to_string(&self.token)
            .map(|token| token.trim().to_owned())
            .map_err(|e| {
                KubernetesError::new(
                    format!("The service account token could not be read: {e}"),
                    0,
                )
            })
    }

    async fn connect(
        &self,
    ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, KubernetesError> {
        let unreachable = |e: std::io::Error| {
            KubernetesError::new(format!("The API server is unreachable: {e}"), 0)
        };
        let stream = tokio::time::timeout(
            Duration::from_secs(15),
            tokio::net::TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await
        .map_err(|_| {
            KubernetesError::new("The API server is unreachable: connection timed out", 0)
        })?
        .map_err(unreachable)?;
        self.tls
            .connect(self.name.clone(), stream)
            .await
            .map_err(unreachable)
    }

    /// One call, its body JSON; a `404` on anything but a creation is `None`.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        expected: &[u16],
    ) -> Result<Option<JsonNode>, KubernetesError> {
        let token = self.token()?;
        let mut request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(http::header::HOST, format!("{}:{}", self.host, self.port))
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(http::header::ACCEPT, "application/json");
        let payload = match body {
            Some(json) => {
                request = request.header(http::header::CONTENT_TYPE, "application/json");
                Bytes::from(json.to_string())
            }
            None => Bytes::new(),
        };
        let request = request
            .body(Full::new(payload))
            .map_err(|e| KubernetesError::new(format!("The request could not be built: {e}"), 0))?;
        let exchange = async {
            let stream = self.connect().await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| {
                        KubernetesError::new(format!("The API server is unreachable: {e}"), 0)
                    })?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let response = sender.send_request(request).await.map_err(|e| {
                KubernetesError::new(format!("The API server is unreachable: {e}"), 0)
            })?;
            let status = response.status().as_u16();
            const MAX_API_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
            let body = http_body_util::Limited::new(response.into_body(), MAX_API_RESPONSE_BYTES)
                .collect()
                .await
                .map(|collected| collected.to_bytes())
                .map_err(|e| {
                    KubernetesError::new(format!("The API server's answer was cut: {e}"), 0)
                })?;
            Ok::<_, KubernetesError>((status, String::from_utf8_lossy(&body).into_owned()))
        };
        let (status, text) = tokio::time::timeout(CALL_TIMEOUT, exchange)
            .await
            .map_err(|_| KubernetesError::new("The API server did not answer in time.", 0))??;
        if expected.contains(&status) {
            let trimmed = text.trim();
            return if trimmed.is_empty() {
                Ok(Some(JsonNode::Null))
            } else {
                JsonNode::read(trimmed).map(Some).map_err(|_| {
                    KubernetesError::new(
                        format!(
                            "The API server answered something that is not JSON: {}",
                            excerpt(&text)
                        ),
                        0,
                    )
                })
            };
        }
        if status == 404 && method != Method::POST {
            return Ok(None);
        }
        Err(KubernetesError::new(
            format!(
                "{method} {} answered HTTP {status}: {}",
                path.split('?').next().unwrap_or(path),
                excerpt(&text)
            ),
            status,
        ))
    }

    /// # Errors
    /// Refused or unreachable.
    pub async fn create_pod(&self, namespace: &str, pod: &Value) -> Result<(), KubernetesError> {
        self.call(Method::POST, &pods_path(namespace)?, Some(pod), &[201])
            .await
            .map(drop)
    }

    /// A creation the API server judges — RBAC, admission, Pod Security — and stores nothing of.
    ///
    /// # Errors
    /// The refusal, with its status.
    pub async fn create_pod_dry_run(
        &self,
        namespace: &str,
        pod: &Value,
    ) -> Result<(), KubernetesError> {
        self.call(
            Method::POST,
            &format!("{}?dryRun=All", pods_path(namespace)?),
            Some(pod),
            &[201, 200],
        )
        .await
        .map(drop)
    }

    /// # Errors
    /// Refused or unreachable.
    pub async fn pod(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<JsonNode>, KubernetesError> {
        self.call(
            Method::GET,
            &format!("{}/{}", pods_path(namespace)?, segment(name)?),
            None,
            &[200],
        )
        .await
    }

    /// # Errors
    /// Refused or unreachable.
    pub async fn pods(
        &self,
        namespace: &str,
        selector: &str,
    ) -> Result<Vec<JsonNode>, KubernetesError> {
        let list = self
            .call(
                Method::GET,
                &format!(
                    "{}?labelSelector={}",
                    pods_path(namespace)?,
                    query(selector)
                ),
                None,
                &[200],
            )
            .await?;
        Ok(match list.as_ref().map(|list| list.path("items")) {
            Some(JsonNode::Array(items)) => items.clone(),
            _ => Vec::new(),
        })
    }

    /// # Errors
    /// Refused or unreachable.
    pub async fn delete_pod(&self, namespace: &str, name: &str) -> Result<(), KubernetesError> {
        self.call(
            Method::DELETE,
            &format!(
                "{}/{}?gracePeriodSeconds=0",
                pods_path(namespace)?,
                segment(name)?
            ),
            None,
            &[200, 202],
        )
        .await
        .map(drop)
    }

    /// # Errors
    /// Refused or unreachable.
    pub async fn delete_pods(
        &self,
        namespace: &str,
        selector: &str,
    ) -> Result<(), KubernetesError> {
        self.call(
            Method::DELETE,
            &format!(
                "{}?gracePeriodSeconds=0&labelSelector={}",
                pods_path(namespace)?,
                query(selector)
            ),
            None,
            &[200, 202],
        )
        .await
        .map(drop)
    }

    /// A container's log, at most `limit` bytes.
    ///
    /// # Errors
    /// Refused or unreachable.
    pub async fn log(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        limit: u64,
    ) -> Result<String, KubernetesError> {
        let path = format!(
            "{}/{}/log?container={}&limitBytes={limit}",
            pods_path(namespace)?,
            segment(pod)?,
            query(container)
        );
        // The log is text, not JSON: read as the call's raw answer.
        let token = self.token()?;
        let request = Request::builder()
            .method(Method::GET)
            .uri(&path)
            .header(http::header::HOST, format!("{}:{}", self.host, self.port))
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Full::new(Bytes::new()))
            .map_err(|e| KubernetesError::new(e.to_string(), 0))?;
        let stream = self.connect().await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| KubernetesError::new(format!("The API server is unreachable: {e}"), 0))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let response = tokio::time::timeout(CALL_TIMEOUT, sender.send_request(request))
            .await
            .map_err(|_| KubernetesError::new("The API server did not answer in time.", 0))?
            .map_err(|e| KubernetesError::new(format!("The API server is unreachable: {e}"), 0))?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned())
            .unwrap_or_default();
        if status != 200 {
            return Err(KubernetesError::new(
                format!(
                    "GET {} answered HTTP {status}: {}",
                    path.split('?').next().unwrap_or(&path),
                    excerpt(&body)
                ),
                status,
            ));
        }
        Ok(body)
    }

    /// Runs `command` in a container, its standard input fed from `stdin` when given, its standard
    /// output kept up to `ceiling` bytes.
    ///
    /// # Errors
    /// The exec could not be opened, broke, did not end in time, or ended with no status.
    #[expect(clippy::too_many_arguments)]
    pub async fn exec(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        command: &[String],
        stdin: Option<tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
        mut sink: Sink<'_>,
        ceiling: u64,
        timeout: Duration,
    ) -> Result<ExecResult, KubernetesError> {
        let mut path = format!(
            "{}/{}/exec?container={}&stdout=true&stderr=true",
            pods_path(namespace)?,
            segment(pod)?,
            query(container)
        );
        if stdin.is_some() {
            path.push_str("&stdin=true");
        }
        for argument in command {
            path.push_str(&format!("&command={}", query(argument)));
        }
        let mut request = format!("wss://{}:{}{path}", authority(&self.host), self.port)
            .into_client_request()
            .map_err(|e| KubernetesError::new(format!("The exec could not be built: {e}"), 0))?;
        let headers = request.headers_mut();
        let bearer = format!("Bearer {}", self.token()?);
        headers.insert(
            http::header::AUTHORIZATION,
            bearer
                .parse()
                .map_err(|_| KubernetesError::new("The token is not a header value.", 0))?,
        );
        headers.insert(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static(EXEC_PROTOCOL),
        );
        let target = format!("{pod}/{container}");
        let run = async {
            let stream = self.connect().await?;
            let (socket, response) = tokio_tungstenite::client_async(request, stream)
                .await
                .map_err(|e| refused_handshake(&target, e))?;
            let spoken = response
                .headers()
                .get(http::header::SEC_WEBSOCKET_PROTOCOL)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            if spoken != EXEC_PROTOCOL {
                return Err(KubernetesError::new(
                    format!(
                        "The API server does not speak {EXEC_PROTOCOL} (it answered \"{spoken}\"): Kubernetes 1.30 or later is required."
                    ),
                    0,
                ));
            }
            let (mut writer, mut reader) = socket.split();
            let feeding = async {
                let Some(mut stdin) = stdin else {
                    return Ok::<(), KubernetesError>(());
                };
                while let Some(chunk) = stdin.recv().await {
                    let chunk = chunk.map_err(|e| {
                        KubernetesError::new(
                            format!("The standard input could not be read: {e}"),
                            0,
                        )
                    })?;
                    for piece in chunk.chunks(STDIN_CHUNK) {
                        let mut frame = Vec::with_capacity(piece.len() + 1);
                        frame.push(0);
                        frame.extend_from_slice(piece);
                        writer
                            .send(Message::Binary(frame.into()))
                            .await
                            .map_err(|e| {
                                KubernetesError::new(format!("The exec in {target} broke: {e}"), 0)
                            })?;
                    }
                }
                writer
                    .send(Message::Binary(vec![255, 0].into()))
                    .await
                    .map_err(|e| {
                        KubernetesError::new(format!("The exec in {target} broke: {e}"), 0)
                    })
            };
            let mut stdout = Vec::new();
            let mut written: u64 = 0;
            let mut stderr = Vec::new();
            let mut status = Vec::new();
            let mut over = false;
            let reading = async {
                while let Some(message) = reader.next().await {
                    let message = message.map_err(|e| {
                        KubernetesError::new(format!("The exec in {target} broke: {e}"), 0)
                    })?;
                    let Message::Binary(data) = message else {
                        if matches!(message, Message::Close(_)) {
                            break;
                        }
                        continue;
                    };
                    let Some((&channel, payload)) = data.split_first() else {
                        continue;
                    };
                    match channel {
                        1 => {
                            let room = usize::try_from((ceiling + 1).saturating_sub(written))
                                .unwrap_or(usize::MAX);
                            let kept = &payload[..payload.len().min(room)];
                            match &mut sink {
                                Sink::Memory => stdout.extend_from_slice(kept),
                                Sink::File(file) => file.write_all(kept).await.map_err(|e| {
                                    KubernetesError::new(
                                        format!("The exec's output could not be written: {e}"),
                                        0,
                                    )
                                })?,
                            }
                            written += kept.len() as u64;
                            if written > ceiling {
                                over = true;
                                break;
                            }
                        }
                        2 => {
                            let room = STDERR_BYTES.saturating_sub(stderr.len());
                            stderr.extend_from_slice(&payload[..payload.len().min(room)]);
                        }
                        3 => {
                            let room = STATUS_BYTES.saturating_sub(status.len());
                            status.extend_from_slice(&payload[..payload.len().min(room)]);
                        }
                        _ => {}
                    }
                }
                Ok::<(), KubernetesError>(())
            };
            let (fed, read) = tokio::join!(feeding, reading);
            read?;
            if !over {
                fed?;
            }
            Ok((stdout, stderr, status, over))
        };
        let (stdout, stderr, status, over) =
            tokio::time::timeout(timeout, run).await.map_err(|_| {
                KubernetesError::new(
                    format!(
                        "The exec in {target} did not end within {}s.",
                        timeout.as_secs()
                    ),
                    0,
                )
            })??;
        let stderr = String::from_utf8_lossy(&stderr).into_owned();
        if over {
            return Ok(ExecResult {
                stdout,
                stderr,
                exit_code: -1,
                over_ceiling: true,
            });
        }
        let exit_code = exit_code(&status)?.ok_or_else(|| {
            KubernetesError::new(
                format!(
                    "The exec in {target} ended with no status: the command's end was not reported."
                ),
                0,
            )
        })?;
        Ok(ExecResult {
            stdout,
            stderr,
            exit_code,
            over_ceiling: false,
        })
    }
}

/// The command's exit code from the status channel's document: `Success` is 0, `NonZeroExitCode` its
/// `ExitCode` cause; anything else, the command did not run.
///
/// # Errors
/// A status that is not a document, or a command that did not run.
pub fn exit_code(status: &[u8]) -> Result<Option<i32>, KubernetesError> {
    if status.is_empty() {
        return Ok(None);
    }
    let document = JsonNode::read(&String::from_utf8_lossy(status))
        .map_err(|_| KubernetesError::new("The exec status was not a status document.", 0))?;
    if document.path("status").text() == "Success" {
        return Ok(Some(0));
    }
    if document.path("reason").text() == "NonZeroExitCode"
        && let JsonNode::Array(causes) = document.path("details").path("causes")
        && let Some(code) = causes
            .iter()
            .find(|cause| cause.path("reason").text() == "ExitCode")
            .and_then(|cause| cause.path("message").text().parse::<i32>().ok())
    {
        return Ok(Some(code));
    }
    Err(KubernetesError::new(
        format!(
            "The command did not run: {}",
            document
                .path("message")
                .text_or_none()
                .unwrap_or_else(|| "no message".to_owned())
        ),
        u16::try_from(document.path("code").as_int(0)).unwrap_or(0),
    ))
}

/// An exec the API server refused at the WebSocket handshake, **with its status and its own reason**: the
/// upgrade answered `404` for a pod that is not there, `403` for a Role without `pods/exec`. Read as a
/// failed connection — status 0 and tungstenite's "HTTP error: 404 Not Found" — the refusal was told
/// apart from an unreachable server by nothing, and the API's sentence naming the pod or the verb was
/// lost (found against k3s).
fn refused_handshake(
    target: &str,
    error: tokio_tungstenite::tungstenite::Error,
) -> KubernetesError {
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            let status = response.status().as_u16();
            let body = response
                .body()
                .as_deref()
                .map(|body| excerpt(&String::from_utf8_lossy(body)))
                .unwrap_or_default();
            KubernetesError::new(
                format!("The exec in {target} was refused: HTTP {status}: {body}"),
                status,
            )
        }
        other => KubernetesError::new(format!("The exec in {target} was refused: {other}"), 0),
    }
}

fn authority(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn pods_path(namespace: &str) -> Result<String, KubernetesError> {
    Ok(format!("/api/v1/namespaces/{}/pods", segment(namespace)?))
}

/// A Kubernetes name, or a refusal before it reaches a path.
fn segment(name: &str) -> Result<&str, KubernetesError> {
    let valid = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if valid {
        Ok(name)
    } else {
        Err(KubernetesError::new(
            format!("Not a Kubernetes name: \"{name}\"."),
            0,
        ))
    }
}

/// `URLEncoder.encode(value, UTF_8)`, with `%20` for a space.
fn query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b".-*_".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The API's own `message` when it wrote one, else the body's start.
fn excerpt(text: &str) -> String {
    if let Ok(document) = JsonNode::read(text)
        && let Some(message) = document
            .path("message")
            .text_or_none()
            .filter(|m| !m.is_empty())
    {
        return message;
    }
    text.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exec_status_is_read_as_kubernetes_writes_it() {
        assert_eq!(exit_code(br#"{"status":"Success"}"#), Ok(Some(0)));
        assert_eq!(
            exit_code(br#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"3"}]}}"#),
            Ok(Some(3))
        );
        assert_eq!(exit_code(b""), Ok(None));
        let refused =
            exit_code(br#"{"status":"Failure","message":"container not found","code":500}"#)
                .expect_err("did not run");
        assert_eq!(
            refused.message,
            "The command did not run: container not found"
        );
        assert_eq!(refused.status, 500);
    }

    #[test]
    fn names_and_queries_reach_a_path_only_in_their_shape() {
        assert!(segment("vs-syft-0a1b2c3d4e").is_ok());
        assert!(segment("../x").is_err());
        assert!(segment("Upper").is_err());
        assert_eq!(
            query("vectispire.dev/agent=a b"),
            "vectispire.dev%2Fagent%3Da%20b"
        );
    }

    #[tokio::test]
    async fn a_service_host_that_is_not_the_api_server_s_is_refused() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let outside = cluster_address(&env(&[]))
            .await
            .expect_err("not in a pod")
            .to_string();
        assert!(outside.contains("runs in a pod"), "{outside}");
        let port = cluster_address(&env(&[
            ("KUBERNETES_SERVICE_HOST", "10.43.0.1"),
            ("KUBERNETES_SERVICE_PORT", "x"),
        ]))
        .await
        .expect_err("not a port")
        .to_string();
        assert!(port.contains("is not a port number"), "{port}");
    }
}
