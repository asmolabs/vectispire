//! Sends a request to the address the guard checked, and to no other — Java's `PinnedHttpSender` and
//! `OutboundPost`.
//!
//! **The window this closes.** The guard resolves a name to decide whether the policy allows it. A
//! client then given the same *name* resolves it a second time, and between the two lookups the answer
//! can change: a name whose TTL is one second answers with a public address while the settings page is
//! saved, and with `169.254.169.254` when the request is made. That is DNS rebinding, and the only place
//! it can be closed is where the socket is opened: here, a resolver per request that knows the checked
//! name and its checked addresses and **refuses every other name** — not a fallback to the system's.
//!
//! **The name still travels.** Only the lookup is replaced: the URL keeps its host, so `Host`, SNI and
//! the certificate's verification against that name are unchanged.
//!
//! **An address literal is never resolved** — hyper connects to it directly, past any resolver. So the
//! host the HTTP client reads from the URL is held against the one the guard read before anything is
//! sent: the two parsers (Java's `URI`, rebuilt in the domain, and the WHATWG one) must agree on the
//! host, or nothing leaves. A parser differential is how an SSRF filter is usually walked around.
//!
//! **One client per request**, as in Java: a pooled client would hand a later request a socket opened
//! for an earlier check, and "we checked this destination" would become "we checked it once".

use crate::outbound::OutboundGuard;
use crate::send::{JsonPost, JsonRequest, SendError, Sent};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use vectispire_domain::outbound::{Destination, Policy};
use vectispire_domain::pinned_ca::PinnedCa;

/// What an answer may weigh when the caller names no ceiling of its own: 4 MiB — Java's
/// `DEFAULT_MAX_BODY_BYTES`. Every answer read here is a small JSON document; a body read whole could
/// be gigabytes from whoever an administrator was persuaded to point a setting at.
pub const DEFAULT_MAX_BODY_BYTES: u64 = 4 * 1024 * 1024;

/// How much longer than its timeout a whole exchange may last. The read timeout bounds each read, not
/// the exchange: a server sending one byte just inside it, again and again, would hold the caller for
/// as long as it liked.
pub(crate) const DEADLINE_IN_TIMEOUTS: u32 = 2;

/// A webhook's and a tracker's bound — Java's `OutboundPost.TIMEOUT`: a destination that has not
/// answered in ten seconds is one to retry, not to wait on.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

/// Sent when the caller names none. Java's client sends its own (`Apache-HttpClient/…`); an API that
/// refuses an anonymous agent (GitHub's) refuses a request without one.
const AGENT: &str = concat!("Vectispire/", env!("CARGO_PKG_VERSION"));

/// The verbs a caller has a use for: a tracker closes a ticket by `PATCH` (ServiceNow) or `PUT`
/// (GitLab), never by a `POST` inferred from a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
}

impl From<Method> for reqwest::Method {
    fn from(method: Method) -> Self {
        match method {
            Method::Get => Self::GET,
            Method::Post => Self::POST,
            Method::Put => Self::PUT,
            Method::Patch => Self::PATCH,
        }
    }
}

/// One exchange with a destination the guard has checked.
#[derive(Debug, Clone)]
pub struct Exchange<'a> {
    pub method: Method,
    /// What the guard answered — its addresses are the only ones connected to.
    pub destination: &'a Destination,
    pub headers: &'a [(String, String)],
    /// Sent as `application/json` unless a header says otherwise; ignored for a `GET`.
    pub body: Option<&'a str>,
    /// The connection's and each read's; the whole exchange gets [`DEADLINE_IN_TIMEOUTS`] of them.
    pub timeout: Duration,
    pub label: &'a str,
    /// An answer longer than this fails the call and is not read further.
    pub max_body_bytes: u64,
}

/// An answer, whatever its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// Read as UTF-8, an invalid sequence replaced.
    pub body: String,
    /// Every header, its name in lower case, in the order received — a forge's token expiry, its rate
    /// limit and its next page are said there.
    pub headers: Vec<(String, String)>,
}

impl Response {
    /// The first value of a header, by name in any case.
    #[must_use]
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(found, _)| found.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Every value of a header joined by commas, as one list-valued header reads — `Link` split over lines.
    #[must_use]
    pub(crate) fn joined(&self, name: &str) -> Option<String> {
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(found, _)| found.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect();
        (!values.is_empty()).then(|| values.join(","))
    }
}

/// Opens the connection to the checked addresses only, follows no redirect, retries nothing, uses no
/// proxy, and reads a bounded answer within a deadline.
#[derive(Debug, Clone, Copy, Default)]
pub struct PinnedSender;

impl PinnedSender {
    /// Sends, and answers the status with the body.
    ///
    /// # Errors
    /// [`SendError::Transport`] for anything that is not an answer: a destination with no checked
    /// address, a host the guard did not check, the connection, the TLS handshake, a read timeout, an
    /// exchange past its deadline, an answer past the ceiling. A non-2xx status is an answer, not an
    /// error, here.
    pub async fn send(&self, exchange: Exchange<'_>) -> Result<Response, SendError> {
        self.send_trusting(exchange, &[]).await
    }

    /// [`Self::send`], the server's certificate verified against `roots` **instead of** the webpki roots,
    /// never beside them — Java's `send(…, Optional<PinnedCa> trust)`: a destination's pinned CA (built by
    /// [`trust_of`]), or the real-socket tests' authority. Empty: the webpki roots. The name is verified
    /// either way: a pinned CA changes whom to trust, never whether the host is checked.
    ///
    /// # Errors
    /// As [`Self::send`].
    pub(crate) async fn send_trusting(
        &self,
        exchange: Exchange<'_>,
        roots: &[reqwest::Certificate],
    ) -> Result<Response, SendError> {
        let label = exchange.label;
        let transport = |reason: String| SendError::Transport {
            label: label.to_owned(),
            reason,
        };
        let destination = exchange.destination;
        if destination.addresses.is_empty() {
            // **Refused rather than sent unpinned.** The guard tolerates a name it could not resolve
            // under a policy that only refuses private addresses; here there is nothing to pin to, and
            // letting the client resolve the name would make the check decide nothing.
            return Err(transport(format!(
                "the host {} does not resolve, so no checked address exists to send to.",
                destination.host
            )));
        }
        let url = reqwest::Url::parse(&destination.url).map_err(|e| transport(e.to_string()))?;
        let pin =
            Pinned::of(&url, destination).map_err(|unchecked| transport(unchecked.sentence()))?;
        let client = client(pin, exchange.timeout, roots).map_err(|e| transport(describe(e)))?;
        let request = request(&client, url, &exchange).map_err(transport)?;

        let deadline = exchange.timeout.saturating_mul(DEADLINE_IN_TIMEOUTS);
        // Dropping the future at the deadline drops the connection with it: a read blocked on a
        // trickling server ends, and nothing is drained.
        tokio::time::timeout(deadline, read(&client, request, exchange.max_body_bytes))
            .await
            .map_err(|_| {
                transport(format!(
                    "no complete answer within {} s; the request was abandoned.",
                    deadline.as_secs()
                ))
            })?
            .map_err(transport)
    }
}

/// `OutboundPost`: every JSON POST checked by the guard **at every send**, then pinned. What the state
/// holds as its [`JsonPost`].
#[derive(Debug, Clone)]
pub struct OutboundPost {
    guard: OutboundGuard,
    sender: PinnedSender,
    timeout: Duration,
}

impl OutboundPost {
    #[must_use]
    pub const fn new(guard: OutboundGuard) -> Self {
        Self::with_timeout(guard, TIMEOUT)
    }

    /// For a destination whose normal answer takes longer than a webhook's — or a test's shorter one.
    #[must_use]
    pub const fn with_timeout(guard: OutboundGuard, timeout: Duration) -> Self {
        Self {
            guard,
            sender: PinnedSender,
            timeout,
        }
    }

    /// The guard's question, asked on a blocking thread: it may resolve names.
    async fn check(&self, request: &JsonRequest<'_>) -> Result<Destination, SendError> {
        checked(&self.guard, request.url, request.policy, request.label).await
    }
}

/// The guard's question, asked on a blocking thread: it may resolve names.
async fn checked(
    guard: &OutboundGuard,
    url: &str,
    policy: Policy,
    label: &str,
) -> Result<Destination, SendError> {
    let guard = Arc::clone(guard);
    let owned = url.to_owned();
    let checked = tokio::task::spawn_blocking(move || guard.validate(&owned, policy, ""))
        .await
        .map_err(|e| SendError::Transport {
            label: label.to_owned(),
            reason: format!("the destination could not be checked ({e})."),
        })?;
    // The guard's label is `&'static str`; a request's is not. The reason is the guard's, the
    // sentence `UnsafeUrlException`'s: `label: reason`.
    checked.map_err(|refused| SendError::Refused(format!("{label}: {}", refused.reason)))
}

/// `OutboundJson.get`: a JSON document fetched through the same door — the guard asked at every call,
/// the connection pinned, no redirect, bounded in time and size — for the catalogues Vectispire reads
/// (end of life today).
#[derive(Debug, Clone)]
pub struct OutboundJson {
    guard: OutboundGuard,
    sender: PinnedSender,
    timeout: Duration,
}

impl OutboundJson {
    #[must_use]
    pub(crate) const fn new(guard: OutboundGuard) -> Self {
        Self::with_timeout(guard, TIMEOUT)
    }

    /// A test's shorter bound.
    #[must_use]
    pub const fn with_timeout(guard: OutboundGuard, timeout: Duration) -> Self {
        Self {
            guard,
            sender: PinnedSender,
            timeout,
        }
    }

    /// Fetches a JSON document of at most [`DEFAULT_MAX_BODY_BYTES`].
    ///
    /// **404 is `Ok(None)`, not a failure**: "this product is not in the catalogue" is an answer. Every
    /// other status outside 2xx is an error — a caller that swallowed it would read an outage as an empty
    /// catalogue.
    ///
    /// # Errors
    /// [`SendError::Refused`] when the guard refuses the URL, [`SendError::Status`] for a status other
    /// than 2xx and 404, [`SendError::Transport`] for no answer, or a 2xx that is not one JSON document.
    pub async fn get(
        &self,
        url: &str,
        policy: Policy,
        label: &str,
    ) -> Result<Option<serde_json::Value>, SendError> {
        self.get_bounded(url, policy, label, DEFAULT_MAX_BODY_BYTES)
            .await
    }

    /// [`Self::get`], for a document larger than an ordinary answer.
    ///
    /// # Errors
    /// As [`Self::get`].
    pub(crate) async fn get_bounded(
        &self,
        url: &str,
        policy: Policy,
        label: &str,
        max_body_bytes: u64,
    ) -> Result<Option<serde_json::Value>, SendError> {
        let destination = checked(&self.guard, url, policy, label).await?;
        let response = self
            .sender
            .send(Exchange {
                method: Method::Get,
                destination: &destination,
                headers: &[("Accept".to_owned(), "application/json".to_owned())],
                body: None,
                timeout: self.timeout,
                label,
                max_body_bytes,
            })
            .await?;
        match response.status {
            404 => Ok(None),
            200..=299 => serde_json::from_str(&response.body)
                .map(Some)
                // Jackson's `readTree` reads an empty answer as no document and stops after the first
                // value; refused here, which makes the caller's step absent rather than examined.
                .map_err(|unreadable| SendError::Transport {
                    label: label.to_owned(),
                    reason: format!("the answer is not JSON ({unreadable})."),
                }),
            status => Err(SendError::Status {
                label: label.to_owned(),
                status,
                rate_limited: status == 429,
            }),
        }
    }
}

/// One call through the outbound door — any verb, the caller's headers — whatever answers: what a tracker
/// and a forge are spoken to with, a `401` or a `404` meaning something of their own there. Java's
/// `OutboundPost.send` and `OutboundJson.answer`.
#[derive(Debug, Clone)]
pub(crate) struct Call<'a> {
    pub method: Method,
    pub url: &'a str,
    pub policy: Policy,
    /// What the destination is, in every refusal and log line: "GitLab", "Jira".
    pub label: &'a str,
    pub headers: &'a [(String, String)],
    /// A JSON body; ignored for a `GET`.
    pub body: Option<&'a str>,
    /// The destination's pinned CA — the tracker's, a forge connection's —, trusted for this call **in place
    /// of** the public CAs; `None` for the webpki roots.
    pub trust: Option<&'a PinnedCa>,
}

/// A pinned CA's certificates as the TLS stack takes them — Java's `tlsTrusting`, built per call like the
/// client: a cached one would outlive the CA an administrator has just replaced.
///
/// # Errors
/// [`SendError::Transport`] when a certificate the domain read is refused by the TLS stack — Java's "the pinned
/// CA could not be loaded".
pub(crate) fn trust_of(ca: &PinnedCa, label: &str) -> Result<Vec<reqwest::Certificate>, SendError> {
    ca.anchors()
        .iter()
        .map(|anchor| reqwest::Certificate::from_der(&anchor.der))
        .collect::<reqwest::Result<Vec<_>>>()
        .map_err(|unusable| SendError::Transport {
            label: label.to_owned(),
            reason: format!(
                "the pinned CA could not be loaded ({}).",
                unusable.without_url()
            ),
        })
}

/// The door every call to a tracker or a forge goes through: the guard asked at **every** call — a name may
/// resolve elsewhere since it was saved — the connection pinned to the addresses it checked, no redirect, no
/// proxy, bounded in time and size. A refusal of the guard is [`SendError::Refused`], nothing sent.
#[derive(Debug, Clone)]
pub struct OutboundHttp {
    guard: OutboundGuard,
    sender: PinnedSender,
    timeout: Duration,
    /// The real-socket tests' authority; `None` — the webpki roots — in every deployment.
    root: Option<reqwest::Certificate>,
}

impl OutboundHttp {
    #[must_use]
    pub const fn new(guard: OutboundGuard) -> Self {
        Self::with_timeout(guard, TIMEOUT)
    }

    /// A test's shorter bound.
    #[must_use]
    pub(crate) const fn with_timeout(guard: OutboundGuard, timeout: Duration) -> Self {
        Self {
            guard,
            sender: PinnedSender,
            timeout,
            root: None,
        }
    }

    /// The door with the server's certificate verified against `root_pem` alone — for the tests that stand
    /// up a forge or a tracker over TLS on 127.0.0.1. Nothing in a deployment builds one.
    ///
    /// # Errors
    /// The PEM is not a certificate.
    pub fn trusting(guard: OutboundGuard, root_pem: &str) -> reqwest::Result<Self> {
        Ok(Self {
            root: Some(reqwest::Certificate::from_pem(root_pem.as_bytes())?),
            ..Self::new(guard)
        })
    }

    /// Sends the call and answers whatever status came back.
    ///
    /// # Errors
    /// [`SendError::Refused`] when the guard refuses the URL, [`SendError::Transport`] for no answer.
    pub(crate) async fn call(&self, call: Call<'_>) -> Result<Response, SendError> {
        let destination = checked(&self.guard, call.url, call.policy, call.label).await?;
        // The destination's own CA first; the test authority only where none is pinned.
        let roots = match call.trust {
            Some(ca) => trust_of(ca, call.label)?,
            None => self.root.iter().cloned().collect(),
        };
        self.sender
            .send_trusting(
                Exchange {
                    method: call.method,
                    destination: &destination,
                    headers: call.headers,
                    body: call.body,
                    timeout: self.timeout,
                    label: call.label,
                    max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                },
                &roots,
            )
            .await
    }
}

impl JsonPost for OutboundPost {
    fn post_json<'a>(
        &'a self,
        request: JsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        Box::pin(async move {
            let destination = self.check(&request).await?;
            let response = self
                .sender
                .send(Exchange {
                    method: Method::Post,
                    destination: &destination,
                    headers: request.headers,
                    body: Some(request.body),
                    timeout: self.timeout,
                    label: request.label,
                    max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                })
                .await?;
            if (200..300).contains(&response.status) {
                Ok(response.body)
            } else {
                Err(SendError::Status {
                    label: request.label.to_owned(),
                    status: response.status,
                    // 429 only: GitHub's 403 over its limit is told apart by headers `Response` does
                    // not carry yet (Java reads `x-ratelimit-remaining` and `retry-after`).
                    rate_limited: response.status == 429,
                })
            }
        })
    }
}

/// The one name this request may resolve, and what it resolves to.
#[derive(Debug, Clone)]
struct Pinned {
    host: String,
    addresses: Vec<IpAddr>,
}

/// A host the guard did not check — what a redirect somebody re-enabled, a rewritten URL or two
/// parsers disagreeing look like from here.
#[derive(Debug, Clone)]
struct UncheckedHost {
    requested: String,
    checked: String,
}

impl UncheckedHost {
    /// Java's: `the request tried to reach a host that was never checked (… was not the checked host (…)).`
    fn sentence(&self) -> String {
        format!("the request tried to reach a host that was never checked ({self}).")
    }
}

impl fmt::Display for UncheckedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} was not the checked host ({})",
            self.requested, self.checked
        )
    }
}

impl std::error::Error for UncheckedHost {}

impl Pinned {
    /// The host as the HTTP client reads it, held against the one the guard read. A literal is
    /// connected to without any resolver, so it must be the guard's literal and one of its addresses.
    fn of(url: &reqwest::Url, destination: &Destination) -> Result<Self, UncheckedHost> {
        let read = url.host_str().unwrap_or_default();
        let unchecked = || UncheckedHost {
            requested: read.to_owned(),
            checked: destination.host.clone(),
        };
        let bare = read
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(read);
        let agrees = match bare.parse::<IpAddr>() {
            Ok(literal) => {
                destination
                    .host
                    .parse::<IpAddr>()
                    .is_ok_and(|checked| checked.to_canonical() == literal.to_canonical())
                    && destination
                        .addresses
                        .iter()
                        .any(|a| a.to_canonical() == literal.to_canonical())
            }
            Err(_) => !bare.is_empty() && bare.eq_ignore_ascii_case(&destination.host),
        };
        if !agrees {
            return Err(unchecked());
        }
        Ok(Self {
            host: bare.to_owned(),
            addresses: destination.addresses.clone(),
        })
    }
}

impl reqwest::dns::Resolve for Pinned {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let answer: Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> =
            if name.as_str().eq_ignore_ascii_case(&self.host) {
                // Port 0: the client puts the URL's own, or the scheme's.
                let addresses: Vec<SocketAddr> = self
                    .addresses
                    .iter()
                    .map(|&address| SocketAddr::new(address, 0))
                    .collect();
                Ok(Box::new(addresses.into_iter()))
            } else {
                Err(Box::new(UncheckedHost {
                    requested: name.as_str().to_owned(),
                    checked: self.host.clone(),
                }))
            };
        Box::pin(std::future::ready(answer))
    }
}

fn client(
    pin: Pinned,
    timeout: Duration,
    roots: &[reqwest::Certificate],
) -> reqwest::Result<reqwest::Client> {
    // A pinned CA replaces the public roots — never added beside them: a certificate some public CA issued
    // for the server's name must not pass.
    let builder = if roots.is_empty() {
        reqwest::Client::builder()
    } else {
        roots.iter().cloned().fold(
            reqwest::Client::builder().tls_built_in_root_certs(false),
            reqwest::ClientBuilder::add_root_certificate,
        )
    };
    builder
        .dns_resolver(Arc::new(pin))
        // **Redirects refused, not followed.** A guard that checks a URL and then follows a 302 has
        // checked nothing; and a `Location` naming an address literal would pass no resolver at all.
        .redirect(reqwest::redirect::Policy::none())
        // No retry of the client's own: a caller that retries says how, outside this call's bounds.
        .retry(reqwest::retry::never())
        // `HTTP_PROXY` read from the environment would send the request somewhere nobody checked.
        .no_proxy()
        .connect_timeout(timeout)
        .read_timeout(timeout)
        .pool_max_idle_per_host(0)
        .build()
}

fn request(
    client: &reqwest::Client,
    url: reqwest::Url,
    exchange: &Exchange<'_>,
) -> Result<reqwest::Request, String> {
    let mut headers = HeaderMap::new();
    for (name, value) in exchange.headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| format!("the header name {name:?} cannot be sent."))?;
        let value = HeaderValue::from_str(value)
            .map_err(|_| format!("the value of the header {name} cannot be sent."))?;
        headers.append(name, value);
    }
    // The caller's header wins, as Apache's client lets an explicit one win over the entity's.
    if !headers.contains_key(USER_AGENT) {
        headers.insert(USER_AGENT, HeaderValue::from_static(AGENT));
    }
    let mut builder = client.request(exchange.method.into(), url);
    if let (Some(body), false) = (exchange.body, exchange.method == Method::Get) {
        if !headers.contains_key(CONTENT_TYPE) {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=UTF-8"),
            );
        }
        builder = builder.body(body.to_owned());
    }
    builder.headers(headers).build().map_err(describe)
}

/// The answer, its body read up to the ceiling and no further. Nothing is sized from a declared
/// `Content-Length`: the buffer grows with what arrives, and at the ceiling the response is dropped —
/// with its connection, never drained.
async fn read(
    client: &reqwest::Client,
    request: reqwest::Request,
    max_body_bytes: u64,
) -> Result<Response, String> {
    let mut response = client.execute(request).await.map_err(describe)?;
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        let within = u64::try_from(body.len().saturating_add(chunk.len()))
            .is_ok_and(|length| length <= max_body_bytes);
        if !within {
            return Err(format!(
                "the answer is larger than {max_body_bytes} bytes and was not read further."
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Response {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
        headers,
    })
}

/// What went wrong, without the URL's path or credentials: reqwest's own sentence names the whole URL,
/// and a webhook's URL is often its credential (Slack's, Teams'). Phrased as the JDK and Apache's client
/// phrase the same failures where they reach an operator — `Read timed out`, `Connect to … failed: …` —
/// with the innermost cause (the system's) rather than every wrapper's.
fn describe(error: reqwest::Error) -> String {
    let mut source = std::error::Error::source(&error);
    let mut innermost = None;
    while let Some(cause) = source {
        if let Some(unchecked) = cause.downcast_ref::<UncheckedHost>() {
            return unchecked.sentence();
        }
        innermost = Some(cause.to_string());
        source = cause.source();
    }
    let origin = error.url().map(|url| {
        format!(
            "{}://{}:{}",
            url.scheme(),
            url.host_str().unwrap_or_default(),
            url.port_or_known_default().unwrap_or_default()
        )
    });
    match (error.is_timeout(), error.is_connect(), origin) {
        (true, true, Some(origin)) => format!("Connect to {origin} failed: Connect timed out"),
        (true, _, _) => "Read timed out".to_owned(),
        (false, true, Some(origin)) => format!(
            "Connect to {origin} failed: {}",
            innermost.as_deref().unwrap_or("the connection failed")
        ),
        _ => innermost.unwrap_or_else(|| error.without_url().to_string()),
    }
}

/// `OutboundDownload.get`: a file's bytes through the same door — the guard asked before each hop, the
/// connection pinned to what it checked, bounded in size and time — and **one redirect, to the same origin,
/// at most**: FIRST's stable address answers with one to the day's dated file. A redirect elsewhere is
/// refused, never followed: a guard that checks a URL and then follows a 302 has checked nothing.
#[derive(Debug, Clone)]
pub(crate) struct OutboundDownload {
    guard: OutboundGuard,
    timeout: Duration,
}

impl OutboundDownload {
    #[must_use]
    pub(crate) const fn new(guard: OutboundGuard, timeout: Duration) -> Self {
        Self { guard, timeout }
    }

    /// The file, or `None` when the destination answers 404 — absent, which a caller needing the file
    /// reads as a failure of its own.
    ///
    /// # Errors
    /// [`SendError::Refused`] when the guard refuses a hop, [`SendError::Status`] for another status or a
    /// redirect it does not follow, [`SendError::Transport`] for no answer or one past `max_bytes`.
    pub(crate) async fn get(
        &self,
        url: &str,
        policy: Policy,
        label: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, SendError> {
        let mut current = url.to_owned();
        for hop in 0..2 {
            let destination = checked(&self.guard, &current, policy, label).await?;
            let transport = |reason: String| SendError::Transport {
                label: label.to_owned(),
                reason,
            };
            if destination.addresses.is_empty() {
                return Err(transport(format!(
                    "the host {} does not resolve, so no checked address exists to send to.",
                    destination.host
                )));
            }
            let parsed =
                reqwest::Url::parse(&destination.url).map_err(|e| transport(e.to_string()))?;
            let pin = Pinned::of(&parsed, &destination)
                .map_err(|unchecked| transport(unchecked.sentence()))?;
            let client = client(pin, self.timeout, &[]).map_err(|e| transport(describe(e)))?;
            let exchange = Exchange {
                method: Method::Get,
                destination: &destination,
                headers: &[],
                body: None,
                timeout: self.timeout,
                label,
                max_body_bytes: max_bytes,
            };
            let request = request(&client, parsed.clone(), &exchange).map_err(transport)?;
            let deadline = self.timeout.saturating_mul(DEADLINE_IN_TIMEOUTS);
            let (status, location, body) =
                tokio::time::timeout(deadline, read_bytes(&client, request, max_bytes))
                    .await
                    .map_err(|_| {
                        transport(format!(
                            "no complete answer within {} s; the request was abandoned.",
                            deadline.as_secs()
                        ))
                    })?
                    .map_err(transport)?;
            match status {
                200..=299 => return Ok(Some(body)),
                404 => return Ok(None),
                301 | 302 | 303 | 307 | 308 if hop == 0 => {
                    let next = location
                        .and_then(|l| parsed.join(&l).ok())
                        .filter(|next| next.origin() == parsed.origin())
                        .ok_or_else(|| SendError::Status {
                            label: label.to_owned(),
                            status,
                            rate_limited: false,
                        })?;
                    current = next.to_string();
                }
                _ => {
                    return Err(SendError::Status {
                        label: label.to_owned(),
                        status,
                        rate_limited: status == 429,
                    });
                }
            }
        }
        // Never reached: the second hop answers or refuses its redirect above.
        Err(SendError::Transport {
            label: label.to_owned(),
            reason: "more than one redirect.".to_owned(),
        })
    }
}

/// One binary POST through the same door — the guard asked at the call, the connection pinned to what it
/// checked, no redirect, no proxy, bounded in size and time — and its 2xx answer's bytes. What an RFC 3161
/// time-stamp request is (`crate::audit_anchoring`): DER both ways, which the JSON doors would mangle.
#[derive(Debug, Clone)]
pub(crate) struct OutboundBinary {
    guard: OutboundGuard,
    timeout: Duration,
}

impl OutboundBinary {
    #[must_use]
    pub(crate) const fn new(guard: OutboundGuard, timeout: Duration) -> Self {
        Self { guard, timeout }
    }

    /// Posts `body` as `content_type` and answers the 2xx body, at most `max_bytes`.
    ///
    /// # Errors
    /// [`SendError::Refused`] when the guard refuses the URL, [`SendError::Status`] for a status outside 2xx
    /// (a redirect included: never followed), [`SendError::Transport`] for no answer or one past `max_bytes`.
    pub(crate) async fn post(
        &self,
        url: &str,
        policy: Policy,
        label: &str,
        (content_type, accept): (&str, &str),
        body: &[u8],
        max_bytes: u64,
    ) -> Result<Vec<u8>, SendError> {
        let destination = checked(&self.guard, url, policy, label).await?;
        let transport = |reason: String| SendError::Transport {
            label: label.to_owned(),
            reason,
        };
        if destination.addresses.is_empty() {
            return Err(transport(format!(
                "the host {} does not resolve, so no checked address exists to send to.",
                destination.host
            )));
        }
        let parsed = reqwest::Url::parse(&destination.url).map_err(|e| transport(e.to_string()))?;
        let pin = Pinned::of(&parsed, &destination)
            .map_err(|unchecked| transport(unchecked.sentence()))?;
        let client = client(pin, self.timeout, &[]).map_err(|e| transport(describe(e)))?;
        let request = client
            .post(parsed)
            .header(CONTENT_TYPE, content_type)
            .header(reqwest::header::ACCEPT, accept)
            .header(USER_AGENT, AGENT)
            .body(body.to_vec())
            .build()
            .map_err(|e| transport(describe(e)))?;
        let deadline = self.timeout.saturating_mul(DEADLINE_IN_TIMEOUTS);
        let (status, _, answer) =
            tokio::time::timeout(deadline, read_bytes(&client, request, max_bytes))
                .await
                .map_err(|_| {
                    transport(format!(
                        "no complete answer within {} s; the request was abandoned.",
                        deadline.as_secs()
                    ))
                })?
                .map_err(transport)?;
        if (200..300).contains(&status) {
            Ok(answer)
        } else {
            Err(SendError::Status {
                label: label.to_owned(),
                status,
                rate_limited: status == 429,
            })
        }
    }
}

/// [`read`], the body kept as bytes and the `Location` header with it.
async fn read_bytes(
    client: &reqwest::Client,
    request: reqwest::Request,
    max_body_bytes: u64,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let mut response = client.execute(request).await.map_err(describe)?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        let within = u64::try_from(body.len().saturating_add(chunk.len()))
            .is_ok_and(|length| length <= max_body_bytes);
        if !within {
            return Err(format!(
                "the answer is larger than {max_body_bytes} bytes and was not read further."
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, location, body))
}

impl From<vectispire_domain::pinned_ca::Refused> for crate::error::ApiError {
    /// Java's `InvalidInputException`: worded for whoever pasted the CA, a 400.
    fn from(refused: vectispire_domain::pinned_ca::Refused) -> Self {
        Self::bad_request(refused.0)
    }
}
