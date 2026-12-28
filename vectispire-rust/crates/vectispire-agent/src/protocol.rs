//! The agent protocol, client side — Java's `AgentProtocol` and `AgentHttp`. **An external contract**:
//! the same paths, bodies, headers and readings of each status, so this agent works against the Java
//! control plane of its contract range as against the Rust one. The wire types are the domain's
//! (`vectispire_domain::api`, `task`, `rules`, `plugins`) — the ones the server reads and writes.
//!
//! Stateless: what the agent remembers between calls (its id, its sealing key's fate, the rule sets it
//! fetched) is the loop's, so each method is one request and one reading of its answer.

use crate::config::AgentConfig;
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use std::time::Duration;
use vectispire_crypto::attestation::{self, Report};
use vectispire_domain::agent::{Executors, concurrency};
use vectispire_domain::api::{
    ExecutorsReport, FailureReportRequest, HelloRequest, HelloResponse, SealingKeyRequest,
};
use vectispire_domain::failure::FailureKind;
use vectispire_domain::plugins::PluginManifest;
use vectispire_domain::plugins::PluginManifestExt;
use vectispire_domain::rules::{RuleSetResponse, StoredFile};
use vectispire_domain::task::{AgentTask, PluginRef};
use vectispire_kernel::secret::Secret;
use vectispire_scanning::executor::{Fetched, Source, SupplyError};

/// What a call could not do. Only [`Self::is_fatal`] ones stop the agent; the rest are a turn lost.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("the control plane refused the agent's key: {0} Check VECTISPIRE_AGENT_TOKEN.")]
    Unauthorized(String),
    #[error("the control plane does not serve this agent's contract: {0}")]
    ContractMismatch(String),
    /// The report's signature was refused (403): the configured signing key is not the pinned one.
    #[error("{0}")]
    AttestationRefused(String),
    /// A delegated credential was withheld (412 on a claim): no verified sealing key is held.
    #[error("{0}")]
    CredentialWithheld(String),
    #[error("{what} (HTTP {status}): {detail}")]
    Refused {
        what: &'static str,
        status: u16,
        detail: String,
    },
    #[error("the control plane's answer to {0} could not be read")]
    Unreadable(&'static str),
    /// The rule set's hash or the plugin reference is not one a path can carry, or the manifest
    /// served is not the one the task named.
    #[error("{0}")]
    Mismatch(String),
    #[error("the control plane could not be reached: {0}")]
    Transport(#[from] reqwest::Error),
    /// The control plane's pinned CA lapsed since the start: nothing is sent until it is replaced.
    #[error("{0} Replace VECTISPIRE_TLS_CA_BUNDLE.")]
    Untrusted(String),
}

impl ProtocolError {
    /// A refused key, a contract gap or a pinned CA that lapsed: none is fixed by looping, and a loop that
    /// logged them as a failed claim would retry a revoked key every ten seconds for ever.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::Unauthorized(_) | Self::ContractMismatch(_) | Self::Untrusted(_)
        )
    }
}

/// What the agent says about itself in its hello.
#[derive(Debug, Clone)]
pub struct Description {
    pub hostname: String,
    pub platform: String,
    pub version: String,
    pub scanner_engine: String,
    /// What its executor can run, as last probed; `None` says nothing, which a control plane serves
    /// as it serves an agent older than the field.
    pub executors: Option<Executors>,
}

/// What became of this process's sealing key announcement (decision 0031) — each asks something
/// different of the operator, and the agent's log says which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealingKeyOutcome {
    /// Verified against the pinned key: delegated credentials are sealed for this process.
    Accepted,
    /// The control plane predates signed sealing keys (404): it seals for the hello's key.
    NotSupported,
    /// No signing key is pinned for this agent (412): it is handed no delegated credential.
    NotPinned,
    /// The signature does not verify against the pinned key (403).
    Refused,
    /// Older than the key the control plane holds (409): this host's clock went back.
    Stale,
    /// Nothing to sign with: no signing key configured.
    Unsignable,
}

/// What became of an executors report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorReport {
    Accepted,
    /// The control plane predates the report (404): it claims for this agent as it always did.
    NotSupported,
    /// Anything else: not recorded, and sent again at the next probe.
    Failed,
}

/// The answer to a poll: a task or none, and the limit the control plane held the claim to.
#[derive(Debug)]
pub struct Claim {
    pub task: Option<AgentTask>,
    /// `None` when the control plane sent no limit — an older one, which applied none either.
    pub max_concurrent: Option<i32>,
}

/// Whether a running scan is still this agent's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lease {
    Held,
    /// Taken over (409): the agent gives up, or its result would overwrite its successor's.
    Lost,
}

/// What became of a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submitted {
    Accepted,
    /// The lease was taken over meanwhile (409): the result was discarded.
    NoLongerYours,
}

/// What became of a failure report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReported {
    /// Back in the queue, the attempt counted; it waits before its next claim.
    Retried,
    /// Failed for good: the failure was permanent, or that was its last attempt.
    Failed,
    /// Not this agent's at that attempt any more (409).
    NotYours,
    /// The control plane predates the report (404): the lease will lapse.
    NotSupported,
}

/// A failure report, before it is written and signed.
#[derive(Debug, Clone)]
pub struct FailureReport<'a> {
    pub scan_id: i64,
    pub attempt: i32,
    /// Already scrubbed of this process's secrets.
    pub reason: &'a str,
    pub kind: FailureKind,
}

/// One answer, read once: its status, its limit header, and its body.
struct Answer {
    status: StatusCode,
    limit: Option<i32>,
    body: bytes::Bytes,
}

impl Answer {
    /// The problem's `detail`, or its `message`, or the first 500 characters of whatever answered — a
    /// proxy's HTML page is information too.
    fn message_or(&self, fallback: &str) -> String {
        let parsed: Option<serde_json::Value> = serde_json::from_slice(&self.body).ok();
        let field = |name: &str| {
            parsed
                .as_ref()
                .and_then(|v| v.get(name))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        field("detail")
            .or_else(|| field("message"))
            .or_else(|| {
                parsed.is_none().then(|| {
                    String::from_utf8_lossy(&self.body)
                        .chars()
                        .take(500)
                        .collect::<String>()
                })
            })
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| fallback.to_owned())
    }

    fn json<T: DeserializeOwned>(&self, what: &'static str) -> Result<T, ProtocolError> {
        serde_json::from_slice(&self.body).map_err(|_| ProtocolError::Unreadable(what))
    }

    /// Java's `refuseIfUnauthorized`: a 401 or a 403 is the key refused.
    fn refuse_if_unauthorized(&self) -> Result<(), ProtocolError> {
        if matches!(
            self.status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(ProtocolError::Unauthorized(
                self.message_or("API key refused."),
            ));
        }
        Ok(())
    }

    /// Java's `refuseIfFailed`: any status from 400 on.
    fn refuse_if_failed(&self, what: &'static str) -> Result<(), ProtocolError> {
        if self.status.as_u16() >= 400 {
            return Err(ProtocolError::Refused {
                what,
                status: self.status.as_u16(),
                detail: self.message_or(what),
            });
        }
        Ok(())
    }
}

/// The body of a request: JSON bytes written once — what a signature, when there is one, covers.
enum Sent {
    Nothing,
    Json {
        body: Vec<u8>,
        signature: Option<String>,
    },
}

#[derive(Debug)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    token: Secret,
    /// The control plane's pinned CA, held current at every call: the TLS stack does not read an anchor's
    /// own dates.
    trust: Option<vectispire_domain::pinned_ca::PinnedCa>,
}

const ATTESTATION_REFUSED: &str = "The control plane refused this report's attestation. The key in \
     VECTISPIRE_AGENT_SIGNING_KEY does not match the one pinned for this agent.";

impl Client {
    pub fn new(config: &AgentConfig) -> Result<Self, ProtocolError> {
        let mut builder = reqwest::Client::builder()
            // No redirect: the key goes to the host it was issued for, and nowhere a 302 points. A
            // proxy redirecting HTTP to HTTPS fails the agent loudly, which is the right outcome.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15));
        if config.url.is_cleartext() {
            // Plain HTTP is accepted to this machine only (`ControlPlaneUrl`); an `HTTP_PROXY` in the
            // environment would otherwise carry the key, in clear, to a proxy on another host.
            builder = builder.no_proxy();
        }
        if config.url.is_named_localhost() {
            // `localhost` was accepted by its name: it is never handed to a resolver, so the connection
            // goes where the start's decision assumed. Port 0: the URL's own port is used.
            builder = builder.resolve_to_addrs(
                "localhost",
                &[
                    std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
                    std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
                ],
            );
        }
        if let Some(ca) = &config.trust {
            // In place of the public roots, never beside them: a certificate some public CA issued for the
            // control plane's name does not pass. The name is verified either way.
            builder = builder.tls_built_in_root_certs(false);
            for anchor in ca.anchors() {
                builder =
                    builder.add_root_certificate(reqwest::Certificate::from_der(&anchor.der)?);
            }
        }
        Ok(Self {
            http: builder.build()?,
            base: config.url.as_str().to_owned(),
            token: config.token.clone(),
            trust: config.trust.clone(),
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        sent: Sent,
        timeout: Duration,
    ) -> Result<Answer, ProtocolError> {
        if let Some(ca) = &self.trust {
            ca.clone()
                .require_current(
                    vectispire_kernel::instant::Instant::now(),
                    vectispire_domain::pinned_ca::Subject::CONTROL_PLANE,
                )
                .map_err(|lapsed| ProtocolError::Untrusted(lapsed.0))?;
        }
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(self.token.expose())
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(timeout);
        request = match sent {
            Sent::Nothing => request,
            Sent::Json { body, signature } => {
                let request = request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body);
                match signature {
                    Some(signature) => request.header(attestation::HEADER, signature),
                    None => request,
                }
            }
        };
        let response = request.send().await?;
        let status = response.status();
        let limit = concurrency::parse_header(
            response
                .headers()
                .get(concurrency::HEADER)
                .and_then(|v| v.to_str().ok()),
        );
        const MAX_PROTOCOL_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
        if let Some(len) = response.content_length()
            && len > MAX_PROTOCOL_RESPONSE_BYTES as u64
        {
            return Err(ProtocolError::Mismatch(
                "control plane response exceeded maximum size".to_owned(),
            ));
        }
        let mut buf = Vec::new();
        let mut response = response;
        while let Some(chunk) = response.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > MAX_PROTOCOL_RESPONSE_BYTES {
                return Err(ProtocolError::Mismatch(
                    "control plane response exceeded maximum size".to_owned(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        let body = bytes::Bytes::from(buf);
        Ok(Answer {
            status,
            limit,
            body,
        })
    }

    fn json(value: &impl serde::Serialize) -> Sent {
        // A wire type of the domain always serializes; an empty body would be refused as a 400.
        Sent::Json {
            body: serde_json::to_vec(value).unwrap_or_default(),
            signature: None,
        }
    }

    /// `POST /api/v1/agent/hello` — **an operator's first diagnostic**: if it answers, the URL, the
    /// key, its scope and the agent's row are right. A contract disagreement is its own error, since
    /// its fix is a deployment.
    pub async fn hello(
        &self,
        description: &Description,
        sealing_public_key: &str,
    ) -> Result<HelloResponse, ProtocolError> {
        let body = HelloRequest {
            contract_version: Some(vectispire_domain::agent::CURRENT.to_string()),
            // Unsigned, for a control plane older than decision 0031; a current one believes only
            // the signed announcement that follows.
            sealing_public_key: Some(sealing_public_key.to_owned()),
            hostname: Some(description.hostname.clone()),
            platform: Some(description.platform.clone()),
            version: Some(description.version.clone()),
            scanner_engine: Some(description.scanner_engine.clone()),
            capabilities: None,
            executors: description
                .executors
                .as_ref()
                .map(|e| e.0.iter().cloned().map(Some).collect()),
        };
        let answer = self
            .call(
                Method::POST,
                "/api/v1/agent/hello",
                Self::json(&body),
                Duration::from_secs(30),
            )
            .await?;
        if answer.status == StatusCode::CONFLICT {
            return Err(ProtocolError::ContractMismatch(
                answer.message_or("Incompatible contract."),
            ));
        }
        answer.refuse_if_unauthorized()?;
        answer.refuse_if_failed("Announcement refused")?;
        answer.json("the hello")
    }

    /// `POST /api/v1/agent/sealing-key`: the key credentials are sealed for, signed with the pinned
    /// key. Every answer the control plane gives on purpose is an outcome, never an error: the agent
    /// runs whatever it says, and logs what the operator has to do.
    pub async fn announce_sealing_key(
        &self,
        announcement: &SealingKeyRequest,
    ) -> Result<SealingKeyOutcome, ProtocolError> {
        let answer = self
            .call(
                Method::POST,
                "/api/v1/agent/sealing-key",
                Self::json(announcement),
                Duration::from_secs(30),
            )
            .await?;
        Ok(match answer.status {
            StatusCode::OK | StatusCode::NO_CONTENT => SealingKeyOutcome::Accepted,
            StatusCode::NOT_FOUND => SealingKeyOutcome::NotSupported,
            StatusCode::PRECONDITION_FAILED => SealingKeyOutcome::NotPinned,
            StatusCode::FORBIDDEN => SealingKeyOutcome::Refused,
            StatusCode::CONFLICT => SealingKeyOutcome::Stale,
            StatusCode::UNAUTHORIZED => {
                return Err(ProtocolError::Unauthorized(
                    answer.message_or("API key refused."),
                ));
            }
            _ => {
                answer.refuse_if_failed("Sealing key announcement refused")?;
                // A 2xx this protocol does not use: taken as accepted, like the 204 it stands for.
                SealingKeyOutcome::Accepted
            }
        })
    }

    /// `PUT /api/v1/agent/executors`: what the executor can run now.
    pub async fn report_executors(
        &self,
        executors: &Executors,
    ) -> Result<ExecutorReport, ProtocolError> {
        let body = ExecutorsReport {
            executors: Some(executors.0.iter().cloned().map(Some).collect()),
        };
        let answer = self
            .call(
                Method::PUT,
                "/api/v1/agent/executors",
                Self::json(&body),
                Duration::from_secs(30),
            )
            .await?;
        Ok(match answer.status {
            StatusCode::OK | StatusCode::NO_CONTENT => ExecutorReport::Accepted,
            StatusCode::NOT_FOUND => ExecutorReport::NotSupported,
            _ => {
                answer.refuse_if_unauthorized()?;
                ExecutorReport::Failed
            }
        })
    }

    /// `GET /api/v1/agent/jobs?wait=…`: a task, or none once the wait ran out — and the limit, read off
    /// the answer either way. The long wait is the server's to hold.
    pub async fn claim(&self, wait: Duration) -> Result<Claim, ProtocolError> {
        let answer = self
            .call(
                Method::GET,
                &format!("/api/v1/agent/jobs?wait={}", wait.as_secs()),
                Sent::Nothing,
                // Longer than the wait asked for: the server bounds it, and cutting flush would time
                // out every poll just before its answer.
                wait + Duration::from_secs(30),
            )
            .await?;
        if answer.status == StatusCode::NO_CONTENT {
            return Ok(Claim {
                task: None,
                max_concurrent: answer.limit,
            });
        }
        answer.refuse_if_unauthorized()?;
        // The contract its hello recorded is no longer served — the control plane was upgraded under
        // this agent. Fatal as at the hello: polling again would be refused again, for ever.
        if answer.status == StatusCode::CONFLICT {
            return Err(ProtocolError::ContractMismatch(
                answer.message_or("Incompatible contract."),
            ));
        }
        if answer.status == StatusCode::PRECONDITION_FAILED {
            return Err(ProtocolError::CredentialWithheld(answer.message_or(
                "A delegated credential was withheld: the control plane holds no verified sealing key for this agent.",
            )));
        }
        answer.refuse_if_failed("Claim refused")?;
        Ok(Claim {
            task: Some(answer.json("the claim")?),
            max_concurrent: answer.limit,
        })
    }

    /// `POST /api/v1/agent/jobs/{id}/heartbeat`.
    pub async fn heartbeat(&self, scan_id: i64) -> Result<Lease, ProtocolError> {
        let answer = self
            .call(
                Method::POST,
                &format!("/api/v1/agent/jobs/{scan_id}/heartbeat"),
                Sent::Nothing,
                Duration::from_secs(15),
            )
            .await?;
        if answer.status == StatusCode::CONFLICT {
            return Ok(Lease::Lost);
        }
        answer.refuse_if_failed("Heartbeat refused")?;
        Ok(Lease::Held)
    }

    /// `POST /api/v1/agent/jobs/{id}/result`. **`body` is the bytes the signature covers**: written once
    /// by the caller, signed, and sent as they are — a second serialization would sign a document the
    /// control plane never receives.
    pub async fn submit(
        &self,
        scan_id: i64,
        body: Vec<u8>,
        signing_key: Option<&Secret>,
    ) -> Result<Submitted, ProtocolError> {
        let sent = Self::signed(Report::Result, scan_id, body, signing_key);
        let answer = self
            .call(
                Method::POST,
                &format!("/api/v1/agent/jobs/{scan_id}/result"),
                sent,
                // An SBOM weighs megabytes: the timeout covers the upload, not only the answer.
                Duration::from_secs(120),
            )
            .await?;
        match answer.status {
            // Distinct, because neither retrying nor rescanning fixes it: the key this agent signs
            // with is not the one pinned for it.
            StatusCode::FORBIDDEN => Err(ProtocolError::AttestationRefused(
                answer.message_or(ATTESTATION_REFUSED),
            )),
            StatusCode::CONFLICT => Ok(Submitted::NoLongerYours),
            _ => {
                answer.refuse_if_failed("Result refused")?;
                Ok(Submitted::Accepted)
            }
        }
    }

    /// `POST /api/v1/agent/jobs/{id}/failure`: this agent could not run the attempt, and why. Signed as
    /// a result is, under the failure's own context.
    pub async fn report_failure(
        &self,
        report: &FailureReport<'_>,
        signing_key: Option<&Secret>,
    ) -> Result<FailureReported, ProtocolError> {
        let body = serde_json::to_vec(&FailureReportRequest {
            attempt: Some(report.attempt),
            reason: Some(report.reason.to_owned()),
            kind: Some(report.kind.wire_name().to_owned()),
        })
        .unwrap_or_default();
        let sent = Self::signed(Report::Failure, report.scan_id, body, signing_key);
        let answer = self
            .call(
                Method::POST,
                &format!("/api/v1/agent/jobs/{}/failure", report.scan_id),
                sent,
                Duration::from_secs(30),
            )
            .await?;
        match answer.status {
            StatusCode::NOT_FOUND => Ok(FailureReported::NotSupported),
            StatusCode::CONFLICT => Ok(FailureReported::NotYours),
            StatusCode::FORBIDDEN => Err(ProtocolError::AttestationRefused(
                answer.message_or(ATTESTATION_REFUSED),
            )),
            _ => {
                answer.refuse_if_unauthorized()?;
                answer.refuse_if_failed("Failure report refused")?;
                let retried = serde_json::from_slice::<serde_json::Value>(&answer.body)
                    .ok()
                    .and_then(|v| v.get("retried").and_then(serde_json::Value::as_bool))
                    .unwrap_or(false);
                Ok(if retried {
                    FailureReported::Retried
                } else {
                    FailureReported::Failed
                })
            }
        }
    }

    /// `GET /api/v1/agent/rules/{hash}`: a rule set's files, by the hash its task carried.
    pub async fn rule_set(&self, hash: &str) -> Result<Vec<StoredFile>, ProtocolError> {
        // A hash names content and is hex; anything else would be a path, and is not sent.
        if hash.is_empty() || !hash.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(ProtocolError::Mismatch(format!(
                "The task names a rule set by {:?}, which is not a content hash.",
                hash.chars().take(80).collect::<String>()
            )));
        }
        let answer = self
            .call(
                Method::GET,
                &format!("/api/v1/agent/rules/{hash}"),
                Sent::Nothing,
                Duration::from_secs(120),
            )
            .await?;
        // No fallback to the bundled rules: scanning with fewer would hand back a shorter list, which
        // reads as "analyzed, those issues are gone". The caller's SAST step is left absent.
        answer.refuse_if_failed("Rule set refused")?;
        let set: RuleSetResponse = answer.json("the rule set")?;
        Ok(set.files)
    }

    /// `GET /api/v1/agent/plugins/{id}/{digest}`: the manifest a task named — refused when what is
    /// served does not hash to the digest, so an altered manifest is never run in its place.
    pub async fn plugin(&self, reference: &PluginRef) -> Result<PluginManifest, ProtocolError> {
        let segment = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if !segment(&reference.id) || !segment(&reference.digest) {
            return Err(ProtocolError::Mismatch(
                "The task names a plugin by a reference a path cannot carry.".to_owned(),
            ));
        }
        let answer = self
            .call(
                Method::GET,
                &format!(
                    "/api/v1/agent/plugins/{}/{}",
                    reference.id, reference.digest
                ),
                Sent::Nothing,
                Duration::from_secs(30),
            )
            .await?;
        answer.refuse_if_failed("Plugin refused")?;
        let manifest: PluginManifest = answer.json("the plugin manifest")?;
        if manifest.digest().as_str() != reference.digest {
            return Err(ProtocolError::Mismatch(format!(
                "The manifest served for plugin {} does not hash to the digest its task named.",
                reference.id
            )));
        }
        Ok(manifest)
    }

    fn signed(report: Report, scan_id: i64, body: Vec<u8>, signing_key: Option<&Secret>) -> Sent {
        // A seed that decodes was checked at start: `None` here means no key is configured, and an
        // agent with none sends no header — the control plane with no pinned key accepts that.
        let signature =
            signing_key.and_then(|key| attestation::sign(report, key.expose(), scan_id, &body));
        Sent::Json { body, signature }
    }
}

/// An agent's supplies, fetched over the protocol: what the scanning library's executors ask for is
/// the control plane's answer to [`Client::rule_set`] and [`Client::plugin`], each checked here.
impl Source for Client {
    fn rule_set<'a>(&'a self, hash: &'a str) -> Fetched<'a, Vec<StoredFile>> {
        Box::pin(async move { Client::rule_set(self, hash).await.map_err(supply_error) })
    }

    fn plugin<'a>(&'a self, reference: &'a PluginRef) -> Fetched<'a, PluginManifest> {
        Box::pin(async move { Client::plugin(self, reference).await.map_err(supply_error) })
    }
}

/// The protocol's refusal, kept whole for whoever reads the step's failure.
fn supply_error(error: ProtocolError) -> SupplyError {
    SupplyError::Source(Box::new(error))
}
