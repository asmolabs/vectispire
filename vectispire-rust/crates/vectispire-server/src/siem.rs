//! The SIEM export — Java's `SiemDelivery` (the relay's handler for [`TYPE`]), `SiemSender` (one CEF
//! event over the configured transport), `SiemEvents.publish` and `SiemExporterService` (the save and
//! the connection test).
//!
//! **The destination is read at send time, not stored on the row**: fixing a typo in the endpoint
//! flushes the queue instead of losing it, and an endpoint written straight into the database is checked
//! before anything is sent to it — by the pinned HTTP sender's guard for a webhook, by the same guard's
//! `validate_endpoint` for a syslog collector, at every send.
//!
//! **Never over a disabled transport** (decision 0040): an event whose transport is off is
//! [`Undelivered::Held`] — pending, its attempts untouched — never sent and never lost.

use vectispire_domain::siem::SiemConfigRequestExt;
use vectispire_domain::siem::SiemTestRequestExt;
mod syslog;

pub use syslog::{MAX_DATAGRAM, SyslogSender};

use crate::error::{ApiError, ApiResult};
use crate::kms::{Kms, SealError};
use crate::notify::Undelivered;
use crate::outbound::OutboundGuard;
use crate::send::{JsonPost, JsonRequest, SendError};
use crate::state::AppState;
use axum::http::StatusCode;
use std::sync::Arc;
use vectispire_crypto::{Context, is_ciphertext};
use vectispire_domain::notifications::jackson_json;
use vectispire_domain::outbound::Policy;
use vectispire_domain::pinned_ca::PinnedCa;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::siem::{
    ALLOW_PRIVATE_DESTINATION, CefEvent, Collector, InvalidConfig, LABEL, NOT_DELIVERED,
    QueuedEvent, REFUSED_BY_POLICY, SecurityEventType, SiemConfigRequest, SiemConfigView,
    SiemEndpoint, SiemProtocol, SiemTestRequest, StoredConfig, TestResult, audit_description,
    stop_notice, syslog_message,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_storage::{Database, StorageError, settings, siem as store};

pub(crate) use vectispire_domain::siem::TYPE;

/// The outbox types this module delivers — the relay claims these and no other.
pub const HANDLED: &[&str] = &[TYPE];

/// The CEF header's `Device Version`: this build's.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The doors an event leaves by — no database: what the connection test, the stop notice and the relay
/// share.
#[derive(Debug, Clone, Copy)]
pub struct Transports<'a> {
    /// A webhook's: the guard asked at every send, the connection pinned.
    pub http: &'a dyn JsonPost,
    /// A syslog collector's: asked here, at every send, before the socket opens.
    pub guard: &'a OutboundGuard,
    pub syslog: &'a SyslogSender,
    /// The HOSTNAME a syslog header states: the container's name (read once by the configuration), or the
    /// NILVALUE.
    pub host: Option<&'a str>,
}

impl Transports<'_> {
    /// Sends one event to `endpoint`, under `policy`. `header` travels with a webhook only.
    ///
    /// # Errors
    /// [`SendError::Refused`] when the guard refuses the destination, the transport's failure otherwise.
    pub async fn send(
        &self,
        endpoint: &SiemEndpoint,
        header: Option<&str>,
        policy: Policy,
        event: &CefEvent,
    ) -> Result<(), SendError> {
        self.send_trusting(endpoint, header, policy, event, None)
            .await
    }

    /// [`Self::send`], syslog over TLS verified against the collector's pinned CA when one is given.
    ///
    /// # Errors
    /// As [`Self::send`]; a CA the TLS stack refuses is a transport failure.
    pub(crate) async fn send_trusting(
        &self,
        endpoint: &SiemEndpoint,
        header: Option<&str>,
        policy: Policy,
        event: &CefEvent,
        trust: Option<&PinnedCa>,
    ) -> Result<(), SendError> {
        let cef = event.to_cef_string(Some(VERSION));
        match endpoint {
            SiemEndpoint::Webhook { url } => {
                // The body the exporter has always sent, so existing receivers keep working.
                let body = jackson_json(&serde_json::json!({ "cef": cef }));
                let headers: Vec<(String, String)> = header
                    .filter(|h| !vectispire_kernel::text::java_strip(h).is_empty())
                    .map(|h| ("Authorization".to_owned(), h.to_owned()))
                    .into_iter()
                    .collect();
                self.http
                    .post_json(JsonRequest {
                        url,
                        body: &body,
                        policy,
                        label: LABEL,
                        headers: &headers,
                    })
                    .await
                    .map(drop)
            }
            SiemEndpoint::Syslog {
                protocol,
                host,
                port,
            } => {
                let destination = checked(self.guard, host, *port, policy).await?;
                let message = syslog_message(event, self.host, &cef);
                match trust.filter(|_| *protocol == SiemProtocol::SyslogTls) {
                    Some(ca) => {
                        self.syslog
                            .pinned(ca)?
                            .send(*protocol, &destination, *port, &message)
                            .await
                    }
                    None => {
                        self.syslog
                            .send(*protocol, &destination, *port, &message)
                            .await
                    }
                }
            }
        }
    }
}

/// What delivering an event needs: the configuration, the keys its header is sealed under, the doors.
#[derive(Debug, Clone, Copy)]
pub struct Exporter<'a> {
    pub db: &'a Database,
    /// The installation's keys, current first.
    pub keys: &'a Kms,
    pub transports: Transports<'a>,
    /// The moment a pinned collector CA is checked current at.
    pub now: Instant,
}

impl<'a> Exporter<'a> {
    /// The state's own doors, and `syslog`.
    #[must_use]
    pub fn of(state: &'a AppState, syslog: &'a SyslogSender) -> Self {
        Self {
            db: &state.db,
            keys: &state.keys,
            transports: Transports {
                http: state.egress.http.as_ref(),
                guard: &state.egress.guard,
                syslog,
                host: state.work.instance.host(),
            },
            now: state.clock.now(),
        }
    }

    async fn send(
        &self,
        endpoint: &SiemEndpoint,
        header: Option<&str>,
        policy: Policy,
        event: &CefEvent,
        trust: Option<&PinnedCa>,
    ) -> Result<(), SendError> {
        self.transports
            .send_trusting(endpoint, header, policy, event, trust)
            .await
    }

    /// Private destinations only when an administrator has allowed them for this channel.
    async fn policy(&self) -> Result<Policy, StorageError> {
        let allowed = settings::get(self.db, ALLOW_PRIVATE_DESTINATION).await?;
        Ok(if allowed.as_deref() == Some("true") {
            Policy::InternalAllowed
        } else {
            Policy::PublicOnly
        })
    }
}

/// The guard's question for a bare host and port, on a blocking thread: it may resolve the name.
async fn checked(
    guard: &OutboundGuard,
    host: &str,
    port: u16,
    policy: Policy,
) -> Result<vectispire_domain::outbound::Destination, SendError> {
    let guard = Arc::clone(guard);
    let host = host.to_owned();
    tokio::task::spawn_blocking(move || {
        guard.validate_endpoint(&host, u32::from(port), policy, LABEL)
    })
    .await
    .map_err(|e| SendError::Transport {
        label: LABEL.to_owned(),
        reason: format!("the destination could not be checked ({e})."),
    })?
    .map_err(|refused| SendError::Refused(refused.to_string()))
}

/// Delivers one outbox row of type [`TYPE`] to the collector configured **now**.
///
/// # Errors
/// [`Undelivered::Gone`] when the export was switched off, its endpoint cleared or made unreadable since
/// the event was queued — nothing about waiting brings a destination back; [`Undelivered::Held`] when its
/// transport is switched off, its authorization header cannot be read, or it pins a collector CA this
/// control plane cannot read yet — the event waits; [`Undelivered::Failed`] for the rest, retried.
pub async fn deliver(
    exporter: &Exporter<'_>,
    message_type: &str,
    payload: &str,
    message_id: &str,
) -> Result<(), Undelivered> {
    if message_type != TYPE {
        return Err(Undelivered::Failed {
            kind: "IllegalStateException",
            message: format!("No handler for outbox type {message_type}"),
        });
    }
    let config = store::config(exporter.db)
        .await
        .map_err(|e| storage(&e))?
        .filter(StoredConfig::exports)
        .ok_or_else(|| {
            Undelivered::Gone(
                "the SIEM export was switched off or its endpoint cleared after this event was queued"
                    .to_owned(),
            )
        })?;
    let protocol = config.protocol().ok_or_else(|| {
        Undelivered::Gone(format!(
            "the stored SIEM protocol \"{}\" is not one this version speaks",
            config.protocol
        ))
    })?;
    // Before anything is decrypted or resolved: nothing of a disabled transport runs. Held, not gone —
    // the export still wants these events, and the switch is a gesture away from being turned back.
    let key = protocol.integration_key();
    if !store::integration_enabled(exporter.db, key)
        .await
        .map_err(|e| storage(&e))?
    {
        return Err(Undelivered::Held(format!(
            "the SIEM transport \"{key}\" is disabled on this installation: the event waits until the platform \
             governor enables it, or the SIEM export is pointed at an enabled transport"
        )));
    }
    let endpoint = SiemEndpoint::parse(protocol, config.endpoint.as_deref().unwrap_or_default())
        .map_err(|unreadable| {
            Undelivered::Gone(format!(
                "the stored SIEM endpoint is unusable for {protocol}: {unreadable}"
            ))
        })?;
    let queued: QueuedEvent = serde_json::from_str(payload).map_err(|e| Undelivered::Failed {
        kind: "IllegalStateException",
        message: format!("A queued SIEM event could not be read: {e}"),
    })?;
    let event = queued
        .to_event(message_id)
        .map_err(|unreadable| Undelivered::Failed {
            kind: "IllegalStateException",
            message: unreadable.to_string(),
        })?;
    let header = if protocol.carries_headers() {
        read_header(exporter.keys, config.auth_header.as_ref().map(Secret::expose))
            .await
            .map_err(|_| {
            Undelivered::Held(
                "the SIEM authorization header cannot be decrypted by any configured key: the event waits rather \
                 than leaving without it. Restore the previous encryption key, or set the header again on the SIEM \
                 settings"
                    .to_owned(),
            )
        })?
    } else {
        None
    };
    // Checked current now: the save checked it once, and a CA expires while its row sits unchanged. A lapsed
    // one is a configuration to fix, which four hours of backoff would not do: gone, with its reason.
    let trust = config.trust(protocol, exporter.now).map_err(|unusable| {
        Undelivered::Gone(format!(
            "the pinned SIEM collector CA is unusable: {unusable}"
        ))
    })?;
    let policy = exporter.policy().await.map_err(|e| storage(&e))?;
    exporter
        .send(
            &endpoint,
            header.as_ref().map(Secret::expose),
            policy,
            &event,
            trust.as_ref(),
        )
        .await?;
    tracing::info!(
        event = event.event_type().wire_name(),
        message_id,
        protocol = protocol.wire_name(),
        "SIEM event delivered"
    );
    Ok(())
}

fn storage(error: &StorageError) -> Undelivered {
    Undelivered::Failed {
        kind: "StorageError",
        message: error.to_string(),
    }
}

/// The stored header no configured key opens, or one stored unsealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnreadableHeader;

/// The authorization header to send, `None` when none is stored. **A ciphertext no key opens is never sent,
/// nor is the event sent without it** — Java sent it without the header, which a collector either refuses or,
/// worse, accepts unauthenticated. **Nor is a value in the clear**, which Java sent as one stored before V32:
/// it is as much what a hand on the database writes without the key, and the events would then carry a
/// credential of its choosing.
///
/// # Errors
/// A ciphertext none of `keys` opens, or a value that is no ciphertext.
pub(crate) async fn read_header(
    keys: &Kms,
    stored: Option<&str>,
) -> Result<Option<Secret>, UnreadableHeader> {
    let Some(value) = stored
        .map(vectispire_kernel::text::java_trim)
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    if !is_ciphertext(value) {
        tracing::error!(
            "The SIEM authorization header is stored in the clear, not sealed under ENCRYPTION_KEY — no event is \
             sent until it is set again on the SIEM settings."
        );
        return Err(UnreadableHeader);
    }
    let opened = keys.open(value, &Context::siem_auth_header()).await;
    let Some(plain) = opened.into_plain() else {
        tracing::error!(
            "The SIEM authorization header cannot be decrypted by any configured key — set it again on the SIEM \
             settings."
        );
        return Err(UnreadableHeader);
    };
    Ok(Some(plain).filter(|plain| !plain.is_empty()))
}

/// Queues `event` in a transaction of its own — for a caller whose state has already committed (Java's
/// `publish`). **Never fails**: the export must not fail the action it reports on; a failure is logged.
pub async fn publish(db: &Database, event: &CefEvent, now: Instant) {
    if let Err(error) = store::queue(db, event, now).await {
        tracing::error!(%error, event = event.event_type().wire_name(), "SIEM event could not be queued");
    }
}

/// Who changed the configuration, from where.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Actor<'a> {
    pub username: &'a str,
    pub ip_address: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// The integration a gesture needs is switched off: 409 — the caller may well be allowed, and the same
/// request succeeds once a governor enables it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "The integration \"{0}\" is disabled on this installation; a platform governor enables it with PUT /api/v1/integrations/{0}/enabled."
)]
pub(crate) struct IntegrationDisabled(pub &'static str);

impl From<IntegrationDisabled> for ApiError {
    fn from(refused: IntegrationDisabled) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            refused.to_string(),
        )
    }
}

impl From<InvalidConfig> for ApiError {
    fn from(refused: InvalidConfig) -> Self {
        Self::bad_request(refused.to_string())
    }
}

async fn require_enabled(db: &Database, protocol: SiemProtocol) -> ApiResult<()> {
    let key = protocol.integration_key();
    if store::integration_enabled(db, key).await? {
        Ok(())
    } else {
        Err(IntegrationDisabled(key).into())
    }
}

/// What a save answers, and the audit entry it leaves — the caller records it.
#[derive(Debug, Clone)]
pub(crate) struct SavedConfig {
    pub view: SiemConfigView,
    /// The audit entry's description: the configuration, and whether the collector being left heard it.
    pub description: String,
}

/// Stores the configuration — every field checked before the row is touched — and tells the collector
/// being left, once the save has committed.
///
/// # Errors
/// 400 for a field refused, 409 for an enabled export over a disabled transport, 503 for a collector CA.
pub(crate) async fn save(
    exporter: &Exporter<'_>,
    request: &SiemConfigRequest,
    actor: Actor<'_>,
    now: Instant,
) -> ApiResult<SavedConfig> {
    let protocol = request.protocol()?;
    if request.enabled {
        // Asked first, so the refusal comes before the form's other words; asked again, and held, in the
        // transaction that writes the row.
        require_enabled(exporter.db, protocol).await?;
    }
    let checked = request.check(protocol, now)?;
    let sealed = match checked.header.as_ref().map(Secret::expose) {
        None => None,
        Some(header) => {
            let sealed = exporter
                .keys
                .seal(header, &Context::siem_auth_header())
                .await
                .map_err(|refused| match refused {
                    SealError::NoKey => ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        ProblemCode::EncryptionKeyMissing,
                        "No encryption key is configured: the authorization header cannot be stored encrypted.",
                    ),
                    other => other.into(),
                })?;
            Some(sealed)
        }
    };
    let written = store::save(exporter.db, &checked, sealed, now)
        .await?
        .map_err(|_| IntegrationDisabled(protocol.integration_key()))?;
    let saved = written.saved;

    // The collector being left hears it, before the silence: a feed that stops is otherwise read by a SOC
    // as an outage — or not noticed — when it was a decision. After the commit: no outbound call holds the
    // row, and the notice announces a change that happened.
    let leaving = written.previous.as_ref().and_then(|previous| {
        Collector::of(previous, now)
            .inspect_err(|unreadable| {
                tracing::warn!(%unreadable, "The SIEM collector being left could not be read, so it was not told");
            })
            .ok()
            .flatten()
    });
    let notice = match leaving {
        Some(previous) if !saved.enabled || !previous.same_destination_as(&saved) => {
            announce_stop(exporter, &previous, saved.enabled, actor, now).await
        }
        _ => String::new(),
    };
    Ok(SavedConfig {
        view: SiemConfigView::from(&saved),
        description: audit_description(&saved, &notice),
    })
}

/// Sends `VECTI-SEC-028` to the collector being left, at once and whatever the minimum, and says in words
/// whether it arrived. **Best effort**: a collector that is down does not keep the export on.
async fn announce_stop(
    exporter: &Exporter<'_>,
    previous: &Collector,
    redirected: bool,
    actor: Actor<'_>,
    now: Instant,
) -> String {
    let key = previous.protocol.integration_key();
    match store::integration_enabled(exporter.db, key).await {
        Ok(true) => {}
        Ok(false) => {
            return format!(
                "; stop notice NOT sent to the previous collector: its transport {key} is disabled"
            );
        }
        Err(error) => {
            tracing::warn!(%error, "The SIEM stop notice was not sent: the transport's switch could not be read");
            return "; stop notice NOT delivered to the previous collector (the cause is in the server log)"
                .to_owned();
        }
    }
    // A collector that cannot be authenticated to is not told — Java's unreadable collector.
    let Ok(header) = read_header(
        exporter.keys,
        previous.sealed_header.as_ref().map(Secret::expose),
    )
    .await
    else {
        tracing::warn!("The SIEM collector being left could not be read, so it was not told");
        return String::new();
    };
    let event = stop_notice(
        redirected,
        Some(actor.username),
        actor.ip_address,
        actor.user_agent,
        now,
    );
    let sent = match exporter.policy().await {
        Ok(policy) => {
            exporter
                .send(
                    &previous.endpoint,
                    header.as_ref().map(Secret::expose),
                    policy,
                    &event,
                    previous.trust.as_ref(),
                )
                .await
        }
        Err(error) => Err(SendError::Transport {
            label: LABEL.to_owned(),
            reason: error.to_string(),
        }),
    };
    match sent {
        Ok(()) => "; stop notice delivered to the previous collector".to_owned(),
        Err(failed) => {
            tracing::warn!(
                collector = %previous.written,
                protocol = previous.protocol.wire_name(),
                "The SIEM stop notice was not delivered: {failed}"
            );
            "; stop notice NOT delivered to the previous collector (the cause is in the server log)"
                .to_owned()
        }
    }
}

/// Sends the health-check event over the protocol given — or the stored one — so the button tests the
/// transport the export will use. **An outcome, not the error**: delivered, refused by the policy, not
/// delivered; the detail goes to the server log.
///
/// # Errors
/// 409 when the transport tested is switched off — not an answer about the collector; 503 when it would
/// verify against a pinned collector CA.
pub(crate) async fn test_connection(
    exporter: &Exporter<'_>,
    request: &SiemTestRequest,
    now: Instant,
) -> ApiResult<TestResult> {
    let Some(endpoint) = request
        .endpoint
        .as_deref()
        .filter(|e| !vectispire_kernel::text::java_strip(e).is_empty())
    else {
        return Ok(TestResult::failed("An endpoint is required."));
    };
    let stored = store::config(exporter.db).await?;
    let protocol = match request.protocol(stored.as_ref()) {
        Ok(protocol) => protocol,
        Err(refused) => return Ok(TestResult::failed(refused.to_string())),
    };
    require_enabled(exporter.db, protocol).await?;
    let destination = match SiemEndpoint::parse(protocol, endpoint) {
        Ok(destination) => destination,
        Err(refused) => return Ok(TestResult::failed(refused.to_string())),
    };
    let trust = match request.trust(protocol, stored.as_ref(), now) {
        Ok(trust) => trust,
        Err(refused) => return Ok(TestResult::failed(refused.to_string())),
    };
    let ping = CefEvent::builder(SecurityEventType::PingTest, now)
        .message(Some("Vectispire SIEM health check"))
        .build();
    let header = request
        .auth_header
        .as_ref()
        .filter(|_| protocol.carries_headers());
    let policy = exporter.policy().await?;
    match exporter
        .send(
            &destination,
            header.map(Secret::expose),
            policy,
            &ping,
            trust.as_ref(),
        )
        .await
    {
        Ok(()) => Ok(TestResult::delivered(protocol)),
        Err(SendError::Refused(reason)) => {
            tracing::warn!("SIEM connection test refused by the outbound policy: {reason}");
            Ok(TestResult::failed(REFUSED_BY_POLICY))
        }
        Err(failed) => {
            tracing::warn!(
                protocol = protocol.wire_name(),
                "SIEM connection test failed: {failed}"
            );
            Ok(TestResult::failed(NOT_DELIVERED))
        }
    }
}
