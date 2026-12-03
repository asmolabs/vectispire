//! A scan's notifications, queued and delivered — Java's `ScanDeltaNotifier` (who listens, one outbox row
//! per destination) and the channels' `deliver` (`NotificationService`, `Slack`/`Teams`/`Discord`
//! `NotificationChannel`), behind `ChannelGate`.
//!
//! **Queued in the scan's transaction, delivered by the relay.** [`messages`] — or, inside the transaction,
//! `vectispire_storage::notifications::listeners_in` and `Listeners::route` — decides the rows;
//! [`deliver`] sends one, reading its destination **now**: an operator fixing a URL flushes what is pending
//! without a re-scan, and a value written straight into the database is checked like any other, by the
//! sender's guard at every send.
//!
//! **Every channel asks its switch before anything is read or built** (decision 0040): a message for a
//! channel switched off is [`Undelivered::Held`] — pending, its attempts untouched — never failed, which
//! would abandon an alert because of a switch a governor may turn back in a minute.
//!
//! **Mail is not delivered here**: no relay is configured in this control plane, so no mail row is queued
//! (Java's behaviour without `VECTISPIRE_MAIL_HOST`) and [`HANDLED`] leaves one Java queued to Java's relay.

use crate::send::{JsonPost, JsonRequest, SendError};
use vectispire_crypto::{Context, EncryptionKey, SecretState, open_with_any};
use vectispire_domain::instant::Instant;
use vectispire_domain::notifications::{
    Addressed, ChannelKind, DELIVERED, NotificationSettings, Payload, discord_embed, jackson_json,
    signature, slack_blocks, teams_card,
};
use vectispire_domain::outbound::Policy;
use vectispire_domain::outbox::recordable_error;
use vectispire_domain::target::ScanTarget;
use vectispire_storage::backlog::Fold;
use vectispire_storage::{Database, StorageError, notifications as store};

/// The outbox types this control plane delivers — the relay claims these and no other.
pub const HANDLED: &[&str] = &[
    DELIVERED[0].outbox_type(),
    DELIVERED[1].outbox_type(),
    DELIVERED[2].outbox_type(),
    DELIVERED[3].outbox_type(),
];

/// Why a notification could not be queued.
#[derive(Debug, thiserror::Error)]
pub enum RoutingError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("a notification payload did not serialize: {0}")]
    Payload(#[from] serde_json::Error),
}

/// The messages a scan's fold queues, read outside any transaction — for a caller that writes them in its
/// own. Inside the scan's transaction, read with `vectispire_storage::notifications::listeners_in` and
/// route with `Listeners::route(&notifications::delta(scan_id, fold))`, the same two steps.
///
/// # Errors
/// The settings, switches, teams or target could not be read.
pub async fn messages(
    db: &Database,
    scan_id: i64,
    target: ScanTarget,
    fold: &Fold,
) -> Result<Vec<Addressed>, RoutingError> {
    let listeners = store::listeners(db, target).await?;
    Ok(listeners.route(&store::delta(scan_id, fold))?)
}

/// What a delivery needs. `public_url` is the deployment's address (`VECTISPIRE_PUBLIC_URL`), linked from
/// the chat cards; `None` when it is not known.
#[derive(Debug, Clone, Copy)]
pub struct Channels<'a> {
    pub db: &'a Database,
    /// The installation's keys, current first: the signing secret is sealed under one of them.
    pub keys: &'a [EncryptionKey],
    pub http: &'a dyn JsonPost,
    pub public_url: Option<&'a str>,
}

/// Why a message was not delivered — the relay's three ways of settling it, as Java's `OutboxService` does.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undelivered {
    /// The channel's integration is off (Java's `HeldDeliveryException`): kept pending, its attempts as they
    /// were, offered again after `outbox::HOLD_INTERVAL`.
    #[error("{0}")]
    Held(String),
    /// The destination no longer exists (Java's `GoneDestinationException`): abandoned at once — nothing about
    /// waiting brings back a team somebody deleted.
    #[error("{0}")]
    Gone(String),
    /// Anything else: counted, retried with the backoff, abandoned after the last attempt. `kind` is the Java
    /// exception's simple name, which `last_error` begins with.
    #[error("{kind}: {message}")]
    Failed { kind: &'static str, message: String },
}

impl Undelivered {
    /// What the row keeps in `last_error`: a hold's or a gone destination's sentence as it is, a failure as
    /// `Kind: message` within the column — Java's `keep`, `abandon` and `recordableError`.
    #[must_use]
    pub fn recorded_error(&self) -> String {
        match self {
            Self::Held(reason) | Self::Gone(reason) => reason.clone(),
            Self::Failed { kind, message } => recordable_error(kind, message),
        }
    }

    fn storage(error: &StorageError) -> Self {
        Self::Failed {
            kind: "StorageError",
            message: error.to_string(),
        }
    }
}

impl From<SendError> for Undelivered {
    /// The Java exception each failure is: the guard's refusal, a status outside 2xx, the connection.
    fn from(error: SendError) -> Self {
        let kind = match error {
            SendError::Refused(_) => "UnsafeUrlException",
            SendError::Status { .. } => "OutboundStatusException",
            SendError::Transport { .. } => "OutboundFailureException",
        };
        Self::Failed {
            kind,
            message: error.to_string(),
        }
    }
}

/// Delivers one outbox row of a notification type, at `now` — the moment its signature and Discord's
/// timestamp carry.
///
/// # Errors
/// [`Undelivered`], each settled differently by the relay.
pub async fn deliver(
    channels: &Channels<'_>,
    message_type: &str,
    payload: &str,
    team_id: Option<i64>,
    now: Instant,
) -> Result<(), Undelivered> {
    let kind = ChannelKind::by_outbox_type(message_type)
        .filter(|kind| DELIVERED.contains(kind))
        .ok_or_else(|| Undelivered::Failed {
            kind: "IllegalStateException",
            message: format!("No channel handles outbox type {message_type}"),
        })?;
    // Read back into the record that was queued, as Java's relay does before it hands it to a channel: the
    // webhook posts the record's serialization, the message id stamped by the outbox included.
    let payload: Payload = serde_json::from_str(payload).map_err(|error| Undelivered::Failed {
        kind: "JsonProcessingException",
        message: error.to_string(),
    })?;

    // Before anything of the channel is read: nothing of a disabled channel runs, a team's copy included.
    let on = store::switched_on(channels.db, kind)
        .await
        .map_err(|error| Undelivered::storage(&error))?;
    if !on {
        return Err(Undelivered::Held(kind.held_reason()));
    }

    let settings = store::settings(channels.db)
        .await
        .map_err(|error| Undelivered::storage(&error))?;
    // A URL resolving to a private address is far more often a request forgery than an intranet endpoint.
    let policy = if settings.allow_private_url {
        Policy::InternalAllowed
    } else {
        Policy::PublicOnly
    };

    match kind {
        ChannelKind::Webhook => webhook(channels, &settings, policy, &payload, team_id, now).await,
        ChannelKind::Teams | ChannelKind::Slack | ChannelKind::Discord => {
            let body = match kind {
                ChannelKind::Teams => teams_card(&payload, channels.public_url),
                ChannelKind::Slack => slack_blocks(&payload, channels.public_url),
                _ => discord_embed(&payload, channels.public_url, now),
            };
            // Not refused here when cleared: the guard's refusal names the empty value, as Java's does.
            let url = settings.url_of(kind).unwrap_or_default();
            post(
                channels,
                url,
                &jackson_json(&body),
                policy,
                kind.label(false),
                &[],
            )
            .await?;
            tracing::info!(
                channel = kind.wire_name(),
                scan_id = payload.scan_id,
                message_id = payload.message_id.as_deref().unwrap_or_default(),
                "notification delivered"
            );
            Ok(())
        }
        // Never reached: mail is not among the delivered types.
        ChannelKind::Mail => Err(Undelivered::Failed {
            kind: "IllegalStateException",
            message: format!("No channel handles outbox type {message_type}"),
        }),
    }
}

/// The generic webhook, global or a team's: signed when a secret is configured.
async fn webhook(
    channels: &Channels<'_>,
    settings: &NotificationSettings,
    policy: Policy,
    payload: &Payload,
    team_id: Option<i64>,
    now: Instant,
) -> Result<(), Undelivered> {
    let destination = destination(channels, settings, team_id).await?;
    // One secret for the global channel and every team's — Java's accepted limit of this first form.
    let secret = signing_secret(channels.keys, &settings.signing_secret)?;
    let body = payload.encoded().map_err(|error| Undelivered::Failed {
        kind: "IllegalStateException",
        message: format!("Payload could not be serialized: {error}"),
    })?;
    let headers = signature::headers(&secret, now, &body);
    post(
        channels,
        &destination,
        &body,
        policy,
        ChannelKind::Webhook.label(team_id.is_some()),
        &headers,
    )
    .await?;
    tracing::info!(
        scan_id = payload.scan_id,
        new = payload.new_count,
        reopened = payload.reopened_count,
        message_id = payload.message_id.as_deref().unwrap_or_default(),
        destination = %team_id.map_or_else(|| "global".to_owned(), |team| format!("team {team}")),
        // Per delivery rather than at start: "is this deployment signing" is asked while reading this line.
        signed = !headers.is_empty(),
        "webhook notified"
    );
    Ok(())
}

/// The URL this message is for, read now. **A destination that has disappeared is permanent**: retried, it
/// would fill the log with an error nobody can fix; marked sent, it would claim a delivery that never was.
async fn destination(
    channels: &Channels<'_>,
    settings: &NotificationSettings,
    team_id: Option<i64>,
) -> Result<String, Undelivered> {
    match team_id {
        None if settings.webhook_url.is_empty() => Err(Undelivered::Gone(
            "the global webhook URL has been cleared".to_owned(),
        )),
        None => Ok(settings.webhook_url.clone()),
        Some(team) => store::team_webhook(channels.db, team)
            .await
            .map_err(|error| Undelivered::storage(&error))?
            // As stored, untrimmed, and gone when blank — Java's `filter(url -> !url.isBlank())`.
            .filter(|url| vectispire_domain::text::non_blank(Some(url)).is_some())
            .ok_or_else(|| {
                Undelivered::Gone(format!(
                    "team {team} no longer has a webhook — deleted, or its channel was cleared"
                ))
            }),
    }
}

/// The decrypted signing secret, or empty when none is configured. **A configured secret that no key opens
/// refuses the delivery** rather than sending unsigned: a receiver that checks would reject the message, and
/// one that does not would accept a message Vectispire can no longer prove it sent — a security control
/// switching itself off after a key rotation, silently.
fn signing_secret(keys: &[EncryptionKey], stored: &str) -> Result<String, Undelivered> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    let secret = open_with_any(keys, stored, &Context::notification_webhook_secret());
    if secret.state == SecretState::Unreadable {
        return Err(Undelivered::Failed {
            kind: "IllegalStateException",
            message: "A webhook signing secret is configured but cannot be decrypted by any configured key. \
                Refusing to send unsigned: a receiver that checks the signature would reject the message and one \
                that does not would accept an unprovable one. Restore the previous encryption key, or clear the \
                signing secret to send unsigned deliberately."
                .to_owned(),
        });
    }
    Ok(secret.plain)
}

async fn post(
    channels: &Channels<'_>,
    url: &str,
    body: &str,
    policy: Policy,
    label: &str,
    headers: &[(String, String)],
) -> Result<(), Undelivered> {
    channels
        .http
        .post_json(JsonRequest {
            url,
            body,
            policy,
            label,
            headers,
        })
        .await?;
    Ok(())
}
