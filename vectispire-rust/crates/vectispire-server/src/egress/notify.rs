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
//! **Mail when a relay is configured** (`VECTISPIRE_MAIL_HOST`, [`crate::mail`]): Java's `MailNotificationChannel`,
//! the message as plain text to the recipients the setting names. Without a relay none is queued.
//!
//! **A token's change of state** (`token_alert`, Java's `TokenAlertDelivery`): one row per global channel, the
//! channel named in the payload, delivered by the same channel class a scan's delta goes through — its URL read
//! at the send, the private-address switch, the signing secret, the relay and the recipients.

use crate::kms::Kms;
use crate::mail::{MailError, Relay};
use crate::send::{JsonPost, JsonRequest, SendError};
use vectispire_crypto::Context;
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_domain::notifications::mail::{self as mail_text, MailContent};
use vectispire_domain::notifications::token_alert::{self, Queued};
use vectispire_domain::notifications::{
    Addressed, DELIVERED, MailRelay, NotificationSettings, Payload, discord_embed, jackson_json,
    signature, slack_blocks, teams_card,
};
use vectispire_domain::outbound::Policy;
use vectispire_domain::outbox::{Outgoing, recordable_error};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::secret::Secret;
use vectispire_storage::backlog::Fold;
use vectispire_storage::{Database, StorageError, notifications as store};

/// The outbox types this control plane delivers — the relay claims these and no other.
pub const HANDLED: &[&str] = &[
    DELIVERED[0].outbox_type(),
    DELIVERED[1].outbox_type(),
    DELIVERED[2].outbox_type(),
    DELIVERED[3].outbox_type(),
    DELIVERED[4].outbox_type(),
    token_alert::TYPE,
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
    mail: MailRelay,
    scan_id: i64,
    target: ScanTarget,
    fold: &Fold,
) -> Result<Vec<Addressed>, RoutingError> {
    let listeners = store::listeners(db, target).await?.with_mail_relay(mail);
    Ok(listeners.route(&store::delta(scan_id, fold))?)
}

/// What a delivery needs. `public_url` is the deployment's address (`VECTISPIRE_PUBLIC_URL`), linked from
/// the chat cards; `None` when it is not known.
#[derive(Debug, Clone, Copy)]
pub struct Channels<'a> {
    pub db: &'a Database,
    /// The installation's custody: the signing secret is sealed under it.
    pub keys: &'a Kms,
    pub http: &'a dyn JsonPost,
    pub public_url: Option<&'a str>,
    /// The deployment's mail relay; `None` when it has none.
    pub mail: Option<&'a Relay>,
}

impl Channels<'_> {
    /// Whether the deployment has a relay — the half of the mail channel that is not a setting.
    #[must_use]
    pub(crate) const fn mail_relay(&self) -> MailRelay {
        if self.mail.is_some() {
            MailRelay::Configured
        } else {
            MailRelay::Absent
        }
    }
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
        .map_err(|error| Undelivered::storage(&error))?
        .with_mail_relay(channels.mail_relay());
    let policy = policy_of(&settings);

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
        ChannelKind::Mail => {
            let content = mail_text::scan_delta(&payload, channels.public_url);
            let sent = send_mail(channels, &settings, &content, now).await?;
            tracing::info!(
                recipients = sent,
                scan_id = payload.scan_id,
                message_id = payload.message_id.as_deref().unwrap_or_default(),
                "mail sent"
            );
            Ok(())
        }
    }
}

/// A URL resolving to a private address is far more often a request forgery than an intranet endpoint.
const fn policy_of(settings: &NotificationSettings) -> Policy {
    if settings.allow_private_url {
        Policy::InternalAllowed
    } else {
        Policy::PublicOnly
    }
}

impl From<MailError> for Undelivered {
    /// Spring's `MailException` — the relay's refusal, an address that is not one.
    fn from(error: MailError) -> Self {
        Self::Failed {
            kind: "MailSendException",
            message: error.to_string(),
        }
    }
}

/// `MailNotificationChannel.sendText`'s body, past its switch: the relay, the recipients the setting names, the
/// message. **Fails, never swallows**: the caller turns a failure into a retry. How many it was sent to.
///
/// # Errors
/// No relay, no recipient, or the relay's refusal.
pub(crate) async fn send_mail(
    channels: &Channels<'_>,
    settings: &NotificationSettings,
    content: &MailContent,
    now: Instant,
) -> Result<usize, Undelivered> {
    let relay = channels.mail.ok_or_else(|| Undelivered::Failed {
        kind: "IllegalStateException",
        message: "No mail relay is configured on this deployment.".to_owned(),
    })?;
    let to = settings.mail_recipients();
    if to.is_empty() {
        return Err(Undelivered::Failed {
            kind: "IllegalStateException",
            message: "No recipient is configured for e-mail notifications.".to_owned(),
        });
    }
    relay.send(&to, content, now).await?;
    Ok(to.len())
}

/// `TokenAlertDelivery.deliver`: the queued alert handed to the channel its row names. A channel no longer
/// configured is [`Undelivered::Gone`] — abandoned with its reason, not retried for hours; one switched off
/// is held, as a scan's delta is.
///
/// # Errors
/// [`Undelivered`], each settled differently by the relay.
pub(crate) async fn deliver_alert(
    channels: &Channels<'_>,
    payload: &str,
    message_id: &str,
    now: Instant,
) -> Result<(), Undelivered> {
    let queued: Queued = serde_json::from_str(payload).map_err(|_| Undelivered::Failed {
        kind: "IllegalStateException",
        message: format!("Token alert {message_id} has an unreadable payload"),
    })?;
    // A row written by a newer version during an upgrade: an error, retried then abandoned — never a skip.
    let kind = ChannelKind::from_wire(&queued.channel).ok_or_else(|| Undelivered::Failed {
        kind: "IllegalStateException",
        message: format!(
            "Token alert {message_id} names an unknown channel: {}",
            queued.channel
        ),
    })?;
    let settings = store::settings(channels.db)
        .await
        .map_err(|error| Undelivered::storage(&error))?
        .with_mail_relay(channels.mail_relay());
    if !settings.is_configured(kind) {
        return Err(Undelivered::Gone(format!(
            "the {} channel is no longer configured",
            queued.channel
        )));
    }
    let on = store::switched_on(channels.db, kind)
        .await
        .map_err(|error| Undelivered::storage(&error))?;
    if !on {
        return Err(Undelivered::Held(kind.held_reason()));
    }
    let alert = &queued.alert;
    let policy = policy_of(&settings);
    match kind {
        ChannelKind::Webhook => {
            let secret = signing_secret(channels.keys, &settings.signing_secret).await?;
            let body = jackson_json(&token_alert::webhook(alert, message_id));
            let headers = signed(secret.as_ref(), now, &body);
            post(
                channels,
                &settings.webhook_url,
                &body,
                policy,
                kind.label(false),
                &headers,
            )
            .await?;
        }
        ChannelKind::Teams | ChannelKind::Slack | ChannelKind::Discord => {
            let body = match kind {
                ChannelKind::Teams => token_alert::teams(alert, channels.public_url),
                ChannelKind::Slack => token_alert::slack(alert, channels.public_url),
                _ => token_alert::discord(alert, channels.public_url),
            };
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
        }
        ChannelKind::Mail => {
            let content = mail_text::token_alert(alert, channels.public_url, message_id);
            send_mail(channels, &settings, &content, now).await?;
        }
    }
    tracing::info!(
        channel = kind.wire_name(),
        state = alert.notice.wire_name(),
        message_id,
        "a token's change of state delivered"
    );
    Ok(())
}

/// `TokenAlerts.changed`: what a token's change of state queues — its audit entry (`token_alert_audit`, and
/// through its operation the SIEM event), then one `token_alert` per global channel configured and switched on;
/// one row per destination, so a channel that is down is retried on its own.
///
/// # Errors
/// The settings or the switches could not be read.
pub(crate) async fn token_alert_messages(
    state: &crate::state::AppState,
    alert: &vectispire_domain::tickets::token::TokenAlert,
) -> Result<Vec<Outgoing>, StorageError> {
    let corrupt = |error: serde_json::Error| StorageError::Corrupt(error.to_string());
    let mut messages = vec![
        Outgoing::new(vectispire_domain::tickets::token::ALERT_AUDIT_TYPE, alert)
            .map_err(corrupt)?,
    ];
    let settings = store::settings(&state.db)
        .await?
        .with_mail_relay(state.mail_relay());
    let mut on = Vec::new();
    for kind in ChannelKind::ALL {
        if store::switched_on(&state.db, *kind).await? {
            on.push(*kind);
        }
    }
    for kind in token_alert::channels(&settings, |kind| on.contains(&kind)) {
        let queued = Queued {
            channel: kind.wire_name().to_owned(),
            alert: alert.clone(),
        };
        messages.push(Outgoing::new(token_alert::TYPE, &queued).map_err(corrupt)?);
    }
    Ok(messages)
}

/// A JSON body signed as every webhook message is (`OutboundPost.postSignedJson`) — the weekly report's.
///
/// # Errors
/// [`Undelivered`]: a secret no key opens, the guard's refusal, the destination's answer.
pub(crate) async fn post_signed(
    channels: &Channels<'_>,
    settings: &NotificationSettings,
    url: &str,
    body: &str,
    label: &str,
    now: Instant,
) -> Result<(), Undelivered> {
    let secret = signing_secret(channels.keys, &settings.signing_secret).await?;
    let headers = signed(secret.as_ref(), now, body);
    post(channels, url, body, policy_of(settings), label, &headers).await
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
    let secret = signing_secret(channels.keys, &settings.signing_secret).await?;
    let body = payload.encoded().map_err(|error| Undelivered::Failed {
        kind: "IllegalStateException",
        message: format!("Payload could not be serialized: {error}"),
    })?;
    let headers = signed(secret.as_ref(), now, &body);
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
            .filter(|url| vectispire_kernel::text::non_blank(Some(url)).is_some())
            .ok_or_else(|| {
                Undelivered::Gone(format!(
                    "team {team} no longer has a webhook — deleted, or its channel was cleared"
                ))
            }),
    }
}

/// The decrypted signing secret, or `None` when none is configured. **A configured secret that no key opens
/// refuses the delivery** rather than sending unsigned: a receiver that checks would reject the message, and
/// one that does not would accept a message Vectispire can no longer prove it sent — a security control
/// switching itself off after a key rotation, silently.
async fn signing_secret(keys: &Kms, stored: &str) -> Result<Option<Secret>, Undelivered> {
    if stored.is_empty() {
        return Ok(None);
    }
    let secret = keys
        .open(stored, &Context::notification_webhook_secret())
        .await;
    let Some(secret) = secret.into_plain() else {
        return Err(Undelivered::Failed {
            kind: "IllegalStateException",
            message: "A webhook signing secret is configured but cannot be decrypted by any configured key. \
                Refusing to send unsigned: a receiver that checks the signature would reject the message and one \
                that does not would accept an unprovable one. Restore the previous encryption key, or clear the \
                signing secret to send unsigned deliberately."
                .to_owned(),
        });
    };
    Ok(Some(secret))
}

/// The signature's headers — none without a secret.
fn signed(secret: Option<&Secret>, now: Instant, body: &str) -> Vec<(String, String)> {
    secret.map_or_else(Vec::new, |secret| {
        signature::headers(secret.expose(), now, body)
    })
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
