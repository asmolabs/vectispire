//! `/api/v1/notifications` — each channel's state, and the connectivity test (Java's
//! `NotificationCenterController`, `NotificationTestService`).
//!
//! **The test posts to somebody else's Slack or Teams**: a route that emits outbound traffic on demand is the
//! security lead's. It goes through the delivery every scan notification goes through ([`crate::notify`]):
//! the governor's switch asked first (409 `integration-disabled`), the guard asked at the send, the connection
//! pinned. **Delivered or not, and nothing of why** — the cause is logged, never answered: quoting the
//! sender's words made the button a scanner of the internal network.

use crate::auth::{AnyAccount, Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::notify::{Channels, Undelivered};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::integrations::{Integration, IntegrationDisabled};
use vectispire_domain::notification_center::{self, ChannelStatus, NOT_DELIVERED, TestResult};
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_storage::notifications as store;

fn integration_of(kind: ChannelKind) -> Integration {
    match kind {
        ChannelKind::Webhook => Integration::NotificationWebhook,
        ChannelKind::Teams => Integration::NotificationTeams,
        ChannelKind::Slack => Integration::NotificationSlack,
        ChannelKind::Discord => Integration::NotificationDiscord,
        ChannelKind::Mail => Integration::NotificationMail,
    }
}

/// `GET /api/v1/notifications/channels`: the channels the governor has switched on, their destinations
/// masked.
pub(in crate::routes) async fn channels(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<Vec<ChannelStatus>>> {
    let settings = store::settings(&state.db)
        .await?
        .with_mail_relay(state.mail_relay());
    let mut on = Vec::new();
    for kind in ChannelKind::ALL {
        if store::switched_on(&state.db, *kind).await? {
            on.push(*kind);
        }
    }
    Ok(Json(notification_center::statuses(&settings, |kind| {
        on.contains(&kind)
    })))
}

/// `POST /api/v1/notifications/test/{channel}`: one test message, delivered or not.
pub(in crate::routes) async fn test(
    State(state): State<AppState>,
    _caller: Caller<SecurityLead>,
    Path(channel): Path<String>,
) -> ApiResult<Json<TestResult>> {
    let now = state.clock.now();
    let kind = notification_center::channel_named(&channel).ok_or_else(|| {
        ApiError::not_found(format!(
            "Unknown notification channel type: {}",
            channel.chars().take(64).collect::<String>()
        ))
    })?;
    // Before "not configured": a disabled channel is not one to configure either, and the refusal says why.
    if !store::switched_on(&state.db, kind).await? {
        return Err(IntegrationDisabled(integration_of(kind)).into());
    }
    let settings = store::settings(&state.db)
        .await?
        .with_mail_relay(state.mail_relay());
    let result = |success: bool, message: String| TestResult {
        kind,
        success,
        message,
        tested_at: now,
    };
    if !settings.is_configured(kind) {
        return Ok(Json(result(
            false,
            "Channel is not configured with a destination URL/recipient.".to_owned(),
        )));
    }
    // The queued row's form, as the relay hands `deliver` one: it reads the record back and posts it as Jackson
    // writes it (`Payload::encoded`), the bytes the signature covers.
    let payload = serde_json::to_string(&notification_center::test_payload(now))
        .map_err(|e| ApiError::internal(&e))?;
    let channels = Channels {
        db: &state.db,
        keys: &state.keys,
        http: state.egress.http.as_ref(),
        public_url: state.work.scanning.public_url.as_deref(),
        mail: state.egress.mail.as_deref(),
    };
    match crate::notify::deliver(&channels, kind.outbox_type(), &payload, None, now).await {
        Ok(()) => Ok(Json(result(
            true,
            format!(
                "Test payload successfully dispatched to {}",
                kind.outbox_type()
            ),
        ))),
        Err(undelivered) => {
            let cause = match &undelivered {
                Undelivered::Held(reason) | Undelivered::Gone(reason) => reason.clone(),
                Undelivered::Failed { .. } => undelivered.recorded_error(),
            };
            tracing::warn!(channel = kind.wire_name(), %cause, "notification test failed");
            Ok(Json(result(false, NOT_DELIVERED.to_owned())))
        }
    }
}
