//! Each notification channel's state, and the connectivity test — what `routes::notification_center` calls
//! (Java's `NotificationTestService`).
//!
//! **The test posts to somebody else's Slack or Teams.** It goes through the delivery every scan notification
//! goes through ([`crate::notify`]): the governor's switch asked first (409 `integration-disabled`), the guard
//! asked at the send, the connection pinned. **Delivered or not, and nothing of why** — the cause is logged,
//! never answered: quoting the sender's words made the button a scanner of the internal network.

use crate::error::{ApiError, ApiResult};
use crate::notify::{Channels, Undelivered};
use crate::state::AppState;
use vectispire_domain::integrations::IntegrationDisabled;
use vectispire_domain::notification_center::{self, ChannelStatus, NOT_DELIVERED, TestResult};
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_storage::notifications as store;

/// The channels the governor has switched on, their destinations masked for administrators and withheld
/// from every other account (`Sensitivity::Secret`).
pub(crate) async fn channels(
    state: &AppState,
    show_destination: bool,
) -> ApiResult<Vec<ChannelStatus>> {
    let settings = store::settings(&state.db)
        .await?
        .with_mail_relay(state.mail_relay());
    let mut on = Vec::new();
    for kind in ChannelKind::ALL {
        if store::switched_on(&state.db, *kind).await? {
            on.push(*kind);
        }
    }
    Ok(notification_center::statuses(
        &settings,
        |kind| on.contains(&kind),
        show_destination,
    ))
}

/// One test message to `kind`'s channel, delivered or not.
pub(crate) async fn test(state: &AppState, kind: ChannelKind) -> ApiResult<TestResult> {
    let now = state.clock.now();
    // Before "not configured": a disabled channel is not one to configure either, and the refusal says why.
    if !store::switched_on(&state.db, kind).await? {
        return Err(IntegrationDisabled(notification_center::integration_of(kind)).into());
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
        return Ok(result(
            false,
            "Channel is not configured with a destination URL/recipient.".to_owned(),
        ));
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
        Ok(()) => Ok(result(
            true,
            format!(
                "Test payload successfully dispatched to {}",
                kind.outbox_type()
            ),
        )),
        Err(undelivered) => {
            let cause = match &undelivered {
                Undelivered::Held(reason) | Undelivered::Gone(reason) => reason.clone(),
                Undelivered::Failed { .. } => undelivered.recorded_error(),
            };
            tracing::warn!(channel = kind.wire_name(), %cause, "notification test failed");
            Ok(result(false, NOT_DELIVERED.to_owned()))
        }
    }
}
