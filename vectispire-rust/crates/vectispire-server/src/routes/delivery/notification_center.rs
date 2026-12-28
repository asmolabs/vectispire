//! `/api/v1/notifications` — each channel's state, and the connectivity test (Java's
//! `NotificationCenterController`, `NotificationTestService`).
//!
//! **The test posts to somebody else's Slack or Teams**: a route that emits outbound traffic on demand is the
//! security lead's. It goes through the delivery every scan notification goes through ([`crate::notify`]):
//! the governor's switch asked first (409 `integration-disabled`), the guard asked at the send, the connection
//! pinned. **Delivered or not, and nothing of why** — the cause is logged, never answered: quoting the
//! sender's words made the button a scanner of the internal network. The reads and the delivery are
//! `notification_center_service`'s.

use crate::auth::{AnyAccount, Caller, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::notification_center_service as service;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use vectispire_domain::notification_center::{self, ChannelStatus, TestResult};

/// `GET /api/v1/notifications/channels`: the channels the governor has switched on, their destinations
/// withheld from non-administrators and masked for administrators.
pub(in crate::routes) async fn channels(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<Vec<ChannelStatus>>> {
    Ok(Json(
        service::channels(&state, caller.account.role.is_administrative()).await?,
    ))
}

/// `POST /api/v1/notifications/test/{channel}`: one test message, delivered or not.
pub(in crate::routes) async fn test(
    State(state): State<AppState>,
    _caller: Caller<SecurityLead>,
    Path(channel): Path<String>,
) -> ApiResult<Json<TestResult>> {
    let kind = notification_center::channel_named(&channel).ok_or_else(|| {
        ApiError::not_found(format!(
            "Unknown notification channel type: {}",
            channel.chars().take(64).collect::<String>()
        ))
    })?;
    Ok(Json(service::test(&state, kind).await?))
}
