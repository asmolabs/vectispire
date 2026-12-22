//! Each forge connection's token expiry, announced fourteen days ahead and when it passes — once per change,
//! never every hour (decision 0037 §2) — Java's `ForgeTokenWatch` and `ForgeTokenWatchTask`.
//!
//! **Why**: the expiry the forge reported was shown on the connections' list and nowhere else, so a token that
//! lapsed left every discovery of its connection failing until somebody opened that list. A change of what
//! there is to say — `expires_soon`, `expired`, and back to nothing once the token is replaced — is an alert
//! (`token_alert_audit` and one message per configured channel, [`crate::notify::token_alert_messages`]), as
//! the tracker token's are.
//!
//! **Said once**: what was said is kept in a row per connection (`forge_token_announced:<id>`, outside the
//! settings catalogue), moved by a conditional update in the transaction that queues the alert — of the
//! instances whose hourly turns notice the same change, one announces it, and a restart says nothing again.
//! The row goes with its connection. **The expiry only**: nothing here calls the forge; the date it reported
//! at the last probe is compared with the clock.

use crate::state::AppState;
use vectispire_domain::forges::StoredConnection;
use vectispire_domain::tickets::token::{FORGE_ANNOUNCED, Notice, Standing, TokenAlert};
use vectispire_storage::tracker_token;

/// How often the dates are compared: what moves is the date, at an hour nobody chose.
pub(crate) const INTERVAL: std::time::Duration = std::time::Duration::from_secs(3_600);

/// Every connection's token compared with the clock, and each change announced; how many this instance
/// announced. **Never fails**: a connection whose announcement fails is logged and tried again next hour,
/// and the others are not held back by it.
pub async fn watch(state: &AppState) -> usize {
    let connections = match vectispire_storage::forges::connections(&state.db).await {
        Ok(connections) => connections,
        Err(error) => {
            tracing::warn!(%error, "The forge connections' tokens could not be checked");
            return 0;
        }
    };
    let now = state.clock.now();
    let mut announced = 0;
    for connection in &connections {
        match watch_one(state, connection, now).await {
            Ok(true) => announced += 1,
            Ok(false) => {}
            Err(error) => tracing::warn!(
                connection = %connection.id,
                %error,
                "The token of a forge connection could not be checked"
            ),
        }
    }
    announced
}

/// The forge, for a reader: its edition and its address — never the token.
fn where_of(connection: &StoredConnection) -> String {
    format!("{} at {}", connection.edition.label(), connection.base_url)
}

async fn watch_one(
    state: &AppState,
    connection: &StoredConnection,
    now: vectispire_kernel::instant::Instant,
) -> vectispire_storage::Result<bool> {
    let current = Notice::of(false, Standing::of(connection.token_expires_at, now));
    let key = format!("{FORGE_ANNOUNCED}{}", connection.id);
    let expected = tracker_token::announced_under(&state.db, &key).await?;
    let previous = Notice::read(Some(&expected));
    if previous == current {
        return Ok(false);
    }
    let alert = TokenAlert::forge(
        &connection.id.to_string(),
        &connection.name,
        &where_of(connection),
        current,
        previous,
        connection.token_expires_at,
        now,
    );
    let messages = crate::notify::token_alert_messages(state, &alert).await?;
    let said = tracker_token::announce_under(
        &state.db,
        &key,
        &expected,
        current.wire_name(),
        &messages,
        now,
    )
    .await?;
    if said {
        let expiry = connection
            .token_expires_at
            .map_or_else(|| "null".to_owned(), |at| at.java_string());
        match current {
            Notice::ExpiresSoon => tracing::warn!(
                "The token of forge connection {} expires on {expiry}: replace it before then.",
                connection.name
            ),
            Notice::Expired | Notice::Refused => tracing::warn!(
                "The token of forge connection {} expired on {expiry}: replace it.",
                connection.name
            ),
            Notice::None => tracing::info!(
                "The token of forge connection {} is no longer expired nor about to expire.",
                connection.name
            ),
        }
    }
    Ok(said)
}

/// Hourly, on every instance — the conditional update lets one of them announce each change.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            watch(&state).await;
        }
    })
}
