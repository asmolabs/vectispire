//! The container probe. Anonymous by design: a probe holds no session. It says up or down and
//! nothing else — a metrics page names internal structure and is not for whoever reaches the port. Down when
//! the database does not answer, when a background job is crash-looping, when one has stopped beating — hung
//! on a pass (`maintenance::JobHealth`) — and when Vault refuses the token of its custody (`kms::Kms::token_refused`).

use crate::state::{AppState, Work};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use vectispire_domain::api::Health;

/// `UP` while the database answers and no background job is crash-looping or stalled; `DOWN` (503) otherwise. The shape
/// is Java's (`{"status":…}`), the external contract's: what failed is said in the log, never to the probe.
///
/// What it reads is all it extracts — the database and the jobs' sub-state, each through `FromRef`.
pub async fn health(
    State(db): State<vectispire_storage::Database>,
    State(work): State<std::sync::Arc<Work>>,
    State(keys): State<crate::kms::Kms>,
) -> (StatusCode, Json<Health>) {
    let down = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(Health {
                status: "DOWN".to_owned(),
            }),
        )
    };
    let failing = work.jobs.failing();
    if !failing.is_empty() {
        // A relay or a lease reclaim that keeps panicking leaves the instance serving requests and doing none
        // of what they queue: that is not an instance to route to.
        tracing::warn!(jobs = ?failing, "health: background jobs are failing");
        return down();
    }
    let stalled = work.jobs.stalled();
    if !stalled.is_empty() {
        // Hung on an await: from outside, a job that never ends its pass looks like one that runs.
        tracing::error!(jobs = ?stalled, "health: background jobs have stopped beating — hung on a pass");
        return down();
    }
    if keys.token_refused() {
        // Expired or revoked: no secret is sealed or opened — second factors, deploy keys, integrations. A restart
        // reads the token afresh; one that still holds a dead token stops at start, loudly.
        tracing::error!("health: Vault refuses the token of its custody");
        return down();
    }
    match db.ping().await {
        Ok(()) => (
            StatusCode::OK,
            Json(Health {
                status: "UP".to_owned(),
            }),
        ),
        Err(error) => {
            tracing::warn!(%error, "health: the database does not answer");
            down()
        }
    }
}

/// `GET /actuator/encryption`: which key every sealed store depends on — what the rotation procedure reads to
/// say a rotation of `ENCRYPTION_KEY` is finished. An administrator's own session only, as Java's
/// `ActuatorAccess` allows: not a key, not a session owing a new password (`Caller`'s default admission and
/// requirement). How many values stand where, never what they hold.
pub async fn encryption(
    State(state): State<AppState>,
    _caller: crate::auth::Caller<crate::auth::Administrator>,
) -> crate::error::ApiResult<Json<vectispire_domain::encryption_census::EncryptionReport>> {
    Ok(Json(crate::encryption_census::take(&state).await?.into()))
}
