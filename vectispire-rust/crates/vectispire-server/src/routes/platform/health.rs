//! The container probe. Anonymous by design: a probe holds no session. It says up or down and
//! nothing else — a metrics page names internal structure and is not for whoever reaches the port. Down when
//! the database does not answer, when a background job is crash-looping, when one has stopped beating — hung
//! on a pass (`maintenance::JobHealth`) — and when Vault refuses the token of its custody (`kms::Kms::token_refused`).

use crate::health_service as service;
use crate::state::{AppState, Work};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use vectispire_domain::api::Health;

/// The contract's two answers, Java's shape (`{"status":…}`): `UP`, or `DOWN` with a 503.
fn said(up: bool) -> (StatusCode, Json<Health>) {
    let (status, word) = if up {
        (StatusCode::OK, "UP")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "DOWN")
    };
    (
        status,
        Json(Health {
            status: word.to_owned(),
        }),
    )
}

/// `UP` while the database answers and no background job is crash-looping or stalled; `DOWN` (503) otherwise. The shape
/// is Java's (`{"status":…}`), the external contract's: what failed is said in the log, never to the probe. The
/// image's `HEALTHCHECK` and the composition read this one; it is the readiness probe's answer too.
pub(in crate::routes) async fn health(State(state): State<AppState>) -> (StatusCode, Json<Health>) {
    said(service::ready(&state.work, &state.db, &state.keys).await)
}

/// `GET /actuator/health/readiness`: whether to route requests here — [`health`]'s answer, under the name
/// Kubernetes' readiness probe asks for. A pod that lost its database stops receiving traffic and is not killed.
pub(in crate::routes) async fn readiness(
    State(state): State<AppState>,
) -> (StatusCode, Json<Health>) {
    said(service::ready(&state.work, &state.db, &state.keys).await)
}

/// `GET /actuator/health/liveness`: whether only a restart would help — `DOWN` while a background job is hung on a
/// pass, and for nothing else. **The database is not asked**: a liveness probe that failed with it restarted every
/// pod at once whenever MySQL went away, each restart a cold start against a database still not answering, and
/// the requests in flight cut. A crash-looping job is not a reason either: its supervisor already restarts it, with
/// a back-off, and a process restart would cut the requests in flight to run the same failing turn again.
///
/// What it reads is all it extracts — the jobs' sub-state, through `FromRef`.
pub(in crate::routes) async fn liveness(
    State(work): State<std::sync::Arc<Work>>,
) -> (StatusCode, Json<Health>) {
    said(service::alive(&work).await)
}

/// `GET /actuator/encryption`: which key every sealed store depends on — what the rotation procedure reads to
/// say a rotation of `ENCRYPTION_KEY` is finished. An administrator's own session only, as Java's
/// `ActuatorAccess` allows: not a key, not a session owing a new password (`Caller`'s default admission and
/// requirement). How many values stand where, never what they hold.
pub(in crate::routes) async fn encryption(
    State(state): State<AppState>,
    _caller: crate::auth::Caller<crate::auth::Administrator>,
) -> crate::error::ApiResult<Json<vectispire_domain::encryption_census::EncryptionReport>> {
    Ok(Json(crate::encryption_census::take(&state).await?.into()))
}
