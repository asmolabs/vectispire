//! The container probe. Anonymous by design: a probe holds no session. It says up or down and
//! nothing else — a metrics page names internal structure and is not for whoever reaches the port.

use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use vectispire_domain::api::Health;

pub async fn health(State(state): State<AppState>) -> (StatusCode, Json<Health>) {
    match state.db.ping().await {
        Ok(()) => (
            StatusCode::OK,
            Json(Health {
                status: "UP".to_owned(),
            }),
        ),
        Err(error) => {
            tracing::warn!(%error, "health: the database does not answer");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(Health {
                    status: "DOWN".to_owned(),
                }),
            )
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
