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
