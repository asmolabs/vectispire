//! The two browser routes of single sign-on — `GET /oauth2/authorization/oidc` and
//! `GET /login/oauth2/code/oidc`, Spring Security's paths, which every realm configured for the Java
//! control plane names as its redirect URI. Anonymous: they are how a session comes to exist. Without a
//! provider they answer what an unknown route answers — an optional feature that is off is absent, not
//! present and refusing. What they do is [`crate::single_sign_on`]'s.

use crate::auth::Client;
use crate::error::ApiError;
use crate::single_sign_on::query_pairs;
use crate::state::AppState;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use vectispire_domain::problem::ProblemCode;

fn absent() -> Response {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ProblemCode::NoSuchRoute,
        "No such route.",
    )
    .into_response()
}

/// The browser handed to the provider; `returnUrl`, the page to come back to, remembered here.
pub(in crate::routes) async fn start(
    State(state): State<AppState>,
    client: Client,
    RawQuery(query): RawQuery,
) -> Response {
    let pairs = query_pairs(query.as_deref());
    let return_url = pairs
        .iter()
        .find(|(name, _)| name == "returnUrl")
        .map(|(_, value)| value.as_str());
    let sign_on = std::sync::Arc::clone(&state.access.sign_on);
    sign_on
        .start(&state, &client, return_url)
        .await
        .unwrap_or_else(absent)
}

/// The provider's answer: the sign-in made, or refused, and the browser back on the sign-in screen.
pub(in crate::routes) async fn callback(
    State(state): State<AppState>,
    client: Client,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let pairs = query_pairs(query.as_deref());
    let sign_on = std::sync::Arc::clone(&state.access.sign_on);
    sign_on
        .callback(&state, &headers, &pairs, &client)
        .await
        .unwrap_or_else(absent)
}
