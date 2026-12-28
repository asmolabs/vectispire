//! The ceiling on refused bearer tokens, in front of every route — Java's `BearerRateLimitFilter`, whose
//! arithmetic is [`vectispire_domain::bearer_ceiling`].
//!
//! **Only credentialed requests, and only failures.** A request carrying no `Authorization` (nor, without
//! one, an `X-API-Key`) is not a credential attempt — the sign-in page, the published badge. A request whose
//! credential *worked* is not one either: an agent long-polling every thirty seconds must never be throttled
//! by a control meant for somebody guessing. So the count is taken after the route has run, by asking
//! whether the credential resolved into somebody — which the extractors that resolve one say as they go
//! ([`resolved`]); on a route none of them ran on, the credential is resolved here, once, as Java's filter
//! resolves every request's. A client past its budget is answered 429 before the route, whatever it sends.

use crate::auth::{self, Client};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, PoisonError};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::bearer_token;
use vectispire_domain::siem::SecurityEventType;
use vectispire_domain::tickets::client_bucket;
use vectispire_storage::audit::Record;

// Zero, the default, is "no extractor said": the credential is resolved after the route.
const AUTHENTICATED: u8 = 1;
const REFUSED: u8 = 2;

/// What the route's extractor found the credential to be, handed back to the ceiling through the request.
#[derive(Debug, Clone, Default)]
struct Resolution(Arc<AtomicU8>);

/// Called by every extractor that resolves a credential: whether it turned out to be somebody.
pub(crate) fn resolved(parts: &Parts, somebody: bool) {
    if let Some(resolution) = parts.extensions.get::<Resolution>() {
        resolution.0.store(
            if somebody { AUTHENTICATED } else { REFUSED },
            Ordering::Relaxed,
        );
    }
}

/// A bearer token, or an API key in `X-API-Key` when there is no `Authorization` — the alias the
/// authentication reads in exactly that case; counting the first alone left the second an unthrottled way to
/// try keys. Read as the authentication reads it, or a separator it accepts escapes the count.
fn carries_credential(headers: &HeaderMap) -> bool {
    match headers.get(header::AUTHORIZATION) {
        Some(value) => value.to_str().ok().and_then(bearer_token).is_some(),
        None => headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !vectispire_kernel::text::java_strip(v).is_empty()),
    }
}

pub(crate) async fn bearer_ceiling(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if !carries_credential(request.headers()) {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    let client = Client::from_parts(&parts);
    // The budget is the client's /64 in IPv6; the audit entry names the address itself.
    let bucket = client_bucket(&client.address);
    let waiting = state
        .access
        .bearer_failures
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .exhausted(&bucket, state.clock.now());
    if let Some(seconds) = waiting {
        return ApiError {
            retry_after_seconds: Some(seconds),
            ..ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                ProblemCode::RateLimited,
                format!(
                    "Too many refused credentials from this address. Try again in {seconds} seconds."
                ),
            )
        }
        .into_response();
    }
    let resolution = Resolution::default();
    parts.extensions.insert(resolution.clone());
    let headers = parts.headers.clone();
    let path = parts.uri.path().to_owned();
    let response = next.run(Request::from_parts(parts, body)).await;

    let somebody = match resolution.0.load(Ordering::Relaxed) {
        AUTHENTICATED => true,
        REFUSED => false,
        _ => match auth::present(&headers, &state, None).await {
            Ok(presented) => presented.is_some(),
            // Not classified, so not counted: a database that blinks must not lock clients out.
            Err(error) => {
                tracing::warn!(detail = %error.detail, "a credential could not be resolved for the bearer ceiling");
                true
            }
        },
    };
    if !somebody {
        failed(&state, &bucket, &client, &path).await;
    }
    response
}

/// One refused credential; the one that empties the client's budget is audited, signalling the SIEM — an
/// `ACCESS_DENIED` is also every ordinary 403, and this one is the ceiling.
async fn failed(state: &AppState, bucket: &str, client: &Client, path: &str) {
    let (emptied, description) = {
        let mut ceiling = state
            .access
            .bearer_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (
            ceiling.failed(bucket, state.clock.now()),
            ceiling.audit_description(),
        )
    };
    if emptied {
        state
            .audit(
                Record::new(AuditOperation::AccessDenied, path, description)
                    .from_client(Some(client.address.clone()), client.user_agent.clone())
                    .signalling(SecurityEventType::BearerTokenThrottled),
            )
            .await;
    }
}
