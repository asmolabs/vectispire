//! The per-address bucket in front of the sign-in doors — Java's `LoginRateLimitFilter`: ten attempts a
//! minute from one address (its /64 in IPv6), refilled continuously, before any account is looked up, any
//! Argon2 derivation runs or any hand-off is traded. A burst is dropped before it costs anything worth
//! spending; the account throttle ([`crate::throttle`]) keeps guarding what one address cannot show.
//!
//! **Every anonymous door, not only the first**: the password, the second factor's code, single sign-on's
//! hand-off — and, with a session, the two that verify a secret again (the second factor's removal, the
//! password change): a session left open is not a licence to guess what stands behind it. Layered on those
//! routes alone, so it limits exactly what the router routes there — Java compared the decoded path, after a
//! `%6C` walked past a comparison of the raw one; axum routes the path as sent, and a spelling it does not
//! route is a 404 that reached nothing.
//!
//! **Per process**, as Java's was. The map is bounded: past ten thousand addresses the least recently
//! refilled is dropped ([`DeliveryBudget`]).

use crate::auth::Client;
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::sync::{Mutex, PoisonError};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::tickets::{DeliveryBudget, client_bucket};
use vectispire_kernel::instant::Duration;

/// `LoginRateLimitFilter.DEFAULT_CAPACITY` and `DEFAULT_REFILL_PERIOD`.
pub(crate) const DEFAULT_ATTEMPTS: u32 = 10;
pub(crate) const DEFAULT_WINDOW: Duration = Duration::minutes(1);

/// The buckets, one per address.
#[derive(Debug)]
pub struct SignInBucket(Mutex<DeliveryBudget>);

impl Default for SignInBucket {
    fn default() -> Self {
        Self::new(DEFAULT_ATTEMPTS, DEFAULT_WINDOW)
    }
}

impl SignInBucket {
    /// `vectispire.security.login-attempts-per-window` and `login-attempt-window`. **A ceiling of zero would
    /// refuse every sign-in, the operator's included**: it falls back to the shipped value, as Java's does.
    #[must_use]
    pub fn new(attempts: u32, window: Duration) -> Self {
        let attempts = if attempts == 0 {
            DEFAULT_ATTEMPTS
        } else {
            attempts
        };
        let window = if window.is_positive() {
            window
        } else {
            DEFAULT_WINDOW
        };
        Self(Mutex::new(DeliveryBudget::new(attempts, window)))
    }
}

/// Spends one attempt of the caller's address, or answers Java's 429.
pub(crate) async fn sign_in_bucket(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let bucket = client_bucket(&Client::from_parts(&parts).address);
    let spent = state
        .access
        .sign_in_bucket
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .spend(&bucket, state.clock.now());
    match spent {
        Ok(()) => next.run(Request::from_parts(parts, body)).await,
        Err(seconds) => {
            let mut response = ApiError {
                retry_after_seconds: Some(seconds),
                ..ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    ProblemCode::RateLimited,
                    format!(
                        "Rate limit exceeded. Too many login attempts. Please try again in {seconds} seconds."
                    ),
                )
            }
            .into_response();
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response
                    .headers_mut()
                    .insert("x-rate-limit-retry-after-seconds", value);
            }
            response
        }
    }
}
