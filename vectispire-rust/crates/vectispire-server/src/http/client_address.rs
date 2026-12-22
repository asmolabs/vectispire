//! The client's address, resolved once at the head of the chain — Java's `ClientAddressFilter` over
//! `TrustedProxies` ([`vectispire_domain::client_address`]).
//!
//! **One resolution for every reader**: the sign-in doors' bucket, the bearer ceiling, the webhook's limit,
//! the password throttle and every audit entry read [`crate::auth::Client`], which takes what this layer
//! put in the request. Java's throttles resolved the client and its audit entries read the peer, so behind
//! a balancer every line of the log named the balancer — the one fact an investigation starts from.

use crate::state::AppState;
use axum::RequestExt as _;
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use std::net::SocketAddr;

/// The address [`resolve`] decided, read back by [`crate::auth::Client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedClient(pub String);

/// The peer as the connection gives it, `unknown` when no connection information exists (a test calling the
/// router directly) — what Java's container answers.
pub(crate) fn peer_of(extensions: &axum::http::Extensions) -> String {
    extensions.get::<ConnectInfo<SocketAddr>>().map_or_else(
        || "unknown".to_owned(),
        |ConnectInfo(peer)| peer.ip().to_string(),
    )
}

/// Every `X-Forwarded-For` line in the order received — the container's `getHeaders`. A line that is not
/// ASCII is read as ISO-8859-1, as the servlet container reads header bytes; such a hop is no address, and
/// the trusted proxy that wrote it stands for it.
fn forwarded_lines(request: &Request) -> Vec<String> {
    request
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .map(|value| value.as_bytes().iter().map(|&b| char::from(b)).collect())
        .collect()
}

/// Resolves the client and records it in the request, for everything after.
pub(crate) async fn resolve(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    // Through the extractor, which also reads the address a test's `MockConnectInfo` gives.
    let peer = request
        .extract_parts::<ConnectInfo<SocketAddr>>()
        .await
        .map_or_else(
            |_| "unknown".to_owned(),
            |ConnectInfo(peer)| peer.ip().to_string(),
        );
    let lines = forwarded_lines(&request);
    let client = state
        .access
        .trusted_proxies
        .client_address(&peer, lines.iter().map(String::as_str));
    request.extensions_mut().insert(ResolvedClient(client));
    next.run(request).await
}
