//! `POST /api/v1/tickets/webhook/{provider}` — a tracker calling back. **Anonymous by necessity** (the
//! caller is the tracker: Jira holds no session), so the secret is the whole of its authentication, and
//! the route is listed in `ANONYMOUS`. An external contract: Java's order of refusals, its statuses, its
//! sentences, its answer — `TicketingWebhookController` and `TicketingWebhookService`.
//!
//! The order, Java's: a flood is refused before any work (429, per address); the body is read under its
//! ceiling (413); an empty body, then an unknown provider, are 400; no secret is 403, a wrong one 401 —
//! each audited sparingly; a body already seen answers 200 and does nothing; a suspended tracker's
//! delivery is remembered, answered 200 and ignored; only then is the body read as JSON.
//!
//! **Two calls, because the body is read between them**: `tickets_service::admit` refuses a flood before a
//! byte of the body is taken, and `tickets_service::deliver` does everything that follows the route's own
//! parsing — one call would read the body of an address already refused, or judge the provider before the flood.

use crate::auth::Client;
use crate::error::{ApiError, ApiResult};
use crate::extract::RawBody;
use crate::state::AppState;
use crate::tickets_service as service;
use axum::Json;
use axum::extract::{FromRequest as _, Path, Request, State};
use axum::http::HeaderMap;
use vectispire_domain::ticket_provider::TicketProvider;
use vectispire_domain::tickets::{self, BODY_LIMIT, Presented, WebhookRefusal, WebhookSyncResult};
use vectispire_kernel::secret::Secret;

/// What Spring answers for a missing body, before the controller runs.
const NO_BODY: &str =
    "The request body could not be read: it is not JSON, or not the shape this route expects.";

pub(in crate::routes) async fn webhook(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    client: Client,
    request: Request,
) -> ApiResult<Json<WebhookSyncResult>> {
    let now = state.clock.now();
    service::admit(&state, &client, now).await?;
    let headers = request.headers().clone();
    let RawBody(bytes) = RawBody::<BODY_LIMIT>::from_request(request, &state).await?;
    if bytes.is_empty() {
        return Err(ApiError::bad_request(NO_BODY));
    }
    let provider =
        TicketProvider::lenient(&provider).ok_or(WebhookRefusal::UnsupportedProvider(provider))?;
    let body = tickets::decoded_body(header(&headers, "content-type").as_deref(), &bytes);
    let presented = Presented {
        gitlab_token: header(&headers, "x-gitlab-token").map(Secret::new),
        github_signature: header(&headers, "x-hub-signature-256"),
        shared_token: header(&headers, "x-vectispire-token").map(Secret::new),
    };
    Ok(Json(
        service::deliver(&state, &client, provider, &presented, &body, now).await?,
    ))
}

/// A header as `@RequestHeader String` reads it: each value's bytes as ISO-8859-1, several values
/// joined by commas; absent is `None`.
fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    let values: Vec<String> = headers
        .get_all(name)
        .iter()
        .map(|value| value.as_bytes().iter().map(|b| char::from(*b)).collect())
        .collect();
    (!values.is_empty()).then(|| values.join(","))
}
