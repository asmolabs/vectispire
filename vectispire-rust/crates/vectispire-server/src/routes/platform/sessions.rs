//! `/api/v1/me/sessions` — a person's own sessions (ASVS V7.5.2): the live ones listed, one ended, or every
//! other one. **A screen's routes**, and an improvement on Java, which had no such screen: a session stolen
//! from a workstation lived its twelve hours unless its owner changed the password.
//!
//! A session is named by its `public_id` ([`SessionId`]), **never by the token's hash** — the table's key,
//! which no answer carries. An id the caller holds no session under is answered 404, the id of another
//! account's session included: the refusal says nothing of whether it exists.
//!
//! **Ending another session asks for a recent sign-in** (ASVS V7.5.2: "having authenticated again"): a
//! session that began more than five minutes ago is refused `403 reauthentication-required`, and the screen
//! signs in again. A thief holding one stolen token cannot shut the owner out of the other sessions; ending
//! this one is signing out, and asks nothing. That rule, the reads and the audit entries are
//! [`crate::sessions_service`]'s.

use crate::auth::{Caller, Personal};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::routes::accounts::ListQuery;
use crate::sessions_service as service;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::session::{EndSessionsQuery, SessionView, SessionsEnded};
use vectispire_kernel::ids::SessionId;

/// `GET /api/v1/me/sessions`: the caller's live sessions, the newest first, the one asking marked — all of
/// them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<SessionView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&state, &caller, window).await?))
}

/// `DELETE /api/v1/me/sessions/{id}`: ends one of the caller's sessions — this one too, which is signing out.
pub(in crate::routes) async fn end(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Path(raw): Path<String>,
) -> ApiResult<StatusCode> {
    let id = SessionId::parse(&raw)?;
    service::end(&state, &caller, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/me/sessions?others=true`: ends every session of the caller's but this one.
pub(in crate::routes) async fn end_others(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Params(query): Params<EndSessionsQuery>,
) -> ApiResult<Json<SessionsEnded>> {
    query.others()?;
    Ok(Json(service::end_others(&state, &caller).await?))
}
