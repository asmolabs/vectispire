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
//! this one is signing out, and asks nothing.

use crate::auth::{Caller, Personal};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::routes::accounts::ListQuery;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::SessionViewExt;
use vectispire_domain::session::{
    EndSessionsQuery, OthersNotSaid, ReauthenticationRequired, SessionView, SessionsEnded,
    recently_signed_in,
};
use vectispire_kernel::ids::{InvalidSessionId, SessionId};
use vectispire_storage::sessions;

impl From<InvalidSessionId> for ApiError {
    fn from(error: InvalidSessionId) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<OthersNotSaid> for ApiError {
    fn from(error: OthersNotSaid) -> Self {
        Self::bad_request(error.to_string())
    }
}

impl From<ReauthenticationRequired> for ApiError {
    fn from(error: ReauthenticationRequired) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ProblemCode::ReauthenticationRequired,
            error.to_string(),
        )
    }
}

/// The caller's sign-in is recent enough to end another of its sessions.
fn recent(state: &AppState, caller: &Caller<Personal>) -> Result<(), ReauthenticationRequired> {
    if recently_signed_in(caller.credential.opened_at, state.clock.now()) {
        Ok(())
    } else {
        Err(ReauthenticationRequired)
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("Session not found.")
}

/// `GET /api/v1/me/sessions`: the caller's live sessions, the newest first, the one asking marked — all of
/// them or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<SessionView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let now = state.clock.now();
    let live = sessions::live(
        &state.db,
        vectispire_kernel::ids::UserId(caller.account.id),
        now,
        now - state.access.sessions.idle_lifetime,
    )
    .await?;
    let views: Vec<SessionView> = live
        .into_iter()
        .map(|session| SessionView::of(session, &caller.credential.id))
        .collect();
    Ok(Json(match window {
        Some(window) => window.cut(&views),
        None => views,
    }))
}

/// `DELETE /api/v1/me/sessions/{id}`: ends one of the caller's sessions — this one too, which is signing out.
pub(in crate::routes) async fn end(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Path(raw): Path<String>,
) -> ApiResult<StatusCode> {
    let id = SessionId::parse(&raw)?;
    if id != caller.credential.id {
        recent(&state, &caller)?;
    }
    if !sessions::end(
        &state.db,
        vectispire_kernel::ids::UserId(caller.account.id),
        &id,
    )
    .await?
    {
        return Err(not_found());
    }
    let which = if id == caller.credential.id {
        "this session (signed out)"
    } else {
        "another of its sessions"
    };
    state
        .audit(caller.record(
            AuditOperation::SessionEnded,
            caller.account.id.to_string(),
            format!("{} ended {which}", caller.account.username),
        ))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/me/sessions?others=true`: ends every session of the caller's but this one.
pub(in crate::routes) async fn end_others(
    State(state): State<AppState>,
    caller: Caller<Personal>,
    Params(query): Params<EndSessionsQuery>,
) -> ApiResult<Json<SessionsEnded>> {
    query.others()?;
    recent(&state, &caller)?;
    let ended = sessions::delete_others(
        &state.db,
        vectispire_kernel::ids::UserId(caller.account.id),
        Some(&caller.credential.hash),
    )
    .await?;
    state
        .audit(caller.record(
            AuditOperation::SessionEnded,
            caller.account.id.to_string(),
            format!(
                "{} ended every other session ({ended})",
                caller.account.username
            ),
        ))
        .await;
    Ok(Json(SessionsEnded { ended }))
}
