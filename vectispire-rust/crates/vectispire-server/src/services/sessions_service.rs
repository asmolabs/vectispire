//! A person's own sessions (ASVS V7.5.2) — what `routes::sessions` calls: the live ones listed, one ended,
//! or every other one. The caller comes whole (`&Caller<Personal>`): the session it holds is what marks
//! "this one", what dates its sign-in and what the others are told apart from.
//!
//! **Ending another session asks for a recent sign-in** (ASVS V7.5.2: "having authenticated again"): a
//! session that began more than five minutes ago is refused `403 reauthentication-required`, and the screen
//! signs in again. A thief holding one stolen token cannot shut the owner out of the other sessions; ending
//! this one is signing out, and asks nothing.

use crate::auth::{Caller, Personal};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::session::SessionViewExt;
use vectispire_domain::session::{
    OthersNotSaid, ReauthenticationRequired, SessionView, SessionsEnded, recently_signed_in,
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

/// The caller's live sessions, the newest first, the one asking marked — all of them or one page.
pub(crate) async fn list(
    state: &AppState,
    caller: &Caller<Personal>,
    window: Option<ListWindow>,
) -> ApiResult<Vec<SessionView>> {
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
    Ok(match window {
        Some(window) => window.cut(&views),
        None => views,
    })
}

/// Ends one of the caller's sessions — this one too, which is signing out.
pub(crate) async fn end(
    state: &AppState,
    caller: &Caller<Personal>,
    id: &SessionId,
) -> ApiResult<()> {
    if *id != caller.credential.id {
        recent(state, caller)?;
    }
    if !sessions::end(
        &state.db,
        vectispire_kernel::ids::UserId(caller.account.id),
        id,
    )
    .await?
    {
        return Err(not_found());
    }
    let which = if *id == caller.credential.id {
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
    Ok(())
}

/// Ends every session of the caller's but this one.
pub(crate) async fn end_others(
    state: &AppState,
    caller: &Caller<Personal>,
) -> ApiResult<SessionsEnded> {
    recent(state, caller)?;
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
    Ok(SessionsEnded { ended })
}
