//! `/api/v1/me/…` for the simplified view: the checklist lines that ask the caller, and whom the caller can ask.
//!
//! **About the caller only.** No path names an account: whatever these routes read is reached from the session's
//! own account ([`crate::my_work_service`], the checklists' own service), so there is no id to change to read
//! somebody else's. A session only (`Caller<AnyAccount>`, no
//! key scope): a home page is a person's, not an integration's.
//!
//! **Names, never addresses.** Every account in the answer is shown by the name the checklist contacts already
//! show it by (`checklists::contacts::display_name`), which refuses one that reads like an address — the champions
//! and the CISOs are named to every account, and an address list of them is not what this page is for.

use crate::auth::{Actor, AnyAccount, Caller};
use crate::checklists::service::{self, Context};
use crate::error::ApiResult;
use crate::my_work_service;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::my_work::{ChecklistLinesForYou, WhoToAsk};

/// `GET /api/v1/me/checklist-lines`: the lines of the open checklists that ask the caller, one entry a project.
pub(in crate::routes) async fn checklist_lines(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<Vec<ChecklistLinesForYou>>> {
    let ctx = Context::from(&state);
    Ok(Json(service::lines_for(&ctx, &Actor::from(&caller)).await?))
}

/// `GET /api/v1/me/who-to-ask`: the security champions of the caller's teams, the CISOs, and whoever answers the
/// other lines of the checklists that ask the caller. The caller is left out of every list.
pub(in crate::routes) async fn who_to_ask(
    State(state): State<AppState>,
    caller: Caller<AnyAccount>,
) -> ApiResult<Json<WhoToAsk>> {
    Ok(Json(
        my_work_service::who_to_ask(&state, &Actor::from(&caller)).await?,
    ))
}
