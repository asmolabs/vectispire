//! `GET /api/v1/adoption`: "Is this being used?" — how the accounts take to the interface, for whoever reads
//! governance.
//!
//! **Counted, never named.** Each role's accounts, sign-ins and views as numbers, and whom the checklists wait on
//! as numbers: the page answers whether the simplified view brings people in, not how one person works, and the
//! audit trail stays the one place a sign-in is read by name — by its own readers.
//!
//! **Read from what is already kept**: the sign-ins from the audit trail (`LOGIN_SUCCESS`), the views from the
//! accounts, the waiting lines from the weekly reminder's own reading. Nothing is recorded for this page — which
//! screens a person opens is not, and the page does not pretend to know it.

use crate::auth::{Caller, GovernanceReader};
use crate::error::ApiResult;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::adoption::Adoption;

pub(in crate::routes) async fn adoption(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Adoption>> {
    Ok(Json(crate::adoption_service::adoption(&state).await?))
}
