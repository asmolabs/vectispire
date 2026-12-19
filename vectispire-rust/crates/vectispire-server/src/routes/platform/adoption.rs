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
use vectispire_domain::adoption::{ADOPTION_DAYS, Adoption, ChecklistReach, Seen, tally};
use vectispire_kernel::instant::Instant;
use vectispire_storage::{audit, users};

pub(in crate::routes) async fn adoption(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
) -> ApiResult<Json<Adoption>> {
    // The application's clock, not the system's: the window is the one every other read of "now" agrees with.
    let now = state.clock.now();
    let since =
        Instant::from_unix_millis(now.unix_millis() - i64::from(ADOPTION_DAYS) * 86_400_000)
            .unwrap_or(now);
    let signed_in = audit::signed_in_since(&state.db, since).await?;
    let accounts = users::active(&state.db).await?;
    let seen: Vec<Seen> = accounts
        .iter()
        .map(|account| Seen {
            role: account.role,
            view: account.view,
            signed_in: signed_in.contains(&account.username),
        })
        .collect();
    let (waited, unreached_profiles) = crate::jobs::reminders::waiting(&state).await?;
    let absent = waited
        .iter()
        .filter(|(id, _)| {
            !accounts
                .iter()
                .any(|a| a.id == *id && signed_in.contains(&a.username))
        })
        .count();
    Ok(Json(Adoption {
        window_days: ADOPTION_DAYS,
        roles: tally(&seen),
        checklists: ChecklistReach {
            waited_on: waited.len(),
            waited_on_absent: absent,
            lines: waited.iter().map(|(_, lines)| lines).sum(),
            unreached_profiles,
        },
    }))
}
