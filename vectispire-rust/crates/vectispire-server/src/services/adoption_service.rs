//! "Is this being used?" — the figures of `GET /api/v1/adoption`, **read from what is already kept**: the
//! sign-ins from the audit trail (`LOGIN_SUCCESS`), the views from the accounts, the waiting lines from the
//! weekly reminder's own reading. Counted, never named.

use crate::error::ApiResult;
use crate::state::AppState;
use vectispire_domain::adoption::{ADOPTION_DAYS, Adoption, ChecklistReach, Seen, tally};
use vectispire_kernel::instant::Instant;
use vectispire_storage::{audit, users};

pub(crate) async fn adoption(state: &AppState) -> ApiResult<Adoption> {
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
    let (waited, unreached_profiles) = crate::jobs::reminders::waiting(state).await?;
    let absent = waited
        .iter()
        .filter(|(id, _)| {
            !accounts
                .iter()
                .any(|a| a.id == *id && signed_in.contains(&a.username))
        })
        .count();
    Ok(Adoption {
        window_days: ADOPTION_DAYS,
        roles: tally(&seen),
        checklists: ChecklistReach {
            waited_on: waited.len(),
            waited_on_absent: absent,
            lines: waited.iter().map(|(_, lines)| lines).sum(),
            unreached_profiles,
        },
    })
}
