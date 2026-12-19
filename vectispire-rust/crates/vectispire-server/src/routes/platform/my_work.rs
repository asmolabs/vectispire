//! `/api/v1/me/…` for the simplified view: the checklist lines that ask the caller, and whom the caller can ask.
//!
//! **About the caller only.** No path names an account: whatever these routes read is reached from the session's
//! own account, so there is no id to change to read somebody else's. A session only (`Caller<AnyAccount>`, no
//! key scope): a home page is a person's, not an integration's.
//!
//! **Names, never addresses.** Every account in the answer is shown by the name the checklist contacts already
//! show it by (`checklists::contacts::display_name`), which refuses one that reads like an address — the champions
//! and the CISOs are named to every account, and an address list of them is not what this page is for.

use crate::auth::{Actor, AnyAccount, Caller};
use crate::checklists::service::{self, Context};
use crate::error::ApiResult;
use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use vectispire_domain::checklists::contacts::{Gap, display_name};
use vectispire_domain::my_work::{
    ChecklistLinesForYou, Person, ProjectContact, TeamChampions, WhoToAsk,
};
use vectispire_domain::role::Role;
use vectispire_kernel::ids::UserId;
use vectispire_storage::teams;
use vectispire_storage::users::{self, Account};

/// An account as a person to ask: its display name, else its sign-in name — each only if it does not read like an
/// address.
fn person(account: &Account) -> Person {
    Person {
        name: display_name(account.display_name.as_deref(), None)
            .or_else(|| display_name(Some(&account.username), None)),
    }
}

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
    let me = caller.account.id;
    let mut answer = WhoToAsk::default();
    for (team_id, team) in teams::of_account(&state.db, me).await? {
        let members: Vec<UserId> = teams::members(&state.db, team_id)
            .await?
            .into_iter()
            .map(UserId)
            .collect();
        let champions = users::find_by_ids(&state.db, &members)
            .await?
            .iter()
            .filter(|a| a.active && a.role == Role::SecurityChampion && a.id != me)
            .map(person)
            .collect();
        answer.teams.push(TeamChampions { team, champions });
    }
    answer.cisos = users::active_with_role(&state.db, Role::Ciso)
        .await?
        .iter()
        .filter(|a| a.id != me)
        .map(person)
        .collect();
    // Through the checklist's own guard and its own contacts view: what is named here is what the project's
    // checklist page names to the same caller, no more.
    let ctx = Context::from(&state);
    let actor = Actor::from(&caller);
    for entry in service::lines_for(&ctx, &actor).await? {
        let project = service::project(&ctx, &actor, entry.project_id).await?;
        for profile in service::contacts(&ctx, &actor, &project).await?.profiles {
            // Somebody who cannot answer any more is nobody to ask; a missing address only stops the reminder.
            let reachable = profile
                .warning
                .as_deref()
                .is_none_or(|w| w == Gap::NoEmail.wire_name());
            if profile.mine || profile.account_id.is_none() || !reachable {
                continue;
            }
            answer.checklist_contacts.push(ProjectContact {
                project_id: entry.project_id,
                project_name: entry.project_name.clone(),
                profile: profile.label,
                person: Person {
                    name: profile.account_name,
                },
            });
        }
    }
    Ok(Json(answer))
}
