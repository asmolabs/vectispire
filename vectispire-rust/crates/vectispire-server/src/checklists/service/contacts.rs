//! The profiles a checklist's lines name, and the accounts linked to them (decision 0044).

use super::{Context, Failure, Outcome, Project};
use crate::auth::Actor;
use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::ChecklistStatus;
use vectispire_domain::checklists::contacts::GapExt;
use vectispire_domain::checklists::contacts::{
    self as profiles, Candidate, ContactView, ContactsView, Gap, Linked,
};
use vectispire_domain::checklists::requests::ContactRequest;
use vectispire_domain::checklists::views::current_answers;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::role::Role;
use vectispire_domain::solution_tree::Reader;
use vectispire_storage::checklists as store;

/// Which of these accounts may fill the project's checklist in: a role that causes effects, and the whole
/// project visible to it — every allowance read together, in a few statements whatever their number.
async fn who_can_fill(
    ctx: &Context<'_>,
    accounts: &[(i64, Role)],
    project: &Project,
) -> Outcome<BTreeSet<i64>> {
    let effective: Vec<(i64, Role)> = accounts
        .iter()
        .copied()
        .filter(|(_, role)| role.can_cause_effects())
        .collect();
    let allowances = vectispire_storage::visibility::allowances(ctx.db, &effective).await?;
    Ok(allowances
        .into_iter()
        .filter(|(_, allowance)| {
            Reader {
                visibility: &allowance.visibility,
                granted_projects: &allowance.granted_projects,
                narrowed_by_credential: false,
            }
            .sees_whole_project(project.id, &project.repositories)
        })
        .map(|(id, _)| id)
        .collect())
}

/// The profiles the newest revision's lines name, each with the account linked to it and what would keep it
/// from being reminded — in detail to a caller who may relink it — and whether it is `caller`'s.
async fn view(
    ctx: &Context<'_>,
    project: &Project,
    detailed: bool,
    caller: i64,
) -> Outcome<ContactsView> {
    let Some(latest) = store::latest(ctx.db, project.id).await? else {
        return Ok(ContactsView {
            project_id: project.id,
            revision: None,
            draft: false,
            profiles: Vec::new(),
        });
    };
    let draft = latest.status.is(ChecklistStatus::Draft);
    let lines = store::items(ctx.db, latest.template_version_id).await?;
    let answers_rows = store::answers(ctx.db, latest.id).await?;
    let current = current_answers(&answers_rows);
    let mut open: BTreeMap<String, usize> = BTreeMap::new();
    if draft {
        for line in &lines {
            if current.get(&line.id).is_some_and(|a| !a.needs_confirmation) {
                continue;
            }
            for profile in profiles::of(&line.contact) {
                *open.entry(profile.key).or_default() += 1;
            }
        }
    }
    let linked: BTreeMap<String, i64> = store::contacts(ctx.db, project.id)
        .await?
        .into_iter()
        .collect();
    let ids: Vec<i64> = linked.values().copied().collect();
    let accounts: BTreeMap<i64, vectispire_storage::users::Account> =
        vectispire_storage::users::find_by_ids(ctx.db, &ids)
            .await?
            .into_iter()
            .map(|a| (a.id, a))
            .collect();
    let active: Vec<(i64, Role)> = accounts
        .values()
        .filter(|a| a.active)
        .map(|a| (a.id, a.role))
        .collect();
    let fill = who_can_fill(ctx, &active, project).await?;
    let mut views = Vec::new();
    for profile in profiles::of_all(lines.iter().map(|l| l.contact.as_str())) {
        let open_lines = open.get(&profile.key).copied().unwrap_or(0);
        let Some(account_id) = linked.get(&profile.key).copied() else {
            views.push(ContactView {
                profile: profile.key,
                label: profile.label,
                open_lines,
                account_id: None,
                account_name: None,
                warning: None,
                mine: false,
            });
            continue;
        };
        let account = accounts.get(&account_id);
        let gap = Gap::of(account.map(|a| Linked {
            active: a.active,
            fills: fill.contains(&a.id),
            email: a.email.as_deref(),
        }));
        views.push(ContactView {
            profile: profile.key,
            label: profile.label,
            open_lines,
            account_id: Some(account_id),
            account_name: account.and_then(|a| {
                profiles::display_name(a.display_name.as_deref(), a.email.as_deref())
            }),
            warning: gap.map(|g| {
                if detailed {
                    g.wire_name().to_owned()
                } else {
                    profiles::NOT_REMINDED.to_owned()
                }
            }),
            mine: account_id == caller,
        });
    }
    Ok(ContactsView {
        project_id: project.id,
        revision: Some(latest.revision),
        draft,
        profiles: views,
    })
}

/// The contacts as `actor` reads them: in detail to a role that may relink them.
///
/// # Errors
/// The storage's failure.
pub async fn contacts(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
) -> Outcome<ContactsView> {
    view(ctx, project, actor.role.can_cause_effects(), actor.id).await
}

/// The active accounts that may fill the checklist in, by username — filtered before the page is cut, so a
/// page is never short by an account the project cannot use; their allowances read together, not two
/// statements an account.
///
/// # Errors
/// The storage's failure.
pub async fn candidates(
    ctx: &Context<'_>,
    project: &Project,
    window: Option<ListWindow>,
) -> Outcome<Vec<Candidate>> {
    let accounts = vectispire_storage::accounts::list(ctx.db, ctx.now()).await?;
    let active: Vec<(i64, Role)> = accounts
        .iter()
        .filter(|(a, _)| a.active)
        .map(|(a, _)| (a.id, a.role))
        .collect();
    let fill = who_can_fill(ctx, &active, project).await?;
    let every: Vec<Candidate> = accounts
        .iter()
        .filter(|(a, _)| a.active && fill.contains(&a.id))
        .map(|(a, _)| Candidate {
            account_id: a.id,
            name: profiles::display_name(a.display_name.as_deref(), a.email.as_deref()),
        })
        .collect();
    Ok(match window {
        Some(window) => window.cut(&every),
        None => every,
    })
}

/// A profile linked to a candidate account.
///
/// # Errors
/// 404 for a profile the newest revision does not name; 400 without an account or for one that cannot fill
/// the checklist in.
pub async fn link_contact(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    profile: &str,
    request: &ContactRequest,
) -> Outcome<ContactsView> {
    let key = profiles::key_of(profile);
    let named = match store::latest(ctx.db, project.id).await? {
        Some(latest) => profiles::of_all(
            store::items(ctx.db, latest.template_version_id)
                .await?
                .iter()
                .map(|l| l.contact.as_str()),
        )
        .into_iter()
        .find(|p| !key.is_empty() && p.key == key),
        None => None,
    }
    .ok_or_else(|| {
        Failure::not_found(format!(
            "The checklist of project \"{}\" names no profile \"{}\".",
            project.name,
            vectispire_kernel::text::java_strip(profile)
        ))
    })?;
    let Some(account_id) = request.account_id else {
        return Err(Failure::invalid(
            "Name the account to link the profile to: accountId.",
        ));
    };
    // One sentence for an account that does not exist and one that cannot fill the checklist in.
    let account = vectispire_storage::users::find_by_id(ctx.db, account_id).await?;
    let fills = match &account {
        Some(a) if a.active => who_can_fill(ctx, &[(a.id, a.role)], project)
            .await?
            .contains(&a.id),
        _ => false,
    };
    if !fills {
        return Err(Failure::invalid(format!(
            "Account {account_id} cannot be linked: it does not exist, is deactivated, or cannot fill in this project's checklist."
        )));
    }
    let previous = store::link(
        ctx.db,
        project.id,
        &named.key,
        account_id,
        &actor.username,
        ctx.now(),
    )
    .await?;
    if previous != Some(account_id) {
        ctx.record(actor.record(
            AuditOperation::ChecklistContactChanged,
            format!("{}/contacts/{}", project.id, named.key),
            format!(
                "Checklist profile {} of project \"{}\" linked to account {account_id}{}.",
                named.label,
                project.name,
                previous.map_or_else(String::new, |before| format!(
                    ", in place of account {before}"
                ))
            ),
        ))
        .await;
    }
    view(ctx, project, true, actor.id).await
}

/// The link removed — not refused for a profile the newest version no longer names: its link is the one a
/// screen cannot show, and this is how it goes.
///
/// # Errors
/// The storage's failure.
pub async fn unlink_contact(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    profile: &str,
) -> Outcome<ContactsView> {
    let key = profiles::key_of(profile);
    if !key.is_empty()
        && let Some(account) = store::unlink(ctx.db, project.id, &key).await?
    {
        ctx.record(actor.record(
            AuditOperation::ChecklistContactChanged,
            format!("{}/contacts/{key}", project.id),
            format!(
                "Checklist profile {key} of project \"{}\" unlinked from account {account}.",
                project.name
            ),
        ))
        .await;
    }
    view(ctx, project, true, actor.id).await
}
