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
use vectispire_domain::my_work::ChecklistLinesForYou;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::role::Role;
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_storage::checklists as store;
use vectispire_storage::visibility::Allowance;

/// Which of these accounts may fill the project's checklist in: a role that fills checklists in, and the whole
/// project visible to it — every allowance read together, in a few statements whatever their number.
async fn who_can_fill(
    ctx: &Context<'_>,
    accounts: &[(i64, Role)],
    project: &Project,
) -> Outcome<BTreeSet<i64>> {
    let effective: Vec<(i64, Role)> = accounts
        .iter()
        .copied()
        .filter(|(_, role)| role.can_fill_checklists())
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

/// The profiles the newest revision of each template names, each with the account linked to it and
/// what would keep it from being reminded — in detail to a caller who may relink it — and whether
/// it is `caller`'s.
async fn view(
    ctx: &Context<'_>,
    project: &Project,
    detailed: bool,
    caller: i64,
) -> Outcome<ContactsView> {
    let templates = store::templates_of_project(ctx.db, project.id).await?;
    if templates.is_empty() {
        return Ok(ContactsView {
            project_id: project.id,
            revision: None,
            draft: false,
            profiles: Vec::new(),
        });
    }
    let mut revision: Option<i64> = None;
    let mut draft = false;
    let mut open: BTreeMap<String, usize> = BTreeMap::new();
    let mut linked: BTreeMap<String, i64> = BTreeMap::new();
    let mut all_lines = Vec::new();
    for template_id in templates {
        let Some(latest) = store::latest_of_template(ctx.db, project.id, template_id).await? else {
            continue;
        };
        revision = Some(revision.map_or(latest.revision, |r| r.max(latest.revision)));
        let is_draft = latest.status.is(ChecklistStatus::Draft);
        draft |= is_draft;
        let lines = store::items(ctx.db, latest.template_version_id).await?;
        if is_draft {
            let answers_rows = store::answers(ctx.db, latest.id).await?;
            let current = current_answers(&answers_rows);
            for line in &lines {
                if current.get(&line.id).is_some_and(|a| !a.needs_confirmation) {
                    continue;
                }
                for profile in profiles::of(&line.contact) {
                    *open.entry(profile.key).or_default() += 1;
                }
            }
        }
        for (profile, account_id) in store::contacts(ctx.db, project.id, template_id).await? {
            linked.entry(profile).or_insert(account_id);
        }
        all_lines.extend(lines);
    }
    let Some(revision) = revision else {
        return Ok(ContactsView {
            project_id: project.id,
            revision: None,
            draft: false,
            profiles: Vec::new(),
        });
    };
    let ids: Vec<vectispire_kernel::ids::UserId> = linked
        .values()
        .copied()
        .map(vectispire_kernel::ids::UserId)
        .collect();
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
    for profile in profiles::of_all(all_lines.iter().map(|l| l.contact.as_str())) {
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
        revision: Some(revision),
        draft,
        profiles: views,
    })
}

/// The contacts as `actor` reads them: in detail to a role that may relink them.
///
/// # Errors
/// The storage's failure.
pub(crate) async fn contacts(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
) -> Outcome<ContactsView> {
    view(ctx, project, actor.role.can_fill_checklists(), actor.id).await
}

/// The lines of every open checklist that ask `actor` — those of the profiles linked to its account, without an
/// answer or with a carried one waiting for confirmation, the weekly reminder's count — one entry a project, in
/// the drafts' order.
///
/// **Only a project `actor` may fill in**: a role that fills checklists in, and the whole project seen through the
/// credential — the checklist routes' own guard, so that a link offered here never answers "Project not found.".
/// A link left on an account that lost the project is not a way to learn the project's name.
///
/// Every draft is read on each call: drafts are a handful at a time, and the home page is read far less often than
/// a line is answered — no count is kept that an answer would have to keep in step.
///
/// # Errors
/// The storage's failure.
pub(crate) async fn lines_for(
    ctx: &Context<'_>,
    actor: &Actor,
    allowance: &Allowance,
) -> Outcome<Vec<ChecklistLinesForYou>> {
    if !actor.role.can_fill_checklists() {
        return Ok(Vec::new());
    }
    let reader = Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: actor.narrowed_by_credential(),
    };
    let mut found: Vec<ChecklistLinesForYou> = Vec::new();
    for draft in store::drafts(ctx.db).await? {
        let Some(template_id) = store::template_of_checklist(ctx.db, draft.id).await? else {
            continue;
        };
        let mine: BTreeSet<String> = store::contacts(ctx.db, draft.project_id, template_id)
            .await?
            .into_iter()
            .filter(|(_, account)| *account == actor.id)
            .map(|(profile, _)| profile)
            .collect();
        if mine.is_empty() {
            continue;
        }
        // A project deleted since: its rows go with it.
        let Some(members) =
            vectispire_storage::solutions::project(ctx.db, draft.project_id).await?
        else {
            continue;
        };
        let repositories: Vec<i64> = members
            .filed
            .iter()
            .filter_map(|filed| match filed.target {
                ScanTarget::Repository(repository) => Some(repository.0),
                ScanTarget::Container(_) => None,
            })
            .collect();
        if !reader.sees_whole_project(draft.project_id, &repositories) {
            continue;
        }
        let lines = store::items(ctx.db, draft.template_version_id).await?;
        let answers = store::answers(ctx.db, draft.id).await?;
        let current = current_answers(&answers);
        let mut labels: Vec<String> = Vec::new();
        let mut open = 0;
        for line in &lines {
            if current.get(&line.id).is_some_and(|a| !a.needs_confirmation) {
                continue;
            }
            let theirs: Vec<_> = profiles::of(&line.contact)
                .into_iter()
                .filter(|profile| mine.contains(&profile.key))
                .collect();
            if theirs.is_empty() {
                continue;
            }
            open += 1;
            for profile in theirs {
                if !labels.contains(&profile.label) {
                    labels.push(profile.label);
                }
            }
        }
        if open == 0 {
            continue;
        }
        // Two templates' drafts on one project are one entry: the page links to the project's checklist.
        match found.iter_mut().find(|f| f.project_id == draft.project_id) {
            Some(known) => {
                known.open_lines += open;
                for label in labels {
                    if !known.profiles.contains(&label) {
                        known.profiles.push(label);
                    }
                }
            }
            None => found.push(ChecklistLinesForYou {
                project_id: draft.project_id,
                project_name: members.row.name.clone(),
                profiles: labels,
                open_lines: open,
            }),
        }
    }
    Ok(found)
}

/// The active accounts that may fill the checklist in, by username — filtered before the page is cut, so a
/// page is never short by an account the project cannot use; their allowances read together, not two
/// statements an account.
///
/// # Errors
/// The storage's failure.
pub(crate) async fn candidates(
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
pub(crate) async fn link_contact(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    profile: &str,
    request: &ContactRequest,
) -> Outcome<ContactsView> {
    let key = profiles::key_of(profile);
    let mut matching_templates = Vec::new();
    let mut named = None;
    if !key.is_empty() {
        for template_id in store::templates_of_project(ctx.db, project.id).await? {
            let Some(latest) = store::latest_of_template(ctx.db, project.id, template_id).await?
            else {
                continue;
            };
            let found = profiles::of_all(
                store::items(ctx.db, latest.template_version_id)
                    .await?
                    .iter()
                    .map(|l| l.contact.as_str()),
            )
            .into_iter()
            .find(|p| p.key == key);
            if let Some(profile_info) = found {
                matching_templates.push(template_id);
                if named.is_none() {
                    named = Some(profile_info);
                }
            }
        }
    }
    let named = named.ok_or_else(|| {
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
    let account =
        vectispire_storage::users::find_by_id(ctx.db, vectispire_kernel::ids::UserId(account_id))
            .await?;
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
    let mut previous = None;
    let mut changed = false;
    for template_id in matching_templates {
        let prev = store::link(
            ctx.db,
            project.id,
            template_id,
            &named.key,
            account_id,
            &actor.username,
            ctx.now(),
        )
        .await?;
        if prev != Some(account_id) {
            changed = true;
            if previous.is_none() {
                previous = prev;
            }
        }
    }
    if changed {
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
pub(crate) async fn unlink_contact(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    profile: &str,
) -> Outcome<ContactsView> {
    let key = profiles::key_of(profile);
    if !key.is_empty()
        && let Some(account) = store::unlink(ctx.db, project.id, None, &key).await?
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
