//! The weekly reminder of the checklist lines still to fill in (decision 0044) — Java's
//! `ChecklistReminderService` and its `ChecklistReminderTask`, offered every hour, sent once a week to each
//! recipient.
//!
//! **Who is written to**: each account a project linked to a profile, at its own address — one message for all
//! its projects and profiles, naming each line of a draft with no answer or a carried one waiting for
//! confirmation; and the CISOs, when a profile has such lines and reminds nobody — each told only of the
//! projects their own account sees whole: a message is not a way round the 404 a route would have answered.
//!
//! **Once a week, by the audit log**: one `CHECKLIST_REMINDER_SENT` per recipient, its resource the week's
//! Monday and the recipient, written **after** the send — a relay refusing one address is retried next hour
//! for that address alone. The mark is written by the call that says when it could not; **the run stops at
//! the first mark refused**, and what was sent unmarked is remembered by the task ([`Ledger`]) so that it is
//! not sent again every hour while the log refuses.

use crate::state::AppState;
use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::contacts::{self as profiles, Gap};
use vectispire_domain::checklists::reminder::{self, Line, ProfileLines, Reason, Unreached};
use vectispire_domain::checklists::views::current_answers;
use vectispire_domain::day::Day;
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_domain::notifications::mail::MailContent;
use vectispire_domain::role::Role;
use vectispire_domain::settings::Setting;
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::text::{is_java_blank, java_strip};
use vectispire_storage::audit::Record;
use vectispire_storage::users::Account;
use vectispire_storage::{StorageError, accounts, audit, checklists, notifications, solutions};

/// Hourly for a weekly job: the log decides whether a recipient was written to this week.
pub(crate) const INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// What this task remembers between its turns: the sends of this week whose mark the audit log refused. Lost
/// with the process, which then sends that one once more — a restart is rarer than the tick.
#[derive(Debug, Default)]
pub struct Ledger {
    sent_unmarked: BTreeSet<String>,
}

/// A message due to one recipient: where it goes, what it says, and what its audit entry will say.
#[derive(Debug)]
struct Pending {
    key: String,
    address: String,
    message: MailContent,
    description: String,
}

/// What is due this week.
#[derive(Debug, Default)]
struct Due {
    /// Each reachable contact's lines, in the order the drafts first name the account.
    by_account: Vec<(Account, Vec<ProfileLines>)>,
    /// Each profile nobody is reminded for.
    unreached: Vec<Unreached>,
    /// Each project's repositories, for the CISOs' visibility.
    repositories: BTreeMap<i64, Vec<i64>>,
}

/// Sends this week's reminders not sent yet; how many left. **Never fails**, for the tick's sake, and a
/// recipient whose send fails does not stop the others.
pub async fn run_once(state: &AppState, ledger: &mut Ledger) -> usize {
    match send(state, ledger).await {
        Ok(sent) => sent,
        Err(error) => {
            tracing::warn!(
                "The weekly checklist reminders could not be prepared; they will be tried again next tick: {error}"
            );
            0
        }
    }
}

async fn send(state: &AppState, ledger: &mut Ledger) -> Result<usize, StorageError> {
    let enabled =
        vectispire_storage::settings::get(&state.db, Setting::ChecklistRemindersEnabled.key())
            .await?
            .as_deref()
            .unwrap_or(Setting::ChecklistRemindersEnabled.default_value())
            == "true";
    if !enabled {
        return Ok(0);
    }
    // Switched on with no relay: the settings screen says the relay is missing; retrying hourly would only
    // fill the log.
    let Some(relay) = state.egress.mail.as_deref() else {
        return Ok(0);
    };
    // `notification.mail` off: nothing prepared, nothing marked — the week's reminders go out once it is on.
    if !notifications::switched_on(&state.db, ChannelKind::Mail).await? {
        return Ok(0);
    }
    let now = state.clock.now();
    let week = Day::of(now).monday();
    let due = due(state).await?;
    let public_url = state.work.scanning.public_url.as_deref();

    let mut sends = Vec::new();
    for (account, theirs) in &due.by_account {
        let lines: usize = theirs.iter().map(|profile| profile.lines.len()).sum();
        let name =
            profiles::display_name(account.display_name.as_deref(), account.email.as_deref());
        sends.push(Pending {
            key: format!("{week}/contact/{}", account.id),
            address: java_strip(account.email.as_deref().unwrap_or_default()).to_owned(),
            message: reminder::to_contact(name.as_deref(), theirs, week, public_url),
            description: format!(
                "Weekly checklist reminder sent to account {}: {lines} line(s) on {} profile(s).",
                account.id,
                theirs.len()
            ),
        });
    }
    if !due.unreached.is_empty() {
        let mut cisos = 0;
        for (ciso, _) in accounts::list(&state.db, now).await? {
            if !ciso.active
                || ciso.role != Role::Ciso
                || ciso.email.as_deref().is_none_or(is_java_blank)
            {
                continue;
            }
            cisos += 1;
            let allowance =
                vectispire_storage::visibility::allowance(&state.db, ciso.id, ciso.role).await?;
            let reader = Reader {
                visibility: &allowance.visibility,
                granted_projects: &allowance.granted_projects,
                narrowed_by_credential: false,
            };
            let theirs: Vec<Unreached> = due
                .unreached
                .iter()
                .filter(|gap| {
                    reader.sees_whole_project(
                        gap.project_id,
                        due.repositories
                            .get(&gap.project_id)
                            .map_or(&[], Vec::as_slice),
                    )
                })
                .cloned()
                .collect();
            if theirs.is_empty() {
                continue;
            }
            sends.push(Pending {
                key: format!("{week}/ciso/{}", ciso.id),
                address: java_strip(ciso.email.as_deref().unwrap_or_default()).to_owned(),
                message: reminder::to_ciso(&theirs, week, public_url),
                description: format!(
                    "Weekly checklist reminder sent to CISO account {}: {} profile(s) without a contact.",
                    ciso.id,
                    theirs.len()
                ),
            });
        }
        if cisos == 0 {
            tracing::info!(
                "{} checklist profile(s) have lines to fill in and nobody to remind, and no active CISO account has an e-mail address to be told.",
                due.unreached.len()
            );
        }
    }

    // Last week's sends the log refused to mark are of no use this week: the keys name their Monday.
    let this_week = format!("{week}/");
    ledger
        .sent_unmarked
        .retain(|key| key.starts_with(&this_week));
    let keys: Vec<String> = sends.iter().map(|pending| pending.key.clone()).collect();
    let already =
        audit::resources_named(&state.db, AuditOperation::ChecklistReminderSent, &keys).await?;
    let mut sent = 0;
    for (index, pending) in sends.iter().enumerate() {
        if already.contains(&pending.key) {
            ledger.sent_unmarked.remove(&pending.key);
            continue;
        }
        if ledger.sent_unmarked.contains(&pending.key) {
            // Sent this week, the mark refused: marked now if the log takes it, never sent again.
            if !mark(state, pending).await {
                return Ok(stopped(sent, &sends[index + 1..], &already, ledger));
            }
            ledger.sent_unmarked.remove(&pending.key);
            continue;
        }
        if let Err(refused) = relay
            .send(
                std::slice::from_ref(&pending.address),
                &pending.message,
                now,
            )
            .await
        {
            // No entry: the entry is what says it went, and its absence is what retries it next hour.
            tracing::warn!(
                key = pending.key,
                "The weekly checklist reminder could not be sent; it will be retried next tick: {refused}"
            );
            continue;
        }
        sent += 1;
        if !mark(state, pending).await {
            ledger.sent_unmarked.insert(pending.key.clone());
            return Ok(stopped(sent, &sends[index + 1..], &already, ledger));
        }
    }
    Ok(sent)
}

/// Ends a run stopped by a refused mark, saying how many recipients wait: while the log refuses writes, nobody
/// after the first recipient is written to.
fn stopped(sent: usize, rest: &[Pending], already: &BTreeSet<String>, ledger: &Ledger) -> usize {
    let waiting = rest
        .iter()
        .filter(|pending| {
            !already.contains(&pending.key) && !ledger.sent_unmarked.contains(&pending.key)
        })
        .count();
    tracing::warn!(
        "The weekly checklist reminders stopped with the audit log refusing their mark: {waiting} recipient(s) not written to this run, until the log takes writes again."
    );
    sent
}

/// The send's mark, through the call that says when it could not; whether the log took it. No actor: nobody
/// asked for this one.
async fn mark(state: &AppState, pending: &Pending) -> bool {
    let record = Record::new(
        AuditOperation::ChecklistReminderSent,
        pending.key.clone(),
        pending.description.clone(),
    );
    match state
        .audit
        .append(&state.db, &record, state.clock.now())
        .await
    {
        Ok(_) => true,
        Err(error) => {
            tracing::error!(
                key = pending.key,
                "The weekly checklist reminder was sent and could not be recorded; the run stops here, and it is not sent again: {error}"
            );
            false
        }
    }
}

/// Whether an account can fill in a project's checklist: a role that writes, and the project seen whole by the
/// account itself — the checklist routes' two conditions, no credential narrowing it.
async fn can_fill(
    state: &AppState,
    account: &Account,
    project: i64,
    repositories: &[i64],
) -> Result<bool, StorageError> {
    if !account.role.can_fill_checklists() {
        return Ok(false);
    }
    let allowance =
        vectispire_storage::visibility::allowance(&state.db, account.id, account.role).await?;
    Ok(Reader {
        visibility: &allowance.visibility,
        granted_projects: &allowance.granted_projects,
        narrowed_by_credential: false,
    }
    .sees_whole_project(project, repositories))
}

/// Whom the checklists wait on, as this job reads it — each account a reminder goes to with how many lines, and
/// how many profiles no reminder reaches: "Is this being used?" counts the same people the reminders name.
pub(crate) async fn waiting(state: &AppState) -> Result<(Vec<(i64, usize)>, usize), StorageError> {
    let due = due(state).await?;
    let accounts = due
        .by_account
        .iter()
        .map(|(account, profiles)| (account.id, profiles.iter().map(|p| p.lines.len()).sum()))
        .collect();
    Ok((accounts, due.unreached.len()))
}

/// Each draft's unfilled lines by profile, each profile's account or why there is none to remind.
async fn due(state: &AppState) -> Result<Due, StorageError> {
    let mut due = Due::default();
    for draft in checklists::drafts(&state.db).await? {
        // A project deleted since: its rows go with it.
        let Some(members) = solutions::project(&state.db, draft.project_id).await? else {
            continue;
        };
        let project = draft.project_id;
        let repositories: Vec<i64> = members
            .filed
            .iter()
            .filter_map(|filed| match filed.target {
                ScanTarget::Repository(repository) => Some(repository.0),
                ScanTarget::Container(_) => None,
            })
            .collect();
        let lines = checklists::items(&state.db, draft.template_version_id).await?;
        let answers = checklists::answers(&state.db, draft.id).await?;
        let current = current_answers(&answers);
        // `unfilledByProfile`: no answer, or a carried one waiting for confirmation.
        let mut open: BTreeMap<String, Vec<Line>> = BTreeMap::new();
        for line in &lines {
            if current
                .get(&line.id)
                .is_some_and(|answer| !answer.needs_confirmation)
            {
                continue;
            }
            for profile in profiles::of(&line.contact) {
                open.entry(profile.key).or_default().push(Line {
                    position: line.position,
                    control: line.control.clone(),
                });
            }
        }
        if open.is_empty() {
            continue;
        }
        due.repositories.insert(project, repositories.clone());
        let Some(template_id) = checklists::template_of_checklist(&state.db, draft.id).await?
        else {
            continue;
        };
        let links: BTreeMap<String, i64> = checklists::contacts(&state.db, project, template_id)
            .await?
            .into_iter()
            .collect();
        for profile in profiles::of_all(lines.iter().map(|line| line.contact.as_str())) {
            let Some(theirs) = open.remove(&profile.key) else {
                continue;
            };
            let unreached = |reason| Unreached {
                project_id: project,
                project_name: members.row.name.clone(),
                profile: profile.label.clone(),
                lines: theirs.len(),
                reason,
            };
            let Some(account_id) = links.get(&profile.key).copied() else {
                due.unreached.push(unreached(Reason::NobodyLinked));
                continue;
            };
            let account = vectispire_storage::users::find_by_id(
                &state.db,
                vectispire_kernel::ids::UserId(account_id),
            )
            .await?;
            // `gapOf`: gone, deactivated, unable to fill the checklist in, no address — in that order.
            let gap = match &account {
                None => Some(Gap::AccountGone),
                Some(found) if !found.active => Some(Gap::AccountInactive),
                Some(found) if !can_fill(state, found, project, &repositories).await? => {
                    Some(Gap::CannotFill)
                }
                Some(found) if found.email.as_deref().is_none_or(is_java_blank) => {
                    Some(Gap::NoEmail)
                }
                Some(_) => None,
            };
            if let Some(gap) = gap {
                due.unreached.push(unreached(Reason::Linked(gap)));
                continue;
            }
            let Some(account) = account else { continue };
            let lines = ProfileLines {
                project_id: project,
                project_name: members.row.name.clone(),
                profile: profile.label.clone(),
                lines: theirs,
            };
            match due
                .by_account
                .iter_mut()
                .find(|(known, _)| known.id == account.id)
            {
                Some((_, profiles)) => profiles.push(lines),
                None => due.by_account.push((account, vec![lines])),
            }
        }
    }
    Ok(due)
}

/// The task, for the life of the process: offered at start, then hourly, remembering its unmarked sends.
pub(crate) fn spawn(
    state: AppState,
    pulse: crate::maintenance::Pulse,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ledger = Ledger::default();
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            pulse.beat(tick.period());
            run_once(&state, &mut ledger).await;
        }
    })
}
