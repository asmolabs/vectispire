//! The teams — administrators. What the Angular screen let one do: list the teams, create one, rename
//! it or change its description, delete it with what that takes away said first, choose its members and
//! the targets it owns, and set or remove its own notification channel — **write-only**: the field opens
//! empty, since the URL is never sent back (reading it is enough to post in that channel).

use super::admin::{Confirm, Grantee, GrantsPanel};
use super::failure_text;
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::team::{TeamRequest, TeamSummary};

/// What a row's button asks of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum TeamAction {
    Edit(TeamSummary),
    Members(TeamSummary),
    Access(TeamSummary),
    Channel(TeamSummary),
    Delete(TeamSummary),
}

/// The teams' table — a pure component.
#[component]
pub fn TeamTable(
    lang: Lang,
    rows: Vec<TeamSummary>,
    on_action: EventHandler<TeamAction>,
) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { {Text::TeamsEmpty.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Text::TeamsColTeam.get(l)} }
                    th { {Text::TeamsColMembers.get(l)} }
                    th { {Text::TeamsColTargets.get(l)} }
                    th { {Text::TeamsColNotifications.get(l)} }
                    th { {Text::CommonActions.get(l)} }
                } }
                tbody {
                    for team in rows {
                        {
                            let name = team.name.clone();
                            let t = team.clone();
                            rsx! {
                                tr { key: "{team.id}",
                                    td { strong { "{team.name}" } if let Some(d) = &team.description { br {} small { "{d}" } } }
                                    td { "{team.member_count}" }
                                    td { {if team.target_count == 0 { Text::TeamsGrantsNothing.get(l).to_owned() } else { team.target_count.to_string() }} }
                                    td { {if team.notified { Text::TeamsOwnChannel.get(l) } else { Text::TeamsGlobalWebhook.get(l) }} }
                                    td { class: "actions",
                                        button { r#type: "button",
                                            aria_label: fill(Text::TeamsAriaRename.get(l), &[("name", &name)]),
                                            onclick: { let t = t.clone(); move |_| on_action.call(TeamAction::Edit(t.clone())) },
                                            "✎"
                                        }
                                        button { r#type: "button",
                                            onclick: { let t = t.clone(); move |_| on_action.call(TeamAction::Members(t.clone())) },
                                            {Text::TeamsColMembers.get(l)}
                                        }
                                        button { r#type: "button",
                                            onclick: { let t = t.clone(); move |_| on_action.call(TeamAction::Access(t.clone())) },
                                            {Text::TeamsAccess.get(l)}
                                        }
                                        button { r#type: "button",
                                            onclick: { let t = t.clone(); move |_| on_action.call(TeamAction::Channel(t.clone())) },
                                            {AccessWords::TeamsChannel.get(l)}
                                        }
                                        button { r#type: "button", class: "danger",
                                            aria_label: fill(Text::TeamsAriaDelete.get(l), &[("name", &name)]),
                                            onclick: { let t = t.clone(); move |_| on_action.call(TeamAction::Delete(t.clone())) },
                                            "✕"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// What deleting a team takes away, in the Angular screen's words: the members and the targets counted.
#[must_use]
pub fn deletion_consequence(lang: Lang, team: &TeamSummary) -> String {
    let count = |n: i64, one: Text, other: Text| {
        fill(
            if n == 1 { one } else { other }.get(lang),
            &[("count", &n.to_string())],
        )
    };
    let targets = count(
        team.target_count,
        Text::TeamsDeleteConsequenceTargetsOne,
        Text::TeamsDeleteConsequenceTargetsOther,
    );
    let consequence = fill(
        if team.member_count == 1 {
            Text::TeamsDeleteConsequenceOne
        } else {
            Text::TeamsDeleteConsequenceOther
        }
        .get(lang),
        &[
            ("count", &team.member_count.to_string()),
            ("targets", &targets),
        ],
    );
    format!("{} {consequence}", team.name)
}

/// The members' picker: every account, ticked when it belongs; saved wholesale.
#[component]
fn MembersPanel(
    lang: Lang,
    team: TeamSummary,
    on_close: EventHandler<()>,
    on_saved: EventHandler<()>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let id = team.id;
    let loaded = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move {
                let members = api.team_members(&token, id).await?;
                let accounts = api.all_accounts(&token).await?.accounts;
                Ok::<_, ApiFailure>((members, accounts))
            }
        }
    });
    let mut draft = use_signal(|| None::<Vec<i64>>);
    let mut error = use_signal(|| None::<String>);
    let content = match &*loaded.read() {
        None => rsx! { p { {Text::CommonLoading.get(l)} } },
        Some(Err(failure)) => rsx! {
            p { class: "error", role: "alert", {Text::TeamsErrorReadMembers.get(l)} " " "{failure_text(l, failure)}" }
        },
        Some(Ok((members, accounts))) => {
            let chosen = draft().unwrap_or_else(|| members.clone());
            let base = members.clone();
            let save = {
                let api = api.clone();
                let chosen = chosen.clone();
                move |_| {
                    let api = api.clone();
                    let chosen = chosen.clone();
                    spawn(async move {
                        match api.replace_team_members(&token(), id, &chosen).await {
                            Ok(_) => on_saved.call(()),
                            Err(failure) => error.set(Some(format!(
                                "{} {}",
                                Text::TeamsErrorSaveMembers.get(l),
                                failure_text(l, &failure)
                            ))),
                        }
                    });
                }
            };
            rsx! {
                if accounts.is_empty() { p { {Text::TeamsNobodyYet.get(l)} } }
                for account in accounts.iter().cloned() {
                    {
                        let account_id = account.id;
                        let base = base.clone();
                        rsx! {
                            label { key: "{account.id}",
                                input { r#type: "checkbox", checked: chosen.contains(&account.id),
                                    onchange: move |_| {
                                        let mut next = draft().unwrap_or_else(|| base.clone());
                                        if let Some(at) = next.iter().position(|m| *m == account_id) {
                                            next.remove(at);
                                        } else {
                                            next.push(account_id);
                                        }
                                        draft.set(Some(next));
                                    } }
                                "{account.username}"
                                if let Some(d) = &account.display_name { " (" "{d}" ")" }
                            }
                        }
                    }
                }
                button { r#type: "button", onclick: save, {Text::CommonSave.get(l)} }
            }
        }
    };
    rsx! {
        section { class: "panel",
            h2 { {Text::TeamsColMembers.get(l)} " — " "{team.name}" }
            p { class: "hint", {Text::TeamsMembersHint.get(l)} }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            {content}
            button { r#type: "button", onclick: move |_| on_close.call(()), {Text::CommonClose.get(l)} }
        }
    }
}

/// The team's own channel: a URL typed, sent, and forgotten — the field never shows the one set.
#[component]
pub fn ChannelPanel(
    lang: Lang,
    team: TeamSummary,
    on_close: EventHandler<()>,
    on_saved: EventHandler<()>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut url = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let id = team.id;
    let save = move |event: FormEvent| {
        event.prevent_default();
        let api = api.clone();
        let token = session().map(|s| s.token).unwrap_or_default();
        spawn(async move {
            match api.set_team_webhook(&token, id, url()).await {
                Ok(_) => {
                    url.set(String::new());
                    on_saved.call(());
                }
                Err(failure) => error.set(Some(format!(
                    "{} {}",
                    AccessWords::ChannelErrorSave.get(l),
                    failure_text(l, &failure)
                ))),
            }
        });
    };
    rsx! {
        form { class: "panel", onsubmit: save,
            h2 { {fill(AccessWords::TeamsChannelHeader.get(l), &[("name", &team.name)])} }
            p { {if team.notified { Text::TeamsOwnChannel.get(l) } else { Text::TeamsGlobalWebhook.get(l) }} }
            label { r#for: "team-webhook", {AccessWords::WebhookUrl.get(l)} }
            input { id: "team-webhook", r#type: "url", autocomplete: "off", maxlength: "500",
                placeholder: "https://", value: "{url}", oninput: move |e| url.set(e.value()) }
            p { class: "hint", {AccessWords::WebhookScope.get(l)} " " {AccessWords::WebhookWriteOnly.get(l)} " "
                strong { {AccessWords::WebhookEmptyRemoves.get(l)} } }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            button { r#type: "submit", {Text::CommonSave.get(l)} }
            button { r#type: "button", onclick: move |_| on_close.call(()), {Text::CommonClose.get(l)} }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Panel {
    Members(TeamSummary),
    Access(TeamSummary),
    Channel(TeamSummary),
}

#[component]
pub fn Teams() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let teams = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.teams(&token).await }
        }
    });
    let error = use_signal(|| None::<String>);
    let mut deleting = use_signal(|| None::<TeamSummary>);
    let mut editing = use_signal(|| None::<TeamSummary>);
    let mut panel = use_signal(|| None::<Panel>);
    let mut name = use_signal(String::new);
    let mut description = use_signal(String::new);

    let settle = move |outcome: Result<(), String>| {
        let (mut error, mut teams) = (error, teams);
        error.set(outcome.err());
        teams.restart();
    };
    let refused = move |what: Text, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };

    let save = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            // On a change, an emptied description clears it: the server reads `""` so.
            let request = TeamRequest {
                name: Some(name()),
                description: Some(description()),
            };
            let target = editing().map(|t| t.id);
            spawn(async move {
                let outcome = match target {
                    Some(id) => api.change_team(&token(), id, &request).await,
                    None => api.create_team(&token(), &request).await,
                };
                match outcome {
                    Ok(_) => {
                        editing.set(None);
                        name.set(String::new());
                        description.set(String::new());
                        settle(Ok(()));
                    }
                    Err(failure) => settle(Err(refused(Text::TeamsErrorSave, &failure))),
                }
            });
        }
    };

    let act = move |action: TeamAction| match action {
        TeamAction::Edit(team) => {
            name.set(team.name.clone());
            description.set(team.description.clone().unwrap_or_default());
            editing.set(Some(team));
        }
        TeamAction::Members(team) => panel.set(Some(Panel::Members(team))),
        TeamAction::Access(team) => panel.set(Some(Panel::Access(team))),
        TeamAction::Channel(team) => panel.set(Some(Panel::Channel(team))),
        TeamAction::Delete(team) => deleting.set(Some(team)),
    };

    let confirm = {
        let api = api.clone();
        move |()| {
            let Some(team) = deleting() else { return };
            deleting.set(None);
            let api = api.clone();
            spawn(async move {
                let outcome = api
                    .delete_team(&token(), team.id)
                    .await
                    .map_err(|f| refused(Text::TeamsErrorDelete, &f));
                settle(outcome);
            });
        }
    };

    let side = panel().map(|open| match open {
        Panel::Members(team) => rsx! {
            MembersPanel { key: "m{team.id}", lang: l, team,
                on_close: move |()| panel.set(None),
                on_saved: move |()| { panel.set(None); settle(Ok(())); } }
        },
        Panel::Access(team) => rsx! {
            GrantsPanel { key: "a{team.id}", lang: l, grantee: Grantee::Team(team.id),
                title: fill(Text::TeamsHeaderAccess.get(l), &[("name", &team.name)]),
                hints: vec![Text::TeamsTargetsHint.get(l)],
                on_close: move |()| panel.set(None),
                on_saved: move |()| { panel.set(None); settle(Ok(())); } }
        },
        Panel::Channel(team) => rsx! {
            ChannelPanel { key: "c{team.id}", lang: l, team,
                on_close: move |()| panel.set(None),
                on_saved: move |()| { panel.set(None); settle(Ok(())); } }
        },
    });

    rsx! {
        section {
            h1 { {Text::TeamsTitle.get(l)} }
            p { class: "subtitle", {Text::TeamsSubtitle.get(l)} }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            if let Some(team) = deleting() {
                Confirm { lang: l, question: Text::TeamsDeleteHeader.get(l).to_owned(),
                    consequence: deletion_consequence(l, &team), action: Text::CommonDelete.get(l).to_owned(),
                    on_confirm: confirm.clone(), on_cancel: move |()| deleting.set(None) }
            }
            {side}
            match &*teams.read() {
                None => rsx! { p { {Text::CommonLoading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {refused(Text::TeamsErrorLoad, failure)} } },
                Some(Ok(rows)) => rsx! { TeamTable { lang: l, rows: rows.clone(), on_action: act } },
            }
            h2 { {if editing().is_some() { Text::TeamsHeaderRename.get(l) } else { Text::TeamsHeaderCreate.get(l) }} }
            form { onsubmit: save,
                label { {Text::CommonName.get(l)}
                    input { value: "{name}", required: true, oninput: move |e| name.set(e.value()) } }
                label { {Text::CommonDescription.get(l)}
                    input { value: "{description}", oninput: move |e| description.set(e.value()) } }
                button { r#type: "submit", {if editing().is_some() { Text::CommonSave.get(l) } else { Text::TeamsCreateTeam.get(l) }} }
                if editing().is_some() {
                    button { r#type: "button", onclick: move |_| { editing.set(None); name.set(String::new()); description.set(String::new()); },
                        {Text::CommonCancel.get(l)} }
                }
            }
        }
    }
}
