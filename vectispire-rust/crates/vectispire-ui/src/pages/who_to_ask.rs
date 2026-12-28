//! "Who to ask" (screen 16): the security champions of the reader's teams, the CISOs, and whoever answers the other
//! questions of the reader's checklists — by name, as the server gives it, never by an address.
//!
//! **An empty part says what to do instead**: a team without a champion sends to a CISO, no CISO to an
//! administrator — a page meant to unblock somebody must not end on nothing.

use super::glossary::TermButton;
use super::{Loaded, use_api};
use crate::app::{Route, use_lang};
use crate::i18n::glossary::Term;
use crate::i18n::my_work::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::my_work::{Person, WhoToAsk as Answer};

fn name_of(lang: Lang, person: &Person) -> String {
    person
        .name
        .clone()
        .unwrap_or_else(|| Words::NoName.get(lang).to_owned())
}

/// The whole answer — a pure component.
#[component]
pub fn WhoToAskView(lang: Lang, who: Answer) -> Element {
    let l = lang;
    rsx! {
        div { class: "card",
            h2 { {Words::AskTeams.get(l)} }
            if who.teams.is_empty() {
                p { class: "empty", {Words::AskNoTeam.get(l)} }
            }
            for team in who.teams.iter() {
                div { key: "{team.team}", class: "ask-group",
                    h3 { {fill(Words::AskTeam.get(l), &[("team", &team.team)])} }
                    if team.champions.is_empty() {
                        p { class: "empty", {Words::AskNoChampion.get(l)} }
                    } else {
                        ul { class: "work-list",
                            for (i, champion) in team.champions.iter().enumerate() {
                                li { key: "{i}",
                                    strong { {name_of(l, champion)} }
                                    " \u{2014} " TermButton { lang: l, term: Term::Champion } {Words::Colon.get(l)}
                                    {Words::AskTeamsHelp.get(l)}
                                }
                            }
                        }
                    }
                }
            }
        }
        div { class: "card",
            h2 { {Words::AskCisos.get(l)} }
            if who.cisos.is_empty() {
                p { class: "empty", {Words::AskNoCiso.get(l)} }
            } else {
                ul { class: "work-list",
                    for (i, ciso) in who.cisos.iter().enumerate() {
                        li { key: "{i}",
                            strong { {name_of(l, ciso)} }
                            " \u{2014} " TermButton { lang: l, term: Term::Ciso } {Words::Colon.get(l)}
                            {Words::AskCisosHelp.get(l)}
                        }
                    }
                }
            }
        }
        div { class: "card",
            h2 { {Words::AskContacts.get(l)} }
            if who.checklist_contacts.is_empty() {
                p { class: "empty", {Words::AskNoContact.get(l)} }
            } else {
                ul { class: "work-list",
                    for (i, contact) in who.checklist_contacts.iter().enumerate() {
                        li { key: "{i}",
                            strong { {name_of(l, &contact.person)} }
                            " \u{2014} "
                            super::RouteLink { to: Route::ProjectChecklist { id: contact.project_id },
                                {fill(Words::AskContact.get(l), &[("profile", &contact.profile), ("project", &contact.project_name)])}
                            }
                            {Words::Colon.get(l)} {Words::AskContactsHelp.get(l)}
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn WhoToAsk() -> Element {
    let l = use_lang()();
    let who = use_api(|api, token| async move { api.who_to_ask(&token).await });
    rsx! {
        section { class: "who-to-ask",
            div { class: "page-head",
                div {
                    h1 { {Words::AskTitle.get(l)} }
                    p { class: "subtitle", {Words::AskSubtitle.get(l)} }
                }
            }
            {Loaded::of(l, who).lead(Words::AskLoadFailed.get(l)).show(|who| rsx! {
                WhoToAskView { lang: l, who: who.clone() }
            })}
        }
    }
}
