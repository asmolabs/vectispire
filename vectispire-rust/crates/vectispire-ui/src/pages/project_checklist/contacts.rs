//! Contact profiles and account linking for a project's checklist.

use super::super::{Loaded, use_api};
use super::Desk;
use super::words::gap_words;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::checklists::contacts::{Candidate, ContactsView};
use vectispire_contracts::checklists::views::LineView;

/// The profiles the lines name, in the order they first name them, each `(key, label)` in the column's
/// spelling the contacts give it — the key itself while they are not read, or for one they no longer name.
#[must_use]
pub fn profile_options(
    lines: &[LineView],
    contacts: Option<&ContactsView>,
) -> Vec<(String, String)> {
    let mut options: Vec<(String, String)> = Vec::new();
    for key in lines.iter().flat_map(|line| &line.profiles) {
        if options.iter().any(|(known, _)| known == key) {
            continue;
        }
        let label = contacts
            .and_then(|c| c.profiles.iter().find(|p| &p.profile == key))
            .map_or_else(|| key.clone(), |p| p.label.clone());
        options.push((key.clone(), label));
    }
    options
}

/// The profiles linked to the reader that the lines name — "my lines", the ones the weekly reminder names to
/// them; empty when none is.
#[must_use]
pub fn my_profiles(lines: &[LineView], contacts: Option<&ContactsView>) -> Vec<String> {
    let named = profile_options(lines, None);
    contacts
        .map(|c| {
            c.profiles
                .iter()
                .filter(|p| p.mine && named.iter().any(|(key, _)| *key == p.profile))
                .map(|p| p.profile.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// The profiles of the contact column and the accounts linked to them — a pure component.
#[component]
pub fn ContactsPanel(
    lang: Lang,
    contacts: ContactsView,
    candidates: Vec<Candidate>,
    writes: bool,
    on_link: EventHandler<(String, Option<i64>)>,
) -> Element {
    let l = lang;
    rsx! {
        section { class: "contacts",
            h3 { {Words::CTitle.get(l)} }
            crate::pages::Explained { lang: l, class: "muted", text: Words::CIntro.get(l).to_owned() }
            if contacts.profiles.is_empty() {
                p { class: "muted", {Words::CNone.get(l)} }
            } else {
                table {
                    thead { tr {
                        th { {Words::CProfile.get(l)} }
                        th { {Words::COpenLines.get(l)} }
                        th { {Words::CAccount.get(l)} }
                    } }
                    tbody {
                        for profile in contacts.profiles.clone() {
                            tr { key: "{profile.profile}",
                                td { "{profile.label}" }
                                td { "{profile.open_lines}" }
                                td {
                                    if writes && contacts.draft {
                                        select {
                                            aria_label: fill(Words::CChoose.get(l), &[("profile", &profile.label)]),
                                            onchange: {
                                                let key = profile.profile.clone();
                                                move |e: FormEvent| on_link.call((key.clone(), e.value().parse::<i64>().ok()))
                                            },
                                            option { value: "", selected: profile.account_id.is_none(), {Words::CNobody.get(l)} }
                                            for candidate in candidates.clone() {
                                                option { value: "{candidate.account_id}", selected: profile.account_id == Some(candidate.account_id),
                                                    {candidate.name.clone().unwrap_or_else(|| fill(Words::CAccountN.get(l), &[("id", &candidate.account_id.to_string())]))} }
                                            }
                                        }
                                    } else {
                                        {profile.account_name.clone()
                                            .or_else(|| profile.account_id.map(|id| fill(Words::CAccountN.get(l), &[("id", &id.to_string())])))
                                            .unwrap_or_else(|| Words::CCisoFallback.get(l).to_owned())}
                                    }
                                    if let Some(warning) = &profile.warning { " " span { class: "tag danger", {gap_words(l, warning)} } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The project's contacts, and — for a writer on the latest revision — the accounts that may be linked.
#[component]
pub(super) fn ChecklistContacts(writes: bool) -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let api = use_context::<Api>();
    let candidates = use_api(move |api, token| {
        let may_link = (desk.session)().is_some_and(|s| s.can_fill_checklists());
        async move {
            if may_link {
                api.contact_candidates(&token, desk.id).await
            } else {
                Ok(Vec::new())
            }
        }
    });
    let link = move |(profile, account): (String, Option<i64>)| {
        let api = api.clone();
        let token = desk.token();
        let (mut contacts, mut refusal) = (desk.contacts, desk.refusal);
        spawn(async move {
            match api.link_contact(&token, desk.id, &profile, account).await {
                Ok(_) => contacts.restart(),
                Err(refused) => refusal.set(Some((*refused, None))),
            }
        });
    };
    Loaded::of(l, desk.contacts).pending(rsx! {}).show(|view| {
        Loaded::of(l, candidates).pending(rsx! {}).show(|candidates| rsx! {
            ContactsPanel { lang: l, contacts: view.clone(), candidates: candidates.clone(), writes, on_link: link.clone() }
        })
    })
}
