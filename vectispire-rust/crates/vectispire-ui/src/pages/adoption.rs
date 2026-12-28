//! "Is this being used?": for the governance readers, whether the accounts come and which view they keep, by role,
//! and whom the checklists wait on — the server's counts (`/api/v1/adoption`), no name among them.

use super::admin::role_label;
use super::{Loaded, use_api};
use crate::app::use_lang;
use crate::i18n::adoption::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::adoption::{Adoption, ChecklistReach};

/// The page's figures — a pure component. A role nobody holds is left out of the table: a row of zeros says
/// nothing the role list does not.
#[component]
pub fn AdoptionView(lang: Lang, adoption: Adoption) -> Element {
    let l = lang;
    let days = adoption.window_days.to_string();
    let accounts: usize = adoption.roles.iter().map(|r| r.accounts).sum();
    let signed: usize = adoption.roles.iter().map(|r| r.signed_in).sum();
    let held: Vec<_> = adoption
        .roles
        .iter()
        .filter(|r| r.accounts > 0)
        .copied()
        .collect();
    rsx! {
        div { class: "card",
            p { class: "plan-summary",
                {fill(Words::Summary.get(l), &[("signed", &signed.to_string()), ("accounts", &accounts.to_string()), ("days", &days)])} }
            table { class: "table",
                thead { tr {
                    th { scope: "col", {Words::ColRole.get(l)} }
                    th { scope: "col", class: "num", {Words::ColAccounts.get(l)} }
                    th { scope: "col", class: "num", {fill(Words::ColSignedIn.get(l), &[("days", &days)])} }
                    th { scope: "col", class: "num", {Words::ColSimplified.get(l)} }
                    th { scope: "col", class: "num", {Words::ColSwitched.get(l)} }
                } }
                tbody {
                    for row in held {
                        tr { key: "{row.role.wire_name()}",
                            th { scope: "row", {role_label(l, row.role)} }
                            td { class: "num", "{row.accounts}" }
                            td { class: "num", "{row.signed_in}" }
                            td { class: "num", "{row.simplified}" }
                            td { class: "num", "{row.switched}" }
                        }
                    }
                }
            }
            p { class: "hint", {Words::NotKept.get(l)} }
        }
        div { class: "card",
            h2 { {Words::ChecklistsTitle.get(l)} }
            ChecklistReachView { lang: l, reach: adoption.checklists, days: adoption.window_days }
        }
    }
}

#[component]
fn ChecklistReachView(lang: Lang, reach: ChecklistReach, days: u32) -> Element {
    let l = lang;
    rsx! {
        if reach.waited_on == 0 {
            p { class: "empty", {Words::WaitedOnNone.get(l)} }
        } else {
            p { {fill(Words::WaitedOn.get(l), &[("count", &reach.waited_on.to_string()), ("lines", &reach.lines.to_string())])} }
            if reach.waited_on_absent > 0 {
                p { class: "hint warn", {fill(Words::Absent.get(l), &[("count", &reach.waited_on_absent.to_string()), ("days", &days.to_string())])} }
            }
        }
        if reach.unreached_profiles > 0 {
            p { class: "hint warn", {fill(Words::Unreached.get(l), &[("count", &reach.unreached_profiles.to_string())])} " "
                {Words::ToContacts.get(l)} }
        }
    }
}

#[component]
pub fn IsThisUsed() -> Element {
    let l = use_lang()();
    let adoption = use_api(move |api, token| async move { api.adoption(&token).await });
    rsx! {
        section { class: "adoption",
            div { class: "page-head",
                h1 { {Words::Title.get(l)} }
                p { class: "subtitle", {Words::Subtitle.get(l)} }
            }
            {Loaded::of(l, adoption).lead(Words::LoadFailed.get(l)).show(|adoption| rsx! {
                AdoptionView { lang: l, adoption: adoption.clone() }
            })}
        }
    }
}
