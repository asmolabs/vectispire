//! The plain-word glossary (screen 4): a page of every term, and the term itself as a button where a screen uses
//! it, opening its definition in place — in both views, since a word is not easier in the normal one.
//!
//! **A button, not a tooltip.** A `title` shows on a mouse's hover only: a phone, a keyboard and a screen reader
//! would never reach the definition. The button says whether it is open (`aria-expanded`) and the definition
//! follows it in the reading order, so it is read next without moving the focus.

use crate::app::{Route, use_lang};
use crate::i18n::glossary::{Term, Words};
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;

/// A term's name inside a sentence: lowercase first, unless it is an acronym (`CISO`, `SBOM`) — told by its second
/// letter being a capital.
#[must_use]
pub fn in_sentence(name: &str) -> String {
    let mut chars = name.chars();
    match (chars.next(), chars.next()) {
        (Some(first), Some(second)) if !second.is_uppercase() => {
            first.to_lowercase().chain(name.chars().skip(1)).collect()
        }
        _ => name.to_owned(),
    }
}

/// A glossary term where a sentence uses it: a button that opens its definition just after it.
#[component]
pub fn TermButton(lang: Lang, term: Term) -> Element {
    let l = lang;
    let mut open = use_signal(|| false);
    let name = in_sentence(term.name(l));
    rsx! {
        span { class: "term",
            button { r#type: "button", class: "term-word",
                aria_expanded: if open() { "true" } else { "false" },
                aria_label: fill(Words::Explain.get(l), &[("term", &name)]),
                onclick: move |_| open.toggle(),
                "{name}"
            }
            if open() {
                span { class: "term-definition", role: "note",
                    {term.definition(l)} " "
                    super::RouteLink { to: Route::Glossary {}, {Words::SeeAll.get(l)} }
                }
            }
        }
    }
}

/// Every term, by its name in the reader's language — a pure component.
#[component]
pub fn GlossaryList(lang: Lang) -> Element {
    let l = lang;
    let mut terms = Term::ALL.to_vec();
    terms.sort_by_key(|term| term.name(l).to_lowercase());
    rsx! {
        dl { class: "glossary-list",
            for term in terms {
                div { key: "{term.key()}", id: term.key(),
                    dt { {term.name(l)} }
                    dd { {term.definition(l)} }
                }
            }
        }
    }
}

#[component]
pub fn Glossary() -> Element {
    let l = use_lang()();
    rsx! {
        section { class: "glossary",
            div { class: "page-head",
                div {
                    h1 { {Words::Title.get(l)} }
                    p { class: "subtitle", {Words::Subtitle.get(l)} }
                }
            }
            div { class: "card", GlossaryList { lang: l } }
        }
    }
}
