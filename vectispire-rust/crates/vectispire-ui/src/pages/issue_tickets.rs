//! An issue's tickets, on its detail: the reference the issue carries — the one the sweep leaves alone, the
//! tracker's webhook finds the issue by, and Vectispire never closes when a person attached it — and the links a
//! person recorded. Attaching and linking are offered to whom may cause effects
//! ([`vectispire_contracts::role::Role::can_cause_effects`]); the server refuses anyone else anyway.

use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::{day, safe_href};
use super::{Loaded, use_api};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::Lang;
use crate::i18n::integrations::Words;
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::tickets::links::{AttachTicketRequest, IssueTicketView, LinkRequest};

/// The links, newest first.
#[component]
pub fn TicketLinkTable(lang: Lang, rows: Vec<IssueTicketView>) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "key" => SortKey::text(&row.ticket_key),
        "status" => SortKey::text(&row.status),
        "linked" => SortKey::instant(Some(row.created_at)),
        _ => SortKey::text(&row.provider),
    });
    rsx! {
        if rows.is_empty() {
            p { small { {Words::TicketsNoLinks.get(l)} } }
        } else {
            table { class: "compact ticket-links",
                thead { tr {
                    SortHeader { table, column: "provider", label: Words::TicketsProvider.get(l) }
                    SortHeader { table, column: "key", label: Words::TicketsKey.get(l) }
                    SortHeader { table, column: "status", label: Words::TicketsStatus.get(l) }
                    SortHeader { table, column: "linked", label: Words::TicketsLinked.get(l) }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { "{row.provider}" }
                            // A link the reader opens only when it is a web address: an `href` is not escaped by
                            // being an attribute, and a row written before the server checked may say `javascript:`.
                            td {
                                match safe_href(Some(&row.ticket_url)) {
                                    Some(href) => rsx! { a { href: "{href}", rel: "noopener noreferrer", target: "_blank", "{row.ticket_key}" } },
                                    None => rsx! { code { "{row.ticket_key}" } },
                                }
                            }
                            td { "{row.status}" }
                            td { {day(row.created_at)} }
                        }
                    }
                }
            }
            TablePager { lang: l, table, total }
        }
    }
}

/// The reference the issue carries: a link when its URL is a web address, the bare reference otherwise.
#[component]
pub fn TicketReference(lang: Lang, reference: Option<String>, url: Option<String>) -> Element {
    match (reference, safe_href(url.as_deref())) {
        (Some(reference), Some(href)) => {
            rsx! { a { href: "{href}", rel: "noopener noreferrer", target: "_blank", "{reference}" } }
        }
        (Some(reference), None) => rsx! { code { "{reference}" } },
        _ => rsx! { small { {Words::TicketsNone.get(lang)} } },
    }
}

/// The section, given the issue and the reference it carries now.
#[component]
pub fn IssueTickets(
    issue: i64,
    reference: Option<String>,
    url: Option<String>,
    on_changed: EventHandler<()>,
) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let may_act = session().is_some_and(|s| s.can_triage());
    let mut links =
        use_api(move |api, token| async move { api.issue_tickets(&token, issue).await });
    let mut message = use_signal(|| None::<(bool, String)>);
    let mut new_reference = use_signal(String::new);
    let mut new_url = use_signal(String::new);
    let mut provider = use_signal(|| "jira".to_owned());
    let mut key = use_signal(String::new);
    let mut link_url = use_signal(String::new);
    // Which form is open: none until asked, so that the card reads as what is attached, not as two forms.
    let mut opened = use_signal(|| None::<bool>);
    let attach = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let request = AttachTicketRequest {
                reference: Some(new_reference()),
                url: Some(new_url()),
            };
            spawn(async move {
                match api.attach_ticket(&token(), issue, &request).await {
                    Ok(_) => {
                        message.set(Some((false, Words::TicketsAttached.get(l).to_owned())));
                        new_reference.set(String::new());
                        new_url.set(String::new());
                        opened.set(None);
                        on_changed.call(());
                    }
                    Err(failure) => message.set(Some((
                        true,
                        format!(
                            "{} {}",
                            Words::TicketsError.get(l),
                            failure_text(l, &failure)
                        ),
                    ))),
                }
            });
        }
    };
    let link = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let request = LinkRequest {
                provider: Some(provider()),
                ticket_key: Some(key()),
                ticket_url: Some(link_url()),
            };
            spawn(async move {
                match api.link_ticket(&token(), issue, &request).await {
                    Ok(_) => {
                        message.set(Some((false, Words::TicketsLinkedDone.get(l).to_owned())));
                        key.set(String::new());
                        link_url.set(String::new());
                        opened.set(None);
                        links.restart();
                    }
                    Err(failure) => message.set(Some((
                        true,
                        format!(
                            "{} {}",
                            Words::TicketsError.get(l),
                            failure_text(l, &failure)
                        ),
                    ))),
                }
            });
        }
    };
    let attaching = opened() == Some(true);
    let linking = opened() == Some(false);
    rsx! {
        section { class: "card tickets",
            h2 { {Words::TicketsTitle.get(l)} }
            if let Some((failed, text)) = message() {
                p { class: if failed { "error" } else { "notice" }, role: if failed { "alert" } else { "status" }, "{text}" }
            }
            dl { class: "facts",
                dt { {Words::TicketsReference.get(l)} }
                dd { TicketReference { lang: l, reference: reference.clone(), url: url.clone() } }
            }
            {Loaded::of(l, links).show(|rows| rsx! { TicketLinkTable { lang: l, rows: rows.clone() } })}
            if may_act {
                div { class: "actions",
                    button { r#type: "button", class: "secondary", aria_expanded: "{attaching}",
                        onclick: move |_| opened.set(if attaching { None } else { Some(true) }), {Words::TicketsAttachOpen.get(l)} }
                    button { r#type: "button", class: "secondary", aria_expanded: "{linking}",
                        onclick: move |_| opened.set(if linking { None } else { Some(false) }), {Words::TicketsLink.get(l)} }
                }
                if attaching {
                    form { class: "stacked", onsubmit: attach,
                        label { {Words::TicketsReference.get(l)}
                            input { value: "{new_reference}", required: true, maxlength: "64", oninput: move |e| new_reference.set(e.value()) } }
                        label { {Words::TicketsUrl.get(l)}
                            input { value: "{new_url}", maxlength: "500", placeholder: "https://", oninput: move |e| new_url.set(e.value()) } }
                        small { class: "hint", {Words::TicketsReferenceHint.get(l)} }
                        button { r#type: "submit", {Words::TicketsAttach.get(l)} }
                    }
                }
                if linking {
                    form { class: "stacked", onsubmit: link,
                        label { {Words::TicketsProvider.get(l)}
                            select { value: "{provider}", onchange: move |e| provider.set(e.value()),
                                option { value: "jira", "Jira" }
                                option { value: "github", "GitHub" }
                                option { value: "gitlab", "GitLab" }
                            } }
                        label { {Words::TicketsKey.get(l)}
                            input { value: "{key}", required: true, maxlength: "128", placeholder: "SEC-123", oninput: move |e| key.set(e.value()) } }
                        label { {Words::TicketsLinkUrl.get(l)}
                            input { value: "{link_url}", required: true, maxlength: "512", placeholder: "https://", oninput: move |e| link_url.set(e.value()) } }
                        button { r#type: "submit", {Words::TicketsLink.get(l)} }
                    }
                }
            }
        }
    }
}
