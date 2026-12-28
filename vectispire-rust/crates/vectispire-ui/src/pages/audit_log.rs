//! The tamper-evident audit log — governance readers. The menu hides it from others, and the
//! server refuses them whatever the menu shows.
//!
//! Filtered by operation, by user and by a search in the descriptions and resources, the three filters of
//! `GET /api/v1/audit-log`. **The chain's verification is not filtered**: it is the whole log's, read once, so a
//! filter that leaves three entries on screen never reads as "three entries verified".

use super::table::{Direction, ServerPager, ServerSortHeader};
use super::{Loaded, use_api};
use crate::api::AuditFilter;
use crate::app::use_lang;
use crate::i18n::audit_operations;
use crate::i18n::governance::Words as Gov;
use crate::i18n::{Lang, Text, fill};
use dioxus::prelude::*;

/// The entries a page shows until the reader picks another size: fifty rows of sentences that wrap made the log
/// 5,000 px tall at 1280 px (RC 1 review, E-10), with its pager above and under them.
const PAGE: u32 = 25;

/// Why a filter is not sent — the server refuses the same, in words.
#[must_use]
pub fn filter_refusal(lang: Lang, filter: &AuditFilter) -> Option<String> {
    (filter.search.trim().encode_utf16().count() > AuditFilter::SEARCH_MAX).then(|| {
        fill(
            Gov::AuditSearchTooLong.get(lang),
            &[("max", &AuditFilter::SEARCH_MAX.to_string())],
        )
    })
}

/// The key an operation's words are ordered by: lower case, the French accents read as their letter, so
/// « Échec de connexion » sits among the E and not after Z.
fn reading_order(words: &str) -> String {
    words
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'à' | 'â' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            other => other,
        })
        .collect()
}

/// The filters' form — a pure component. `operations` is `None` when their list could not be read: the other
/// two still filter, and the log is shown whatever happens to this list.
#[component]
pub fn AuditFilters(
    lang: Lang,
    operations: Option<Vec<String>>,
    applied: AuditFilter,
    on_apply: EventHandler<AuditFilter>,
) -> Element {
    let l = lang;
    // The value stays the code the server filters on; only what is read is translated — and ordered as it reads,
    // since the codes' alphabetical order is not the words'.
    let mut choices: Vec<(String, String)> = operations
        .iter()
        .flatten()
        .map(|name| (name.clone(), audit_operations::of_code(l, name).to_owned()))
        .collect();
    choices.sort_by_cached_key(|(_, words)| reading_order(words));
    let mut operation = use_signal(|| applied.operation_type.clone().unwrap_or_default());
    let mut user = use_signal(|| applied.user.clone());
    let mut search = use_signal(|| applied.search.clone());
    // The order is the header's, and survives the filters applied.
    let oldest_first = applied.oldest_first;
    let current = move || AuditFilter {
        operation_type: Some(operation()).filter(|o| !o.is_empty()),
        user: user(),
        search: search(),
        oldest_first,
    };
    let refusal = filter_refusal(l, &current());
    rsx! {
        // The controls bare inside `.filters`, named by `aria-label`, as the backlog's are: a `main form`'s children
        // each take a line of their own, and a label stacks its control under it — the search box grew to its
        // flex basis in height.
        form { role: "search", aria_label: Gov::AuditFilters.get(l),
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                if filter_refusal(l, &current()).is_none() {
                    on_apply.call(current());
                }
            },
            div { class: "filters",
                select { aria_label: Text::AuditLogOperation.get(l), value: "{operation}", disabled: operations.is_none(),
                    onchange: move |e| operation.set(e.value()),
                    option { value: "", {Gov::AuditAllOperations.get(l)} }
                    for (name, words) in choices {
                        option { key: "{name}", value: "{name}", selected: operation() == name, "{words}" }
                    }
                }
                input { aria_label: Gov::AuditUserLabel.get(l), value: "{user}",
                    placeholder: Gov::AuditUserPlaceholder.get(l), autocomplete: "off",
                    oninput: move |e| user.set(e.value()) }
                input { r#type: "search", aria_label: Gov::AuditSearchLabel.get(l), value: "{search}",
                    placeholder: Gov::AuditSearchPlaceholder.get(l),
                    aria_invalid: if refusal.is_some() { "true" } else { "false" },
                    oninput: move |e| search.set(e.value()) }
                button { r#type: "submit", disabled: refusal.is_some(), {Gov::AuditApply.get(l)} }
                if applied.narrows() {
                    button { r#type: "button",
                        onclick: move |_| {
                            operation.set(String::new());
                            user.set(String::new());
                            search.set(String::new());
                            on_apply.call(AuditFilter::default());
                        },
                        {Gov::AuditClear.get(l)}
                    }
                }
            }
        }
        if let Some(message) = &refusal { p { class: "error", role: "alert", "{message}" } }
        if operations.is_none() { p { class: "hint", {Gov::AuditOperationsUnread.get(l)} } }
    }
}

#[component]
pub fn AuditLog() -> Element {
    let l = use_lang()();
    let mut offset = use_signal(|| 0_u32);
    let mut size = use_signal(|| super::table::remembered_server_size(PAGE));
    let mut applied = use_signal(AuditFilter::default);
    let page = use_api(move |api, token| {
        let (at, filter, size) = (offset(), applied(), size());
        async move { api.audit_page(&token, &filter, size, at).await }
    });
    let verification = use_api(|api, token| async move { api.verify_audit(&token).await });
    // The operations only fill one filter: while they are read the select offers "all operations", and their
    // failure is said beside it (`AuditFilters`) rather than in place of the log.
    let operations = use_api(|api, token| async move { api.audit_operation_types(&token).await });
    let filters = move |choices: Option<Vec<String>>| {
        rsx! {
            AuditFilters { lang: l, operations: choices, applied: applied(),
                on_apply: move |filter| {
                    offset.set(0);
                    applied.set(filter);
                } }
        }
    };

    rsx! {
        section { class: "audit-page",
            h1 { {Text::AuditLogTitle.get(l)} }
            {Loaded::of(l, verification).pending(rsx! { p { role: "status", {Text::AuditLogVerifying.get(l)} } }).show(|v| if v.intact {
                rsx! {
                    p { class: "ok",
                        {fill(if v.verified == 1 { Text::AuditLogChainIntactOne.get(l) } else { Text::AuditLogChainIntactOther.get(l) },
                              &[("count", &v.verified.to_string())])}
                    }
                }
            } else {
                rsx! {
                    p { class: "error", role: "alert", {Text::AuditLogChainBroken.get(l)} " " {v.broken.clone().unwrap_or_default()} }
                }
            })}
            super::AuditDossier {}
            {Loaded::of(l, operations).pending(filters(Some(Vec::new()))).refusal(move |_| Some(filters(None))).show(|names| filters(Some(names.clone())))}
            {Loaded::of(l, page).lead(Text::AuditLogErrorLoad.get(l)).show(|entries| {
                    if entries.items.is_empty() {
                        let empty = if applied().narrows() { Gov::AuditNoMatch.get(l) } else { Text::AuditLogEmpty.get(l) };
                        return rsx! { p { class: "empty", {empty} } };
                    }
                    let (shown, total) = (entries.items.len(), entries.total);
                    let pager = move || rsx! {
                        ServerPager { lang: l, offset: offset(), size: size(), shown, total: Some(total),
                            on_offset: move |at| offset.set(at),
                            on_size: move |n| { size.set(n); offset.set(0); } }
                    };
                    rsx! {
                        if applied().narrows() {
                            p { role: "status", class: "hint", {fill(Gov::AuditFiltered.get(l), &[("total", &total.to_string())])} }
                        }
                        {pager()}
                        div { class: "table-scroll",
                        table {
                            thead { tr {
                                ServerSortHeader { label: Text::AuditLogColTimestamp.get(l), column: "timestamp",
                                    default: Direction::Descending,
                                    current: applied().oldest_first.then(|| "timestamp".to_owned()),
                                    on_sort: move |next: Option<String>| {
                                        offset.set(0);
                                        applied.with_mut(|f| f.oldest_first = next.is_some());
                                    } }
                                th { {Text::AuditLogOperation.get(l)} }
                                th { {Text::AuditLogUser.get(l)} }
                                th { {Text::CommonDescription.get(l)} }
                                th { {Text::AuditLogColIp.get(l)} }
                            } }
                            tbody {
                                for entry in entries.items.iter() {
                                    tr { key: "{entry.id}",
                                        td { class: "when", {entry.timestamp.display_seconds()} }
                                        td { class: "operation", title: "{entry.operation_type}",
                                            // A refusal or a failure stands out of a column of sign-ins.
                                            span { class: if ["DENIED", "FAIL", "REJECT", "LOCK"].iter().any(|word| entry.operation_type.to_ascii_uppercase().contains(word)) { "tag severity-critical" } else { "tag" },
                                                {audit_operations::of_code(l, &entry.operation_type)} } }
                                        td { {entry.user_id.clone().unwrap_or_default()} }
                                        td { {audit_operations::description(l, &entry.description).into_owned()} }
                                        td { {entry.ip_address.clone().unwrap_or_default()} }
                                    }
                                }
                            }
                        }
                        }
                        {pager()}
                    }
                })}
        }
    }
}
