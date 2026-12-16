//! The account changes waiting for a second administrator under four-eyes — on the accounts screen, as
//! the Angular one showed them: what each asks, who asked and when; approve one somebody else filed,
//! reject any, withdraw one's own. **The server decides who may approve**: the screen offers approval of
//! one's own request not at all, since four-eyes would refuse it, and shows every other refusal as the
//! server words it (an approver the requester administered, a request gone stale).

use super::admin::role_label;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::day;
use super::{Loaded, failure_text, use_api};
use crate::api::Api;
use crate::i18n::access::AccessWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::account_requests::{AccountRequestView, RequestKind};

/// What a request asks, in the reader's language.
#[must_use]
pub fn described(lang: Lang, request: &AccountRequestView) -> String {
    let name = request.username.as_str();
    let label = |role| role_label(lang, role).to_string();
    match (request.kind, request.held_role, request.requested_role) {
        (RequestKind::Create, _, Some(role)) => fill(
            AccessWords::RequestCreate.get(lang),
            &[("name", name), ("role", &label(role))],
        ),
        (RequestKind::Change, Some(held), Some(requested)) => {
            let role = fill(
                AccessWords::RequestRole.get(lang),
                &[
                    ("name", name),
                    ("held", &label(held)),
                    ("requested", &label(requested)),
                ],
            );
            if request.password_reset {
                format!(
                    "{role} · {}",
                    fill(AccessWords::RequestPassword.get(lang), &[("name", name)])
                )
            } else {
                role
            }
        }
        _ => fill(AccessWords::RequestPassword.get(lang), &[("name", name)]),
    }
}

/// A request's decision, asked of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestAction {
    Approve(i64),
    Reject(i64),
}

/// The requests waiting — a pure component, rendered in the tests without a server.
#[component]
pub fn RequestTable(
    lang: Lang,
    rows: Vec<AccountRequestView>,
    own_id: i64,
    on_action: EventHandler<RequestAction>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "by" => SortKey::text(&row.requested_by),
        "at" => SortKey::instant(Some(row.requested_at)),
        _ => SortKey::text(&described(l, row)),
    });
    rsx! {
        table { class: "account-requests",
            thead { tr {
                SortHeader { table, column: "change", label: AccessWords::RequestsColChange.get(l) }
                SortHeader { table, column: "by", label: AccessWords::RequestsColBy.get(l) }
                SortHeader { table, column: "at", label: AccessWords::RequestsColAt.get(l) }
                th { {Text::CommonActions.get(l)} }
            } }
            tbody {
                for request in rows {
                    {
                        let id = request.id;
                        let mine = request.requested_by_id == own_id;
                        rsx! {
                            tr { key: "{id}",
                                td { {described(l, &request)} }
                                td { "{request.requested_by}" }
                                td { {day(request.requested_at)} }
                                td { class: "actions",
                                    if !mine {
                                        button { r#type: "button",
                                            onclick: move |_| on_action.call(RequestAction::Approve(id)),
                                            {AccessWords::RequestApprove.get(l)} }
                                    }
                                    button { r#type: "button", class: "danger",
                                        onclick: move |_| on_action.call(RequestAction::Reject(id)),
                                        {if mine { AccessWords::RequestWithdraw.get(l) } else { AccessWords::RequestReject.get(l) }} }
                                }
                            }
                        }
                    }
                }
            }
        }
        TablePager { lang: l, table, total }
    }
}

/// The panel on the accounts screen: shown only while something waits. `generation` reloads it when
/// the page filed one; `on_decided` tells the page an account may have changed.
#[component]
pub fn PendingRequests(
    lang: Lang,
    own_id: i64,
    generation: u32,
    on_decided: EventHandler<()>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut requests = use_api(move |api, token| {
        let _ = generation;
        async move { api.account_requests(&token).await }
    });
    let mut error = use_signal(|| None::<String>);
    let act = move |action: RequestAction| {
        let api = api.clone();
        spawn(async move {
            let outcome = match action {
                RequestAction::Approve(id) => api
                    .approve_request(&token(), id)
                    .await
                    .map(|_| ())
                    .map_err(|f| (AccessWords::RequestsErrorApprove, f)),
                RequestAction::Reject(id) => api
                    .reject_request(&token(), id)
                    .await
                    .map_err(|f| (AccessWords::RequestsErrorReject, f)),
            };
            match outcome {
                Ok(()) => error.set(None),
                Err((what, failure)) => error.set(Some(format!(
                    "{} {}",
                    what.get(l),
                    failure_text(l, &failure)
                ))),
            }
            requests.restart();
            on_decided.call(());
        });
    };
    Loaded::of(l, requests)
        .lead(AccessWords::RequestsErrorLoad.get(l))
        .pending(rsx! {})
        .show(|listing| {
            if listing.requests.is_empty() && error().is_none() {
                return rsx! {};
            }
            rsx! {
                section { class: "panel pending-requests",
                    h2 { {AccessWords::RequestsTitle.get(l)} " (" "{listing.total}" ")" }
                    p { class: "hint", {AccessWords::RequestsSubtitle.get(l)} }
                    if let Some(message) = error() {
                        p { class: "error", role: "alert", "{message}" }
                    }
                    RequestTable { lang: l, rows: listing.requests.clone(), own_id, on_action: act }
                }
            }
        })
}
