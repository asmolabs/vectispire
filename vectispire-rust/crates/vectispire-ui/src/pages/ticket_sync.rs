//! The ticket trackers' side of the integrations: the inbound webhook each one posts to, to copy into the
//! tracker, and the state of the CA pinned for reaching it (Angular's Settings, "Ticketing" tab).
//!
//! The addresses are built on the page's own origin: the one a browser reached this installation by is the one
//! a tracker on the same network will. The CA's state is an administrator's — its name maps the internal PKI the
//! tracker sits behind (`GET /settings/ticket-ca` refuses the other roles) — and it is changed where the other
//! settings are, as "Tracker CA (PEM)".

use super::words::day;
use super::{Loaded, use_api};
use crate::api::{TicketProvider, origin};
use crate::app::use_lang;
use crate::i18n::governance::Words as Gov;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::settings::TicketCaState;

fn provider_word(provider: TicketProvider) -> Gov {
    match provider {
        TicketProvider::Jira => Gov::WebhookJira,
        TicketProvider::Gitlab => Gov::WebhookGitlab,
        TicketProvider::Github => Gov::WebhookGithub,
        TicketProvider::Servicenow => Gov::WebhookServicenow,
    }
}

/// The text written to the clipboard — `true` once the browser took it. The Clipboard API asks a secure context
/// and a gesture; refused or absent (`navigator.clipboard` is undefined outside a secure context), the page
/// says so without panicking and the block stays there to select. Also the issue page's JSON.
#[cfg(target_arch = "wasm32")]
pub(super) async fn copy(text: String) -> bool {
    use wasm_bindgen_futures::js_sys::{Array, Function, Promise, Reflect};
    use wasm_bindgen_futures::wasm_bindgen::{JsCast, JsValue};
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Ok(clipboard) = Reflect::get(&window.navigator(), &JsValue::from_str("clipboard")) else {
        return false;
    };
    if clipboard.is_undefined() || clipboard.is_null() {
        return false;
    }
    let Ok(write_text) = Reflect::get(&clipboard, &JsValue::from_str("writeText")) else {
        return false;
    };
    let Ok(func) = write_text.dyn_into::<Function>() else {
        return false;
    };
    let args = Array::of1(&JsValue::from_str(&text));
    let Ok(result) = Reflect::apply(&func, &clipboard, &args) else {
        return false;
    };
    let Ok(promise) = result.dyn_into::<Promise>() else {
        return false;
    };
    wasm_bindgen_futures::JsFuture::from(promise).await.is_ok()
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::unused_async)]
pub(super) async fn copy(_text: String) -> bool {
    false
}

/// Whether the last copy of a provider's address went through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Copied {
    Done(TicketProvider),
    Refused(TicketProvider),
}

/// The webhook addresses — a pure component; `on_copy` asks the page to copy one.
#[component]
pub fn WebhookUrls(
    lang: Lang,
    origin: String,
    copied: Option<Copied>,
    on_copy: EventHandler<TicketProvider>,
) -> Element {
    let l = lang;
    rsx! {
        p { class: "hint", {Gov::TicketWebhookHelp.get(l)} }
        div { class: "table-scroll",
        table {
            tbody {
                for provider in TicketProvider::ALL {
                    tr { key: "{provider.wire_name()}",
                        th { scope: "row", {provider_word(provider).get(l)} }
                        td { code { {provider.webhook_url(&origin)} } }
                        td { class: "actions",
                            button { r#type: "button",
                                aria_label: fill(Gov::CopyUrl.get(l), &[("provider", provider_word(provider).get(l))]),
                                onclick: move |_| on_copy.call(provider),
                                {Gov::CopyShort.get(l)}
                            }
                            match copied {
                                Some(Copied::Done(p)) if p == provider => rsx! { span { class: "ok", role: "status", {Gov::Copied.get(l)} } },
                                Some(Copied::Refused(p)) if p == provider => rsx! { span { class: "warning", role: "status", {Gov::CopyRefused.get(l)} } },
                                _ => rsx! {},
                            }
                        }
                    }
                }
            }
        }
        }
    }
}

/// The tracker CA's state — a pure component.
#[component]
pub fn TicketCa(lang: Lang, state: TicketCaState) -> Element {
    let l = lang;
    rsx! {
        h3 { {Gov::TicketCaTitle.get(l)} }
        match (state.pinned, &state.subject, state.not_after) {
            (false, _, _) => rsx! { p { {Gov::TicketCaNone.get(l)} } },
            (true, Some(subject), Some(until)) => rsx! { p { class: "ok", {fill(Gov::TicketCaPinned.get(l), &[("subject", subject), ("date", &day(until))])} } },
            // Pinned and unreadable: no ticket is opened or closed until it is replaced — said as the fault it is.
            (true, _, _) => rsx! { p { class: "error", role: "alert", {Gov::TicketCaUnreadable.get(l)} } },
        }
        p { class: "hint", {Gov::TicketCaWhere.get(l)} }
    }
}

/// The section, on the integrations' screen.
#[component]
pub fn TicketSync() -> Element {
    let l = use_lang()();
    let session = use_session();
    let administers = session().is_some_and(|s| s.can_administer());
    let mut copied = use_signal(|| None::<Copied>);
    let here = origin();
    let copy_one = {
        let here = here.clone();
        move |provider: TicketProvider| {
            let url = provider.webhook_url(&here);
            spawn(async move {
                copied.set(Some(if copy(url).await {
                    Copied::Done(provider)
                } else {
                    Copied::Refused(provider)
                }));
            });
        }
    };
    rsx! {
        div { class: "card",
            h2 { {Gov::TicketSyncTitle.get(l)} }
            WebhookUrls { lang: l, origin: here, copied: copied(), on_copy: copy_one }
            if administers { TicketCaLoaded {} }
        }
    }
}

/// The CA's state, read only for an administrator: the route refuses the others.
#[component]
fn TicketCaLoaded() -> Element {
    let l = use_lang()();
    let state = use_api(|api, token| async move { api.ticket_ca(&token).await });
    rsx! {
        {Loaded::of(l, state).lead(Gov::TicketCaErrorLoad.get(l)).show(|state| rsx! { TicketCa { lang: l, state: state.clone() } })}
    }
}
