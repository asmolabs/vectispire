//! One's own sessions (ASVS V7.5.2) — beyond the Angular interface, which had no such screen: where the
//! account is signed in now, when each session began and was last used, from which address and browser, which
//! one is this; one ended, or every other one. **Ending this one signs out here**: the server has already
//! forgotten the token. Ending another asks for a recent sign-in: refused so, the screen offers to sign in
//! again, and the sign-in comes back to this page.

use super::words::minute;
use super::{Loaded, failure_text, use_api};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::{KnownProblem, Lang};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::session::{SessionId, SessionView};

/// The sessions' table — a pure component: the gestures are the page's.
#[component]
pub fn SessionTable(
    lang: Lang,
    rows: Vec<SessionView>,
    on_end: EventHandler<SessionView>,
    on_end_others: EventHandler<()>,
) -> Element {
    let l = lang;
    let unknown = AccessWords::SessionsUnknown.get(l);
    let others = rows.iter().any(|row| !row.current);
    rsx! {
        table {
            thead { tr {
                th { {AccessWords::SessionsStarted.get(l)} }
                th { {AccessWords::SessionsLastUsed.get(l)} }
                th { {AccessWords::SessionsEnds.get(l)} }
                th { {AccessWords::SessionsAddress.get(l)} }
                th { {AccessWords::SessionsBrowser.get(l)} }
                th {}
            } }
            tbody {
                for row in rows {
                    {
                        let ended = row.clone();
                        let gesture = if row.current { AccessWords::SessionsEndCurrent } else { AccessWords::SessionsEnd };
                        let label = format!("{} — {}", gesture.get(l), minute(row.created_at));
                        rsx! {
                            tr { key: "{row.id.as_str()}", class: if row.current { "current" } else { "" },
                                td {
                                    {minute(row.created_at)}
                                    if row.current { " " span { class: "badge", {AccessWords::SessionsCurrent.get(l)} } }
                                }
                                td { {minute(row.last_seen_at)} }
                                td { {minute(row.expires_at)} }
                                td { {row.client_address.clone().unwrap_or_else(|| unknown.to_owned())} }
                                td { {row.user_agent.clone().unwrap_or_else(|| unknown.to_owned())} }
                                td { class: "actions",
                                    button { r#type: "button", class: if row.current { "secondary" } else { "danger" },
                                        aria_label: "{label}",
                                        onclick: move |_| on_end.call(ended.clone()),
                                        {gesture.get(l)}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if others {
            button { r#type: "button", class: "danger", onclick: move |_| on_end_others.call(()),
                {AccessWords::SessionsEndOthers.get(l)} }
        } else {
            p { {AccessWords::SessionsNoOther.get(l)} }
        }
    }
}

#[component]
pub fn MySessions() -> Element {
    let l = use_lang()();
    let mut session = use_session();
    let api = use_context::<Api>();
    let mut sessions = use_api(move |api, token| async move { api.my_sessions(&token).await });
    let mut message = use_signal(|| None::<String>);
    let mut error = use_signal(|| None::<String>);
    // The server asked for a recent sign-in before ending another session.
    let mut stale = use_signal(|| false);
    let token = move || {
        session
            .peek()
            .as_ref()
            .map(|s| s.token.clone())
            .unwrap_or_default()
    };

    let end = {
        let api = api.clone();
        move |row: SessionView| {
            let api = api.clone();
            let id: SessionId = row.id.clone();
            spawn(async move {
                match api.end_session(&token(), &id).await {
                    // This one: the server has forgotten the token — signed out here too.
                    Ok(()) if row.current => session.set(None),
                    Ok(()) => {
                        error.set(None);
                        sessions.restart();
                    }
                    Err(failure)
                        if failure.known() == Some(KnownProblem::ReauthenticationRequired) =>
                    {
                        stale.set(true);
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        AccessWords::SessionsEndFailed.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };
    let end_others = {
        let api = api.clone();
        move |()| {
            let api = api.clone();
            spawn(async move {
                match api.end_other_sessions(&token()).await {
                    Ok(ended) => {
                        error.set(None);
                        message.set(Some(format!(
                            "{} {}",
                            AccessWords::SessionsEnded.get(l),
                            ended.ended
                        )));
                        sessions.restart();
                    }
                    Err(failure)
                        if failure.known() == Some(KnownProblem::ReauthenticationRequired) =>
                    {
                        stale.set(true);
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        AccessWords::SessionsEndFailed.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };
    // Signed out here, and the sign-in shown at this same address: once signed in again, this page.
    let sign_in_again = {
        move |_| {
            let api = api.clone();
            let token = token();
            spawn(async move {
                let _ = api.logout(&token).await;
                session.set(None);
            });
        }
    };

    rsx! {
        section {
            h1 { {AccessWords::SessionsTitle.get(l)} }
            p { class: "subtitle", {AccessWords::SessionsSubtitle.get(l)} }
            if let Some(said) = message() {
                p { class: "notice", role: "status", "{said}" }
            }
            if let Some(failed) = error() {
                p { class: "error", role: "alert", "{failed}" }
            }
            if stale() {
                div { class: "notice", role: "alert",
                    p { {AccessWords::SessionsSignInAgain.get(l)} }
                    button { r#type: "button", onclick: sign_in_again, {AccessWords::SessionsSignInAgainBtn.get(l)} }
                }
            }
            {Loaded::of(l, sessions).lead(AccessWords::SessionsLoadFailed.get(l)).show(|rows| rsx! {
                SessionTable { lang: l, rows: rows.clone(), on_end: end.clone(), on_end_others: end_others.clone() }
            })}
        }
    }
}
