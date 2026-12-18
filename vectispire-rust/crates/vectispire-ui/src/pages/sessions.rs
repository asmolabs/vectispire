//! One's own sessions (ASVS V7.5.2) — beyond the Angular interface, which had no such screen: where the
//! account is signed in now, when each session began and was last used, from which address and browser, which
//! one is this; one ended, or every other one. **Ending this one signs out here**: the server has already
//! forgotten the token. Ending another asks for a recent sign-in: refused so, the screen offers to sign in
//! again, and the sign-in comes back to this page.

use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::minute;
use super::{Loaded, failure_text, use_api};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::{KnownProblem, Lang};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::session::SessionView;
use vectispire_kernel::ids::SessionId;

/// A browser's signature said as a person reads it — `Chrome 138 · macOS` —, the whole signature left in the
/// cell's title. Edge and Opera name Chrome too, and Chrome names Safari: the most particular is looked for first.
#[must_use]
pub(crate) fn browser_summary(agent: &str) -> String {
    let version = |marker: &str| {
        agent.split(marker).nth(1).map(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or_default()
                .to_owned()
        })
    };
    let browser = [
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
    ]
    .into_iter()
    .find_map(|(marker, name)| version(marker).map(|v| format!("{name} {v}")))
    .or_else(|| {
        agent.contains("Safari/").then(|| {
            version("Version/").map_or_else(|| "Safari".to_owned(), |v| format!("Safari {v}"))
        })
    })
    .or_else(|| {
        agent
            .split('/')
            .next()
            .filter(|first| !first.is_empty() && !first.contains(' '))
            .map(str::to_owned)
    });
    let system = [
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Android", "Android"),
        ("Mac OS X", "macOS"),
        ("Windows", "Windows"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find_map(|(marker, name)| agent.contains(marker).then_some(name));
    match (browser, system) {
        (Some(browser), Some(system)) => format!("{browser} \u{b7} {system}"),
        (Some(browser), None) => browser,
        (None, Some(system)) => system.to_owned(),
        (None, None) => agent.chars().take(40).collect(),
    }
}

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
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "used" => SortKey::instant(Some(row.last_seen_at)),
        "ends" => SortKey::instant(Some(row.expires_at)),
        "address" => SortKey::text(row.client_address.as_deref().unwrap_or_default()),
        "browser" => SortKey::text(row.user_agent.as_deref().unwrap_or_default()),
        _ => SortKey::instant(Some(row.created_at)),
    });
    rsx! {
        // Above the list, where the reader decides: under a long one it was found last.
        div { class: "sessions-bar",
            if others {
                button { r#type: "button", class: "danger", onclick: move |_| on_end_others.call(()),
                    {AccessWords::SessionsEndOthers.get(l)} }
            } else {
                p { class: "muted", {AccessWords::SessionsNoOther.get(l)} }
            }
        }
        div { class: "table-scroll card flush",
        table { class: "sessions",
            thead { tr {
                SortHeader { table, column: "started", label: AccessWords::SessionsStarted.get(l) }
                SortHeader { table, column: "used", label: AccessWords::SessionsLastUsed.get(l) }
                SortHeader { table, column: "ends", label: AccessWords::SessionsEnds.get(l) }
                SortHeader { table, column: "address", label: AccessWords::SessionsAddress.get(l) }
                SortHeader { table, column: "browser", label: AccessWords::SessionsBrowser.get(l) }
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
                                    if row.current { " " span { class: "tag verdict-passing", {AccessWords::SessionsCurrent.get(l)} } }
                                }
                                td { {minute(row.last_seen_at)} }
                                td { {minute(row.expires_at)} }
                                td { if let Some(address) = &row.client_address { code { "{address}" } } else { span { class: "muted", "{unknown}" } } }
                                match &row.user_agent {
                                    Some(agent) => rsx! { td { title: "{agent}", {browser_summary(agent)} } },
                                    None => rsx! { td { span { class: "muted", "{unknown}" } } },
                                }
                                td { class: "actions",
                                    button { r#type: "button", class: "secondary",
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
        }
        TablePager { lang: l, table, total }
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
    let token = move || Bearer::of(&session.peek());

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
    // Every other session ends at once, and none comes back without its password: asked first.
    let mut confirming = use_signal(|| false);
    let end_others_now = {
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
        section { class: "my-sessions",
            p { class: "back", super::RouteLink { to: crate::app::Route::MyAccount {}, "\u{2190} " {AccessWords::AccountTitle.get(l)} } }
            div { class: "page-head",
                div {
                    h1 { {AccessWords::SessionsTitle.get(l)} }
                    p { class: "subtitle", {AccessWords::SessionsSubtitle.get(l)} }
                }
            }
            if confirming() {
                super::Confirm { lang: l,
                    question: AccessWords::SessionsEndOthersQuestion.get(l).to_owned(),
                    consequence: AccessWords::SessionsEndOthersConsequence.get(l).to_owned(),
                    action: AccessWords::SessionsEndOthers.get(l).to_owned(),
                    on_confirm: move |()| { confirming.set(false); end_others_now(()); },
                    on_cancel: move |()| confirming.set(false),
                }
            }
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
                SessionTable { lang: l, rows: rows.clone(), on_end: end.clone(), on_end_others: move |()| confirming.set(true) }
            })}
        }
    }
}

#[cfg(test)]
mod browser_tests {
    use super::browser_summary;

    #[test]
    fn a_signature_is_said_as_its_browser_and_system() {
        let chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36";
        assert_eq!(browser_summary(chrome), "Chrome 138 · macOS");
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0 Safari/537.36 Edg/138.0";
        assert_eq!(browser_summary(edge), "Edge 138 · Windows");
        let safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
        assert_eq!(browser_summary(safari), "Safari 18 · iOS");
        assert_eq!(browser_summary("curl/8.7.1"), "curl");
    }
}
