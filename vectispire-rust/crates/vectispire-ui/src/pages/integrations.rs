//! The integrations' registry (`/integrations`): read by every account — the screens offering a forge, a tracker
//! or a channel are filtered with it — and switched by the platform governor alone, by
//! [`vectispire_domain::role::Role::governs_platform`]. A switch refused because a configuration uses the
//! integration is shown with the server's sentence, in French by its code.

use super::failure_text;
use super::words::day;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::Lang;
use crate::i18n::integrations::Words;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::integrations::{Family, IntegrationView};

fn family(lang: Lang, family: Family) -> &'static str {
    match family {
        Family::Forge => Words::FamilyForge,
        Family::Siem => Words::FamilySiem,
        Family::Ai => Words::FamilyAi,
        Family::Notification => Words::FamilyNotification,
        Family::Tracker => Words::FamilyTracker,
    }
    .get(lang)
}

/// The registry; the switch offered only to whom may use it.
#[component]
pub fn IntegrationTable(
    lang: Lang,
    rows: Vec<IntegrationView>,
    may_switch: bool,
    on_switch: EventHandler<(String, bool)>,
) -> Element {
    let l = lang;
    rsx! {
        table {
            thead { tr {
                th { {Words::IntegrationsKey.get(l)} }
                th { {Words::IntegrationsFamily.get(l)} }
                th { {Words::IntegrationsState.get(l)} }
                th { {Words::IntegrationsUpdated.get(l)} }
                if may_switch { th {} }
            } }
            tbody {
                for row in rows.iter() {
                    tr { key: "{row.key}",
                        td { code { "{row.key}" } }
                        td { {family(l, row.family)} }
                        td {
                            span { class: if row.enabled { "badge" } else { "badge warning" },
                                if row.enabled { {Words::IntegrationsEnabled.get(l)} } else { {Words::IntegrationsDisabled.get(l)} }
                            }
                        }
                        td {
                            match (row.updated_at, &row.updated_by) {
                                (Some(at), Some(by)) => rsx! { "{day(at)} — {by}" },
                                (Some(at), None) => rsx! { "{day(at)}" },
                                _ => rsx! { small { {Words::IntegrationsNeverSwitched.get(l)} } },
                            }
                        }
                        if may_switch {
                            td {
                                {
                                    let key = row.key.clone();
                                    let wanted = !row.enabled;
                                    rsx! {
                                        button { r#type: "button", class: if row.enabled { "danger" } else { "" },
                                            onclick: move |_| on_switch.call((key.clone(), wanted)),
                                            if row.enabled { {Words::IntegrationsDisable.get(l)} } else { {Words::IntegrationsEnable.get(l)} }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn Integrations() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let may_switch = session().is_some_and(|s| s.governs_platform());
    let mut rows = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.integrations(&token).await }
        }
    });
    let mut error = use_signal(|| None::<String>);
    let switch = move |(key, enabled): (String, bool)| {
        let api = api.clone();
        spawn(async move {
            match api.switch_integration(&token(), &key, enabled).await {
                Ok(_) => {
                    error.set(None);
                    rows.restart();
                }
                Err(failure) => error.set(Some(format!(
                    "{} {}",
                    Words::IntegrationsErrorSwitch.get(l),
                    failure_text(l, &failure)
                ))),
            }
        });
    };
    rsx! {
        section {
            h1 { {Words::IntegrationsTitle.get(l)} }
            p { {Words::IntegrationsSubtitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            match &*rows.read() {
                None => rsx! { p { "…" } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {Words::IntegrationsErrorLoad.get(l)} " " "{failure_text(l, failure)}" } },
                Some(Ok(rows)) => rsx! { IntegrationTable { lang: l, rows: rows.clone(), may_switch, on_switch: switch } },
            }
        }
    }
}
