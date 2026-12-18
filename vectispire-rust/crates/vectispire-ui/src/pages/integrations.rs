//! The integrations' registry (`/integrations`): read by every account — the screens offering a forge, a tracker
//! or a channel are filtered with it — and switched by the platform governor alone, by
//! [`vectispire_contracts::role::Role::governs_platform`]. A switch refused because a configuration uses the
//! integration is shown with the server's sentence, in French by its code.

use super::failure_text;
use super::words::day;
use super::{Loaded, use_api};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::Lang;
use crate::i18n::integrations::Words;
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::integrations::{Family, IntegrationView};

/// The product an integration reaches, as its makers spell it — the same in both languages. The registry's
/// key (`siem.syslog_udp`) stays on hover: it is what the API and the logs name.
fn product(key: &str) -> &str {
    use vectispire_contracts::integrations::Integration as I;
    match I::by_key(key) {
        Some(I::ForgeGithub | I::TrackerGithub) => "GitHub",
        Some(I::ForgeGitlab | I::TrackerGitlab) => "GitLab",
        Some(I::SiemWebhook | I::NotificationWebhook) => "Webhook",
        Some(I::SiemSyslogUdp) => "Syslog (UDP)",
        Some(I::SiemSyslogTcp) => "Syslog (TCP)",
        Some(I::SiemSyslogTls) => "Syslog (TLS)",
        Some(I::AiOllama) => "Ollama",
        Some(I::AiOpenai) => "OpenAI",
        Some(I::NotificationTeams) => "Microsoft Teams",
        Some(I::NotificationSlack) => "Slack",
        Some(I::NotificationDiscord) => "Discord",
        Some(I::NotificationMail) => "E-mail (SMTP)",
        Some(I::TrackerJira) => "Jira",
        Some(I::TrackerServicenow) => "ServiceNow",
        None => key,
    }
}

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
                        td { span { class: "integration-name", title: "{row.key}", {product(&row.key)} } }
                        td { {family(l, row.family)} }
                        td {
                            span { class: if row.enabled { "tag verdict-passing" } else { "tag severity-medium" },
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
    let token = move || Bearer::of(&session());
    let may_switch = session().is_some_and(|s| s.governs_platform());
    let mut rows = use_api(move |api, token| async move { api.integrations(&token).await });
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
            {Loaded::of(l, rows).lead(Words::IntegrationsErrorLoad.get(l)).show(|rows| rsx! { IntegrationTable { lang: l, rows: rows.clone(), may_switch, on_switch: switch } })}
            // The trackers' inbound side: where each posts, and the CA it is reached through.
            super::ticket_sync::TicketSync {}
        }
    }
}
