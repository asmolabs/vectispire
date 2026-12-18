//! The agents' administration — administrators. What the Angular screen let one do with the fleet:
//! declare an agent (its key shown once), switch it off and on, require signed results (a key made
//! here, its seed shown once), forget its sealing key, delete it. The activity and the queue come with
//! their routes.

use super::admin::Dialog;
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{Loaded, use_api};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::governance::Words as Gov;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::agent::{CredentialsMode, concurrency};
use vectispire_contracts::agent_admin::{AgentSummary, ChangeRequest, DeclareRequest};
use vectispire_kernel::ids::AgentId;
use vectispire_kernel::secret::Secret;

/// What a row's button asks of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentAction {
    Enable(AgentId, bool),
    RequireSignatures(AgentId, bool),
    ForgetSealingKey(AgentId),
    Delete(AgentId),
    /// Asks for a new limit on the scans it runs at once: its name and its current limit.
    Concurrency(AgentId, String, i32),
}

/// The limit typed, read as the server reads it — a whole number within `concurrency::MIN..=MAX`; `None`
/// for anything else, said before the request rather than refused after it.
#[must_use]
pub fn concurrency_of(typed: &str) -> Option<i32> {
    typed
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|n| (concurrency::MIN..=concurrency::MAX).contains(n))
}

fn concurrency_range(lang: Lang) -> String {
    fill(
        Gov::AgentsErrorConcurrencyRange.get(lang),
        &[
            ("min", &concurrency::MIN.to_string()),
            ("max", &concurrency::MAX.to_string()),
        ],
    )
}

/// The dialog changing an agent's limit — a pure component.
#[component]
pub fn ConcurrencyForm(
    lang: Lang,
    name: String,
    current: i32,
    error: Option<String>,
    on_save: EventHandler<i32>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut typed = use_signal(|| current.to_string());
    let valid = concurrency_of(&typed()).is_some();
    rsx! {
        form {
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                if let Some(n) = concurrency_of(&typed()) {
                    on_save.call(n);
                }
            },
            h2 { {fill(Gov::AgentsConcurrentTitle.get(l), &[("name", &name)])} }
            label { {Text::AgentsConcurrentLabel.get(l)}
                input { r#type: "number", min: "{concurrency::MIN}", max: "{concurrency::MAX}", step: "1", required: true,
                    value: "{typed}", aria_invalid: if valid { "false" } else { "true" },
                    oninput: move |e| typed.set(e.value()) }
                small { {Gov::AgentsConcurrentHint.get(l)} }
            }
            if !valid { p { class: "error", role: "alert", {concurrency_range(l)} } }
            if let Some(message) = error { p { class: "error", role: "alert", "{message}" } }
            div { class: "actions",
                button { r#type: "submit", disabled: !valid, {Text::CommonSave.get(l)} }
                button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
            }
        }
    }
}

fn state(lang: Lang, agent: &AgentSummary) -> String {
    if !agent.enabled {
        return Text::AgentsDisabledBadge.get(lang).to_owned();
    }
    if !agent.online {
        return Text::AgentsSilentBadge.get(lang).to_owned();
    }
    let status = if agent.running_scans > 0 {
        Text::AgentsStatusBusy
    } else {
        Text::AgentsStatusIdle
    };
    format!(
        "{} — {}",
        status.get(lang),
        fill(
            Text::AgentsRunningOfMax.get(lang),
            &[
                ("running", &agent.running_scans.to_string()),
                ("max", &agent.max_concurrent.to_string())
            ]
        )
    )
}

/// How an agent's state is drawn: switched off grey, silent amber, at work blue, free green.
const fn state_tint(agent: &AgentSummary) -> &'static str {
    if !agent.enabled {
        ""
    } else if !agent.online {
        "severity-medium"
    } else if agent.running_scans > 0 {
        "severity-low"
    } else {
        "verdict-passing"
    }
}

/// The fleet's table — a pure component, rendered in the tests without a server.
#[component]
pub fn AgentTable(
    lang: Lang,
    rows: Vec<AgentSummary>,
    on_action: EventHandler<AgentAction>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "machine" => SortKey::instant(row.last_seen_at),
        "state" => SortKey::text(&state(l, row)),
        "labels" => SortKey::text(row.labels.as_deref().unwrap_or_default()),
        _ => SortKey::text(&row.name),
    });
    rsx! {
        if rows.is_empty() {
            p { {Text::AgentsNoAgents.get(l)} }
        } else {
            div { class: "table-scroll card flush with-menus",
            table { class: "agents",
                thead { tr {
                    SortHeader { table, column: "name", label: Text::AgentsNameLabel.get(l) }
                    SortHeader { table, column: "machine", label: Text::AgentsMachine.get(l) }
                    SortHeader { table, column: "state", label: Text::AgentsState.get(l) }
                    SortHeader { table, column: "labels", label: Text::AgentsLabels.get(l) }
                    th { {Text::AgentsCredentials.get(l)} }
                    th { class: "row-actions", span { class: "visually-hidden", {Text::CommonActions.get(l)} } }
                } }
                tbody {
                    for agent in rows.iter().cloned() {
                        tr { key: "{agent.id}",
                            td { strong { "{agent.name}" } if let Some(d) = &agent.description { br {} small { "{d}" } } }
                            td {
                                {match (&agent.hostname, &agent.last_seen_at) {
                                    (Some(host), Some(at)) => format!("{host} · {}", fill(Text::AgentsSeenAt.get(l), &[("at", &at.display_seconds())])),
                                    (None, Some(at)) => fill(Text::AgentsSeenAt.get(l), &[("at", &at.display_seconds())]),
                                    _ => Text::AgentsNeverAnnounced.get(l).to_owned(),
                                }}
                            }
                            td { span { class: "tag {state_tint(&agent)}", {state(l, &agent)} } }
                            td { class: "labels",
                                match agent.labels.as_deref().filter(|labels| !labels.trim().is_empty()) {
                                    Some(labels) => rsx! {
                                        for label in labels.split(',').map(str::trim).filter(|label| !label.is_empty()) {
                                            span { key: "{label}", class: "tag", "{label}" } " "
                                        }
                                    },
                                    None => rsx! { span { class: "muted", "—" } },
                                }
                            }
                            td {
                                {if agent.credentials_mode.is(CredentialsMode::Delegated) { Text::AgentsCredentialsModesDelegated.get(l) } else { Text::AgentsCredentialsModesLocal.get(l) }}
                                if agent.credentials_mode.is(CredentialsMode::Delegated) {
                                    br {}
                                    small { {if agent.seals_credentials { Text::AgentsSealingSealed.get(l) } else { Text::AgentsSealingWithheld.get(l) }} }
                                }
                                br {}
                                small { {if agent.signs_results { Text::AgentsSigningAttested.get(l) } else { Text::AgentsSigningUnsigned.get(l) }} }
                            }
                            td { class: "row-actions",
                                {
                                    let id = AgentId(agent.id);
                                    let name = agent.name.clone();
                                    let enabled = agent.enabled;
                                    let signs = agent.signs_results;
                                    // The gestures behind one menu: five unlabelled glyphs in a row said nothing
                                    // to whoever had not learnt them. Each keeps its name for a screen reader.
                                    rsx! {
                                        details { class: "row-menu",
                                            summary { aria_label: fill(Gov::AgentsMenuAria.get(l), &[("name", &name)]), "\u{22ef}" }
                                            div { class: "menu-list",
                                                button { r#type: "button", class: "menu-item",
                                                    aria_label: fill(if enabled { Text::AgentsAriaDisable.get(l) } else { Text::AgentsAriaReenable.get(l) }, &[("name", &name)]),
                                                    onclick: move |_| on_action.call(AgentAction::Enable(id, !enabled)),
                                                    {if enabled { Gov::AgentsMenuDisable.get(l) } else { Gov::AgentsMenuEnable.get(l) }}
                                                }
                                                button { r#type: "button", class: "menu-item",
                                                    aria_label: fill(Gov::AgentsAriaConcurrency.get(l), &[("name", &name)]),
                                                    onclick: {
                                                        let name = name.clone();
                                                        let max = agent.max_concurrent;
                                                        move |_| on_action.call(AgentAction::Concurrency(id, name.clone(), max))
                                                    },
                                                    {Gov::AgentsMenuConcurrency.get(l)}
                                                }
                                                button { r#type: "button", class: "menu-item",
                                                    aria_label: fill(if signs { Text::AgentsAriaStopRequiringSignatures.get(l) } else { Text::AgentsAriaRequireSignatures.get(l) }, &[("name", &name)]),
                                                    onclick: move |_| on_action.call(AgentAction::RequireSignatures(id, !signs)),
                                                    {if signs { Gov::AgentsMenuStopSigning.get(l) } else { Gov::AgentsMenuRequireSigning.get(l) }}
                                                }
                                                if agent.seals_credentials {
                                                    button { r#type: "button", class: "menu-item",
                                                        aria_label: fill(Text::AgentsAriaResetSealing.get(l), &[("name", &name)]),
                                                        onclick: move |_| on_action.call(AgentAction::ForgetSealingKey(id)),
                                                        {Gov::AgentsMenuResetSealing.get(l)}
                                                    }
                                                }
                                                hr {}
                                                button { r#type: "button", class: "menu-item danger",
                                                    aria_label: fill(Text::AgentsAriaDelete.get(l), &[("name", &name)]),
                                                    onclick: move |_| on_action.call(AgentAction::Delete(id)),
                                                    {Gov::AgentsMenuDelete.get(l)}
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
            TablePager { lang: l, table, total }
        }
    }
}

/// A secret the server shows once: the agent's key, or the seed of a signing key made here.
#[derive(Debug, Clone, PartialEq)]
enum Shown {
    AgentKey(Secret),
    SigningSeed(Secret),
}

#[component]
pub fn Agents() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut fleet = use_api(move |api, token| async move { api.agents(&token).await });
    let mut error = use_signal(|| None::<String>);
    let mut shown = use_signal(|| None::<Shown>);
    let mut confirming = use_signal(|| None::<AgentId>);
    let mut limiting = use_signal(|| None::<(AgentId, String, i32)>);
    let mut limit_error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut name = use_signal(String::new);
    let mut description = use_signal(String::new);
    let mut labels = use_signal(String::new);
    let mut mode = use_signal(|| "local".to_owned());
    let mut concurrent = use_signal(|| "1".to_owned());
    let mut declaring = use_signal(|| false);

    let declare = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            if name().trim().is_empty() {
                error.set(Some(Text::AgentsErrorName.get(l).to_owned()));
                return;
            }
            let api = api.clone();
            let request = DeclareRequest {
                name: Some(name()),
                description: Some(description()),
                credentials_mode: Some(mode()),
                labels: Some(labels()),
                max_concurrent: concurrent().trim().parse().ok(),
            };
            spawn(async move {
                match api.declare_agent(&token(), &request).await {
                    Ok(declared) => {
                        error.set(None);
                        declaring.set(false);
                        shown.set(Some(Shown::AgentKey(declared.secret)));
                        name.set(String::new());
                        description.set(String::new());
                        labels.set(String::new());
                        fleet.restart();
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        Text::AgentsErrorDeclare.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };

    let act = {
        let api = api.clone();
        move |action: AgentAction| {
            if let AgentAction::Concurrency(id, name, max) = action {
                limit_error.set(None);
                limiting.set(Some((id, name, max)));
                return;
            }
            if let AgentAction::Delete(id) = action
                && confirming() != Some(id)
            {
                // Asked once more on the page: a deletion revokes the agent's key with it.
                confirming.set(Some(id));
                return;
            }
            confirming.set(None);
            let api = api.clone();
            spawn(async move {
                let outcome = match action {
                    AgentAction::Enable(id, on) => api
                        .change_agent(
                            &token(),
                            id,
                            &ChangeRequest {
                                enabled: Some(on),
                                ..Default::default()
                            },
                        )
                        .await
                        .map(|_| None),
                    AgentAction::RequireSignatures(id, on) => api
                        .pin_signing_key(&token(), id, if on { "generate" } else { "" })
                        .await
                        .map(|pinned| pinned.private_key.map(Shown::SigningSeed)),
                    AgentAction::ForgetSealingKey(id) => {
                        api.reset_sealing_key(&token(), id).await.map(|()| None)
                    }
                    AgentAction::Delete(id) => api.delete_agent(&token(), id).await.map(|()| None),
                    // Opened as a dialog above, never sent from here.
                    AgentAction::Concurrency(..) => return,
                };
                match outcome {
                    Ok(secret) => {
                        error.set(None);
                        if secret.is_some() {
                            shown.set(secret);
                        }
                        fleet.restart();
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        Text::AgentsErrorOperation.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };

    // A new limit, sent alone: the PATCH changes what it names and keeps the rest.
    let limit = {
        let api = api.clone();
        move |max: i32| {
            let Some((id, name, _)) = limiting() else {
                return;
            };
            let api = api.clone();
            spawn(async move {
                let request = ChangeRequest {
                    max_concurrent: Some(max),
                    ..Default::default()
                };
                match api.change_agent(&token(), id, &request).await {
                    Ok(changed) => {
                        limiting.set(None);
                        error.set(None);
                        notice.set(Some(fill(
                            Gov::AgentsConcurrencyChanged.get(l),
                            &[
                                ("name", &name),
                                ("max", &changed.max_concurrent.to_string()),
                            ],
                        )));
                        fleet.restart();
                    }
                    Err(failure) => limit_error.set(Some(format!(
                        "{} {}",
                        Gov::AgentsErrorConcurrency.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };

    rsx! {
        section { class: "agents-page",
            div { class: "page-head with-action",
                div { h1 { {Text::AgentsAgentsTitle.get(l)} } }
                div { class: "head-actions",
                    button { r#type: "button", onclick: move |_| declaring.set(true), {Text::AgentsModalTitle.get(l)} }
                }
            }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            if let Some(message) = notice() {
                p { class: "ok", role: "status", "{message}" }
            }
            if let Some((_, name, current)) = limiting() {
                Dialog { label: fill(Gov::AgentsConcurrentTitle.get(l), &[("name", &name)]), on_cancel: move |()| limiting.set(None),
                    ConcurrencyForm { lang: l, name: name.clone(), current, error: limit_error(), on_save: limit,
                        on_cancel: move |()| limiting.set(None) }
                }
            }
            match shown() {
                Some(Shown::AgentKey(secret)) => rsx! {
                    aside { class: "secret", role: "status",
                        h2 { {Text::AgentsTokenModalTitle.get(l)} }
                        p { {Text::AgentsTokenModalDesc.get(l)} }
                        code { {secret.expose().to_owned()} }
                        button { r#type: "button", onclick: move |_| shown.set(None), "OK" }
                    }
                },
                Some(Shown::SigningSeed(seed)) => rsx! {
                    aside { class: "secret", role: "status",
                        h2 { {Text::AgentsSigningKeyTitle.get(l)} }
                        p { {Text::AgentsSigningKeyNoticeBefore.get(l)} " " code { "vectispire.agent.signing-key" } {Text::AgentsSigningKeyNoticeAfter.get(l)} }
                        code { {seed.expose().to_owned()} }
                        button { r#type: "button", onclick: move |_| shown.set(None), "OK" }
                    }
                },
                None => rsx! {},
            }
            if confirming().is_some() {
                p { class: "warning", role: "alert", {Text::AgentsDeleteConfirm.get(l)} }
            }
            {Loaded::of(l, fleet).lead(Text::AgentsErrorLoad.get(l)).show(|rows| rsx! {
                if rows.iter().any(|agent| agent.scans_another_variant) {
                    p { class: "warning", role: "alert", {Gov::AgentsMixedArchitectures.get(l)} }
                }
                AgentTable { lang: l, rows: rows.clone(), on_action: act.clone() }
            })}
            if declaring() {
            Dialog { label: Text::AgentsModalTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| declaring.set(false),
            h2 { {Text::AgentsModalTitle.get(l)} }
            form { class: "stacked", onsubmit: declare,
                label { {Text::AgentsNameLabel.get(l)}
                    input { value: "{name}", placeholder: Text::AgentsNamePlaceholder.get(l), oninput: move |e| name.set(e.value()) } }
                label { {Text::AgentsDescLabel.get(l)}
                    input { value: "{description}", oninput: move |e| description.set(e.value()) } }
                label { {Text::AgentsLabelsLabel.get(l)}
                    input { value: "{labels}", oninput: move |e| labels.set(e.value()) }
                    small { {Text::AgentsLabelsHint.get(l)} } }
                label { {Text::AgentsCredentials.get(l)}
                    select { value: "{mode}", onchange: move |e| mode.set(e.value()),
                        option { value: "local", {Text::AgentsCredentialsModesLocal.get(l)} }
                        option { value: "delegated", {Text::AgentsCredentialsModesDelegated.get(l)} }
                    } }
                label { {Text::AgentsConcurrentLabel.get(l)}
                    input { r#type: "number", min: "1", max: "16", value: "{concurrent}", oninput: move |e| concurrent.set(e.value()) } }
                // Shown here too: the page's own line sits behind the dialog.
                if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
                div { class: "actions",
                    button { r#type: "button", class: "secondary", onclick: move |_| declaring.set(false), {Text::CommonCancel.get(l)} }
                    button { r#type: "submit", {Text::AgentsDeclareBtn.get(l)} }
                }
            }
            }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key or a seed shown once — private, so checked here rather than in `tests/secrets_redacted.rs`.
    #[test]
    fn what_is_shown_once_is_never_printed() {
        let secret = "vsa_hunter2-correct-horse-battery";
        for shown in [
            Shown::AgentKey(Secret::new(secret)),
            Shown::SigningSeed(Secret::new(secret)),
        ] {
            vectispire_kernel::secret::assert_redacted(&shown, secret);
        }
    }
}
