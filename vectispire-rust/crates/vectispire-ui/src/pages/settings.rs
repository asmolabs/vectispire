//! The settings: the catalogue by section, each value with its words in the reader's language, and the
//! four credentials written by routes of their own. **Who may change what is the domain's**
//! (`Setting::writable_by`), the same rule the server's save applies: a field the reader may not change
//! is shown and not offered. A save sends only what changed — a secret is never sent back.

use super::failure_text;
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::configuration::{Words, section};
use crate::i18n::{Lang, fill, setting_words};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_contracts::role::Role;
use vectispire_contracts::settings::{
    Credential, Section, Setting, SettingType, SettingView, TicketTokenState,
};

/// The values a reader edits, by key, starting from what the server answered.
pub type Draft = BTreeMap<Setting, String>;

/// The catalogue as editable rows — a pure component: the draft is the caller's, each edit an event.
#[component]
pub fn SettingsCatalogue(
    lang: Lang,
    settings: Vec<SettingView>,
    draft: Draft,
    role: Option<Role>,
    on_edit: EventHandler<(Setting, String)>,
) -> Element {
    let l = lang;
    let sections: Vec<Section> = Section::ALL.to_vec();
    // A reader who may change none of the rules is told once, above them, rather than under each.
    let read_only = !settings
        .iter()
        .any(|v| role.is_some_and(|r| v.key.writable_by(r)));
    rsx! {
        if read_only {
            p { class: "notice read-only", role: "note", {read_only_words(&settings).get(l)} }
        }
        for current in sections {
            {
                let rows: Vec<SettingView> = settings.iter().filter(|s| s.section == current).cloned().collect();
                rsx! {
                    if !rows.is_empty() {
                        fieldset { key: "{current}", id: "settings-{current}", class: "card setting-section",
                            legend { {section(current).get(l)} }
                            for view in rows {
                                SettingRow { key: "{view.key}", lang: l, view: view.clone(),
                                    value: draft.get(&view.key).cloned(),
                                    writable: role.is_some_and(|r| view.key.writable_by(r)),
                                    said_above: read_only,
                                    on_edit }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Whose the rules are, said once: the platform's governors when any of them is theirs alone, else the
/// administrators.
fn read_only_words(settings: &[SettingView]) -> Words {
    if settings.iter().any(|v| v.governor_only) {
        Words::SettingsReadOnlyGovernor
    } else {
        Words::SettingsReadOnlyAdministrator
    }
}

/// The sections shown, as the page's contents: a link to each, beside them, so that the twelfth is one click away.
#[component]
pub fn SettingsContents(lang: Lang, settings: Vec<SettingView>) -> Element {
    let l = lang;
    let shown: Vec<Section> = Section::ALL
        .iter()
        .copied()
        .filter(|current| settings.iter().any(|s| s.section == *current))
        .collect();
    rsx! {
        nav { class: "settings-contents", aria_label: Words::SettingsContents.get(l),
            ul {
                for current in shown {
                    li { key: "{current}", a { href: "#settings-{current}", {section(current).get(l)} } }
                }
                li { a { href: "#settings-credentials", {Words::SettingsCredentialsTitle.get(l)} } }
            }
        }
    }
}

#[component]
fn SettingRow(
    lang: Lang,
    view: SettingView,
    value: Option<String>,
    writable: bool,
    /// The page already says, once, that this reader changes nothing.
    #[props(default)]
    said_above: bool,
    on_edit: EventHandler<(Setting, String)>,
) -> Element {
    let l = lang;
    let key = view.key;
    let id = view.key.key();
    let shown = value.clone().unwrap_or_default();
    let control = match (view.setting_type, &value) {
        // Withheld from this reader: nothing to show, nothing to send back.
        (_, None) => rsx! { em { {Words::SettingsWithheld.get(l)} } },
        (SettingType::Boolean, Some(v)) => rsx! {
            input { id: "{id}", r#type: "checkbox", checked: v == "true", disabled: !writable,
                onchange: move |e| on_edit.call((key, if e.checked() { "true".to_owned() } else { "false".to_owned() })) }
        },
        (SettingType::Integer, Some(_)) => rsx! {
            input { id: "{id}", r#type: "number", min: "0", value: "{shown}", disabled: !writable,
                oninput: move |e| on_edit.call((key, e.value())) }
        },
        (SettingType::Severity, Some(_)) => rsx! {
            select { id: "{id}", value: "{shown}", disabled: !writable,
                onchange: move |e| on_edit.call((key, e.value())),
                for severity in ["critical", "high", "medium", "low"] {
                    option { value: "{severity}", selected: shown == severity,
                        {super::words::severity(l, Some(severity))} }
                }
            }
        },
        (SettingType::Text, Some(_)) => rsx! {
            input { id: "{id}", value: "{shown}", disabled: !writable,
                oninput: move |e| on_edit.call((key, e.value())) }
        },
    };
    rsx! {
        div { class: "setting",
            label { r#for: "{id}", {setting_words::label(l, view.key)} }
            {control}
            small { {setting_words::help(l, view.key)} }
            if !view.configured {
                small { class: "hint", {Words::SettingsDefaultNeverSet.get(l)} }
            }
            if said_above {
            } else if view.governor_only && !writable {
                small { class: "hint", {Words::SettingsGovernorOnly.get(l)} }
            } else if view.administrator_only && !writable {
                small { class: "hint", {Words::SettingsAdministratorOnly.get(l)} }
            }
        }
    }
}

/// The changes a save sends: every key whose draft differs from what was read.
#[must_use]
pub fn changes(read: &[SettingView], draft: &Draft) -> serde_json::Map<String, serde_json::Value> {
    read.iter()
        .filter_map(|view| {
            let edited = draft.get(&view.key)?;
            (Some(edited) != view.value.as_ref())
                .then(|| (view.key.key().to_owned(), edited.clone().into()))
        })
        .collect()
}

const CREDENTIALS: [(Credential, Words); 4] = [
    (Credential::TicketToken, Words::SettingsTicketToken),
    (
        Credential::WebhookSigningSecret,
        Words::SettingsWebhookSecret,
    ),
    (Credential::OpenaiKey, Words::SettingsOpenaiKey),
    (
        Credential::TicketWebhookSecret,
        Words::SettingsTicketWebhookSecret,
    ),
];

/// What the tracker token's state says, in the reader's language.
#[must_use]
pub fn token_health(lang: Lang, state: &TicketTokenState) -> Vec<String> {
    let mut lines = Vec::new();
    if let (Some(status), Some(since)) = (state.refused_status, state.refused_since) {
        lines.push(fill(
            Words::SettingsTokenRefused.get(lang),
            &[
                ("status", &status.to_string()),
                ("date", &super::words::day(since)),
            ],
        ));
    }
    lines.push(state.expires_at.map_or_else(
        || Words::SettingsTokenExpiryUnknown.get(lang).to_owned(),
        |at| {
            fill(
                Words::SettingsTokenExpiresOn.get(lang),
                &[("date", &super::words::day(at))],
            )
        },
    ));
    if state.state == Some(vectispire_contracts::settings::TrackerState::Suspended) {
        lines.push(fill(
            Words::SettingsTrackerSuspended.get(lang),
            &[(
                "integration",
                state.integration.as_deref().unwrap_or_default(),
            )],
        ));
    }
    lines
}

/// What the endpoint's test answered, in the reader's language; the server's own sentence where it is the
/// guard's reason, which quotes what was refused.
#[must_use]
pub(super) fn endpoint_words(l: Lang, check: &vectispire_contracts::ai::EndpointCheck) -> String {
    use crate::i18n::owasp::Words as Owasp;
    match (check.reachable, check.model_installed) {
        (true, true) => fill(Owasp::TestReachable.get(l), &[("model", &check.model)]),
        (true, false) => fill(
            Owasp::TestMissingModel.get(l),
            &[
                ("model", &check.model),
                ("models", &check.models.join(", ")),
            ],
        ),
        (false, _) => format!("{} {}", Owasp::TestUnreachable.get(l), check.detail),
    }
}

#[component]
pub fn Settings() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let role = session().map(|s| s.role());
    let administers = role.is_some_and(Role::is_administrative);
    // A security lead changes the settings and tests the model endpoint; anyone else reads them.
    let tests_model = role.is_some_and(Role::can_write_governance);
    let mut catalogue = use_api(move |api, token| async move { api.settings(&token).await });
    let mut credentials = use_api(move |api, token| {
        async move {
            // A state that could not be read is a failure of the whole, never "not configured": that would
            // invite an administrator to type over a secret that is there.
            let mut states = BTreeMap::new();
            for (credential, _) in CREDENTIALS {
                let state = api.credential_state(&token, credential).await?;
                states.insert(credential, state.configured);
            }
            Ok::<_, ApiFailure>(states)
        }
    });
    let mut ticket = use_api(move |api, token| async move { api.ticket_token_state(&token).await });
    let mut draft = use_signal(Draft::new);
    let mut typed = use_signal(BTreeMap::<Credential, String>::new);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let refused = move |what: Words, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };

    // The draft starts from what the server answered, and is read again after a save.
    use_effect(move || {
        if let Some(read) = catalogue.loaded() {
            draft.set(
                read.settings
                    .iter()
                    .filter_map(|s| s.value.clone().map(|v| (s.key, v)))
                    .collect(),
            );
        }
    });

    let save = {
        let api = api.clone();
        move |_| {
            let Some(read) = catalogue.loaded() else {
                return;
            };
            let sent = changes(&read.settings, &draft());
            if sent.is_empty() {
                notice.set(Some(Words::SettingsNothingChanged.get(l).to_owned()));
                return;
            }
            let api = api.clone();
            spawn(async move {
                match api.save_settings(&token(), &sent).await {
                    Ok(_) => {
                        error.set(None);
                        notice.set(Some(Words::SettingsSaved.get(l).to_owned()));
                        catalogue.restart();
                    }
                    Err(failure) => {
                        notice.set(None);
                        error.set(Some(refused(Words::SettingsErrorSave, &failure)));
                    }
                }
            });
        }
    };

    let store_credential = {
        let api = api.clone();
        move |credential: Credential| {
            let api = api.clone();
            let value = typed().get(&credential).cloned().unwrap_or_default();
            spawn(async move {
                match api
                    .set_credential(&token(), credential, &value.into())
                    .await
                {
                    Ok(_) => {
                        typed.write().remove(&credential);
                        error.set(None);
                        notice.set(Some(Words::SettingsCredentialSaved.get(l).to_owned()));
                        credentials.restart();
                        ticket.restart();
                    }
                    Err(failure) => error.set(Some(refused(Words::SettingsErrorSave, &failure))),
                }
            });
        }
    };

    let test_model = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            spawn(async move {
                match api.test_model_endpoint(&token()).await {
                    Ok(check) => {
                        error.set(None);
                        notice.set(Some(endpoint_words(l, &check)));
                    }
                    Err(failure) => error.set(Some(refused(Words::SettingsTestFailed, &failure))),
                }
            });
        }
    };

    rsx! {
        section { class: "settings-page",
            div { class: "page-head",
                div {
                    h1 { {Words::SettingsTitle.get(l)} }
                    p { class: "subtitle", {Words::SettingsSubtitle.get(l)} }
                }
            }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "ok", role: "status", "{message}" } }
            div { class: "settings-layout",
            {Loaded::of(l, catalogue).pending(rsx! { div {} }).show(|read| rsx! {
                SettingsContents { lang: l, settings: read.settings.clone() }
            })}
            div { class: "settings-body",
            {Loaded::of(l, catalogue).worded(|failure| refused(Words::SettingsErrorLoad, failure)).show(|read| rsx! {
                    SettingsCatalogue { lang: l, settings: read.settings.clone(), draft: draft(), role,
                        on_edit: move |(key, value): (Setting, String)| { draft.write().insert(key, value); } }
                    // Only to whom the server lets save (`SecurityLead`): offered to an auditor, it answered 403.
                    if tests_model {
                        button { r#type: "button", onclick: save.clone(), {Words::SettingsSave.get(l)} }
                    }
                })}
            if tests_model {
                button { r#type: "button", onclick: test_model, {Words::SettingsTestModel.get(l)} }
            }
            h2 { id: "settings-credentials", {Words::SettingsCredentialsTitle.get(l)} }
            p { class: "hint", {Words::SettingsCredentialsHint.get(l)} }
            {Loaded::of(l, credentials).show(|states| rsx! {
            for (credential, title) in CREDENTIALS {
                div { key: "{credential}", class: "credential",
                    strong { {title.get(l)} }
                    " — "
                    {if states.get(&credential).copied().unwrap_or(false) { Words::SettingsConfigured.get(l) } else { Words::SettingsNotConfigured.get(l) }}
                    if credential == Credential::TicketToken {
                        {Loaded::of(l, ticket).pending(rsx! {}).show(|state| rsx! {
                            for line in token_health(l, state) { p { class: "hint", "{line}" } }
                        })}
                    }
                    if administers {
                        // Named by the credential it replaces: four password fields side by side, none
                        // otherwise labelled, all read as "password, edit text".
                        input { r#type: "password", autocomplete: "off", aria_label: title.get(l),
                            value: typed().get(&credential).cloned().unwrap_or_default(),
                            oninput: move |e| { typed.write().insert(credential, e.value()); } }
                        // Four "Save" side by side: each named by what it saves, its visible word first (WCAG 2.5.3).
                        button { r#type: "button", aria_label: format!("{} — {}", Words::SettingsSave.get(l), title.get(l)),
                            onclick: { let store = store_credential.clone(); move |_| store(credential) },
                            {Words::SettingsSave.get(l)} }
                    }
                }
            }
            })}
            }
            }
        }
    }
}
