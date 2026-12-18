//! The settings: the catalogue by section, each value with its words in the reader's language, and the
//! four credentials written by routes of their own. **Who may change what is the domain's**
//! (`Setting::writable_by`), the same rule the server's save applies: a field the reader may not change
//! is shown and not offered. A save sends only what changed — a secret is never sent back.

use super::failure_text;
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::{Route, use_lang};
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
    /// The one section the page shows; every section when none is named.
    #[props(default)]
    only: Option<Section>,
) -> Element {
    let l = lang;
    let sections: Vec<Section> = Section::ALL
        .iter()
        .copied()
        .filter(|current| only.is_none_or(|shown| shown == *current))
        .collect();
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

/// What the page shows on the right: one section of the catalogue, or the credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pane {
    Section(Section),
    Credentials,
}

impl Pane {
    /// The pane an address names, by its wire word or `credentials`; none for anything else.
    fn named(word: &str) -> Option<Self> {
        if word == "credentials" {
            Some(Self::Credentials)
        } else {
            Section::from_wire(word).map(Self::Section)
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Section(section) => section.wire_name(),
            Self::Credentials => "credentials",
        }
    }
}

/// The settings' address after `?`: the pane shown, or nothing — the menu's link is `/settings`, not
/// `/settings?section=`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsQuery {
    pub section: Option<String>,
}

impl From<&str> for SettingsQuery {
    fn from(query: &str) -> Self {
        let section = query
            .trim_start_matches('?')
            .split('&')
            .find_map(|pair| pair.strip_prefix("section="))
            .filter(|word| !word.is_empty())
            .map(str::to_owned);
        Self { section }
    }
}

impl std::fmt::Display for SettingsQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.section {
            // Wire words and `credentials`: nothing to encode.
            Some(word) => write!(f, "section={word}"),
            None => Ok(()),
        }
    }
}

/// The sections that hold a setting this reader is shown, in the catalogue's order.
fn shown_sections(settings: &[SettingView]) -> Vec<Section> {
    Section::ALL
        .iter()
        .copied()
        .filter(|current| settings.iter().any(|s| s.section == *current))
        .collect()
}

/// The page's contents: one entry a section, with how many settings it holds, and the credentials. The
/// twelve sections one under the other made a page several screens long whose every rule read alike; one at
/// a time, the reader picks where to look.
#[component]
pub fn SettingsContents(
    lang: Lang,
    settings: Vec<SettingView>,
    selected: Pane,
    on_select: EventHandler<Pane>,
) -> Element {
    let l = lang;
    rsx! {
        nav { class: "settings-contents", aria_label: Words::SettingsContents.get(l),
            ul {
                for current in shown_sections(&settings) {
                    li { key: "{current}",
                        button { r#type: "button", class: "plain",
                            aria_current: if selected == Pane::Section(current) { "true" } else { "false" },
                            onclick: move |_| on_select.call(Pane::Section(current)),
                            span { {section(current).get(l)} }
                            small { "{settings.iter().filter(|s| s.section == current).count()}" }
                        }
                    }
                }
                li {
                    button { r#type: "button", class: "plain",
                        aria_current: if selected == Pane::Credentials { "true" } else { "false" },
                        onclick: move |_| on_select.call(Pane::Credentials),
                        span { {Words::SettingsCredentialsTitle.get(l)} }
                        small { "{CREDENTIALS.len()}" }
                    }
                }
            }
        }
    }
}

/// A help text's first sentence, and the rest if there is one: the first says what the setting does, the
/// rest — the reasoning, the edge cases — waits behind "Details".
fn split_help(help: &str) -> (&str, Option<&str>) {
    match help.find(". ") {
        Some(end) if end + 2 < help.len() => (&help[..=end], Some(help[end + 2..].trim())),
        _ => (help, None),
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
        // Read only, a value is said, not offered greyed out: a disabled checkbox told nobody whether the
        // rule was on.
        (SettingType::Boolean, Some(v)) if !writable => rsx! {
            span { id: "{id}", class: if v == "true" { "value-pill switch on" } else { "value-pill switch" },
                {if v == "true" { Words::SettingsTrue.get(l) } else { Words::SettingsFalse.get(l) }} }
        },
        (SettingType::Severity, Some(_)) if !writable => rsx! {
            span { id: "{id}", class: "tag severity-{shown}", {super::words::severity(l, Some(&shown))} }
        },
        // An empty value is a dash, not a blank where the eye looks for one.
        (_, Some(v)) if !writable && v.is_empty() => {
            rsx! { span { id: "{id}", class: "value-pill empty", "—" } }
        }
        // One of a few words, read only: the word, as the list would have said it.
        (_, Some(_)) if key.choices().is_some() && !writable => rsx! {
            span { id: "{id}", class: "value-pill", {setting_words::choice(l, key, &shown)} }
        },
        // Any other value, read only — in words where the setting has some (the visibility rule's "assigned"
        // read as a sentence, not as its wire value), as stored otherwise.
        (_, Some(_)) if !writable => {
            rsx! { span { id: "{id}", class: "value-pill", {setting_words::choice(l, key, &shown)} } }
        }
        // One of a few words: a list, so that nobody types a value the save refuses. A stored value the
        // catalogue no longer offers stays listed, as stored, rather than silently becoming the first.
        (_, Some(_)) if key.choices().is_some() => {
            let offered = key.choices().unwrap_or_default();
            let stranger = (!offered.contains(&shown.as_str())).then(|| shown.clone());
            rsx! {
                select { id: "{id}", value: "{shown}",
                    onchange: move |e| on_edit.call((key, e.value())),
                    for choice in offered.iter().copied() {
                        option { value: "{choice}", selected: shown == choice,
                            {setting_words::choice(l, key, choice)} }
                    }
                    if let Some(stored) = stranger {
                        option { value: "{stored}", selected: true, "{stored}" }
                    }
                }
            }
        }
        (SettingType::Boolean, Some(v)) => rsx! {
            input { id: "{id}", r#type: "checkbox", checked: v == "true",
                onchange: move |e| on_edit.call((key, if e.checked() { "true".to_owned() } else { "false".to_owned() })) }
        },
        (SettingType::Integer, Some(_)) => rsx! {
            input { id: "{id}", r#type: "number", min: "0", value: "{shown}",
                oninput: move |e| on_edit.call((key, e.value())) }
        },
        (SettingType::Severity, Some(_)) => rsx! {
            select { id: "{id}", value: "{shown}",
                onchange: move |e| on_edit.call((key, e.value())),
                for severity in ["critical", "high", "medium", "low"] {
                    option { value: "{severity}", selected: shown == severity,
                        {super::words::severity(l, Some(severity))} }
                }
            }
        },
        (SettingType::Text, Some(_)) => rsx! {
            input { id: "{id}", value: "{shown}",
                oninput: move |e| on_edit.call((key, e.value())) }
        },
    };
    let help = setting_words::help(l, view.key);
    let (first, rest) = split_help(help);
    rsx! {
        div { class: "setting",
            div { class: "setting-words",
                if writable {
                    label { r#for: "{id}", {setting_words::label(l, view.key)} }
                } else {
                    span { class: "setting-name", {setting_words::label(l, view.key)} }
                }
                p { class: "setting-help", "{first}" }
                if let Some(rest) = rest {
                    details { class: "setting-more",
                        summary { {Words::SettingsDetails.get(l)} }
                        p { "{rest}" }
                    }
                }
                if said_above {
                } else if view.governor_only && !writable {
                    small { class: "hint", {Words::SettingsGovernorOnly.get(l)} }
                } else if view.administrator_only && !writable {
                    small { class: "hint", {Words::SettingsAdministratorOnly.get(l)} }
                }
            }
            div { class: "setting-value",
                {control}
                if value.is_some() {
                    small { class: if view.configured { "setting-origin set" } else { "setting-origin" },
                        {if view.configured { Words::SettingsSet.get(l) } else { Words::SettingsByDefault.get(l) }} }
                }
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
pub fn Settings(
    /// The pane shown, in the address so that a section can be linked to; the first section when none.
    query: SettingsQuery,
) -> Element {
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
    let navigator = use_navigator();
    let named = query.section.as_deref().and_then(Pane::named);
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
            {Loaded::of(l, catalogue).pending(rsx! { div {} }).show(|read| {
                let first = shown_sections(&read.settings).first().copied().map_or(Pane::Credentials, Pane::Section);
                rsx! {
                    SettingsContents { lang: l, settings: read.settings.clone(),
                        selected: named.unwrap_or(first),
                        on_select: move |chosen: Pane| { navigator.push(Route::Settings { query: SettingsQuery { section: Some(chosen.word().to_owned()) } }); } }
                }
            })}
            div { class: "settings-body",
            {Loaded::of(l, catalogue).worded(|failure| refused(Words::SettingsErrorLoad, failure)).show(|read| {
                let first = shown_sections(&read.settings).first().copied().map_or(Pane::Credentials, Pane::Section);
                match named.unwrap_or(first) {
                    Pane::Credentials => rsx! {},
                    Pane::Section(current) => {
                    // A section whose rules this reader may only read offers no Save; the model's test belongs
                    // to the model's section — under Access it read as if access depended on a model.
                    let saves = tests_model && read.settings.iter().any(|v| v.section == current && role.is_some_and(|r| v.key.writable_by(r)));
                    let tries_model = tests_model && current == Section::ModelReview;
                    rsx! {
                        SettingsCatalogue { lang: l, settings: read.settings.clone(), draft: draft(), role,
                            only: Some(current),
                            on_edit: move |(key, value): (Setting, String)| { draft.write().insert(key, value); } }
                        // Only to whom the server lets save (`SecurityLead`): offered to an auditor, it answered 403.
                        // The draft is the page's: a change in one section is kept while another is shown.
                        if saves || tries_model {
                            div { class: "settings-actions",
                                if saves { button { r#type: "button", onclick: save.clone(), {Words::SettingsSave.get(l)} } }
                                if tries_model { button { r#type: "button", class: "secondary", onclick: test_model.clone(), {Words::SettingsTestModel.get(l)} } }
                            }
                        }
                    }},
                }
            })}
            if named == Some(Pane::Credentials) {
            section { class: "card setting-section", id: "settings-credentials",
            h2 { {Words::SettingsCredentialsTitle.get(l)} }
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
    }
}
