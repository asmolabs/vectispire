//! The SIEM export — Java's Integrations tab card, a screen of its own here. Read by the governance readers,
//! **changed and tested by a security lead alone** (`Role::can_write_governance`, the server's
//! `Caller<SecurityLead>` on `PUT /siem/config` and `POST /siem/test`).
//!
//! Its own screen rather than a section of the settings: the settings are a catalogue of values one
//! administrator changes, the export is a governance decision with its own readers, its own audit and its own
//! test — and the settings' screen is another lot's.
//!
//! The form never shows the stored authorization header, only that one is saved: the server answers whether,
//! never what. A blank header keeps the stored one — unless the endpoint moves, which the server refuses to keep
//! a credential across.

use super::failure_text;
use super::words::day;
use super::{Loaded, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::governance::Words as Gov;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::siem::{SiemConfigRequest, SiemConfigView, SiemTestRequest, TestResult};
use vectispire_kernel::secret::Secret;

/// `SiemConfig.ENDPOINT_MAX`: the server refuses a longer endpoint, in words.
pub const ENDPOINT_MAX: usize = 1024;

/// The protocols, in the server's spelling, with their words.
pub const PROTOCOLS: [(&str, Gov); 4] = [
    ("WEBHOOK", Gov::SiemProtocolWebhook),
    ("SYSLOG_UDP", Gov::SiemProtocolUdp),
    ("SYSLOG_TCP", Gov::SiemProtocolTcp),
    ("SYSLOG_TLS", Gov::SiemProtocolTls),
];

/// The minimum severities, in the server's spelling, with their words.
pub const SEVERITIES: [(&str, Gov); 4] = [
    ("CRITICAL", Gov::SiemSevCritical),
    ("HIGH", Gov::SiemSevHigh),
    ("MEDIUM", Gov::SiemSevMedium),
    ("LOW", Gov::SiemSevAll),
];

fn word_of(table: &[(&str, Gov)], wire: &str, lang: Lang) -> String {
    table
        .iter()
        .find(|(w, _)| *w == wire)
        .map_or_else(|| wire.to_owned(), |(_, word)| word.get(lang).to_owned())
}

/// The form's own shape.
#[derive(Clone, PartialEq, Eq)]
pub struct SiemDraft {
    pub enabled: bool,
    pub protocol: String,
    pub endpoint: String,
    /// Typed only to replace the stored one; blank keeps it.
    pub auth_header: String,
    pub min_severity: String,
    pub tls_ca_pem: String,
}

impl std::fmt::Debug for SiemDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SiemDraft")
            .field("enabled", &self.enabled)
            .field("protocol", &self.protocol)
            .field("endpoint", &self.endpoint)
            .field("auth_header", &"<redacted>")
            .field("min_severity", &self.min_severity)
            .field("tls_ca_pem", &self.tls_ca_pem)
            .finish()
    }
}

impl SiemDraft {
    /// The form as the stored configuration reads; the header is never shown, only typed again.
    #[must_use]
    pub fn of(view: &SiemConfigView) -> Self {
        Self {
            enabled: view.enabled,
            protocol: view.protocol.clone(),
            endpoint: view.endpoint.clone().unwrap_or_default(),
            auth_header: String::new(),
            min_severity: view.min_severity.clone(),
            tls_ca_pem: view.tls_ca_pem.clone().unwrap_or_default(),
        }
    }

    fn webhook(&self) -> bool {
        self.protocol == "WEBHOOK"
    }

    fn tls(&self) -> bool {
        self.protocol == "SYSLOG_TLS"
    }

    /// Sent with the webhook alone, and only when typed: the server refuses a header with a syslog protocol
    /// rather than keep a credential it could never use, and a blank one keeps the stored header.
    fn header(&self) -> Option<Secret> {
        let typed = self.auth_header.trim();
        (self.webhook() && !typed.is_empty()).then(|| Secret::new(typed))
    }

    /// The CA as the requests carry it: what the field holds for TLS — blank removes a pinned one — and nothing
    /// otherwise, since the server refuses a CA sent with another protocol.
    fn ca(&self) -> Option<String> {
        self.tls().then(|| self.tls_ca_pem.trim().to_owned())
    }

    fn endpoint_checked(&self, required: bool) -> Result<Option<String>, SiemDraftError> {
        let endpoint = self.endpoint.trim();
        if endpoint.encode_utf16().count() > ENDPOINT_MAX {
            return Err(SiemDraftError::EndpointTooLong);
        }
        if required && endpoint.is_empty() {
            return Err(SiemDraftError::EndpointRequired);
        }
        Ok(Some(endpoint.to_owned()))
    }

    /// The save's request.
    ///
    /// # Errors
    /// An enabled export without an endpoint — it would queue nothing and say so to nobody — or one too long.
    pub fn request(&self) -> Result<SiemConfigRequest, SiemDraftError> {
        let endpoint = self.endpoint_checked(false)?;
        if self.enabled && endpoint.as_deref().is_none_or(str::is_empty) {
            return Err(SiemDraftError::EnabledNeedsEndpoint);
        }
        Ok(SiemConfigRequest {
            enabled: self.enabled,
            protocol: Some(self.protocol.clone()),
            endpoint,
            auth_header: self.header(),
            min_severity: Some(self.min_severity.clone()),
            tls_ca_pem: self.ca(),
        })
    }

    /// The test's request: what is on screen, saved or not — the protocol and the CA included, so a working
    /// syslog collector is not reported unreachable for being tested over HTTP.
    ///
    /// # Errors
    /// No endpoint, or one too long.
    pub fn test_request(&self) -> Result<SiemTestRequest, SiemDraftError> {
        Ok(SiemTestRequest {
            protocol: Some(self.protocol.clone()),
            endpoint: self.endpoint_checked(true)?,
            auth_header: self.header(),
            tls_ca_pem: self.ca(),
        })
    }
}

/// Why the form did not send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiemDraftError {
    EndpointRequired,
    EnabledNeedsEndpoint,
    EndpointTooLong,
}

impl SiemDraftError {
    #[must_use]
    pub fn text(self, lang: Lang) -> String {
        match self {
            Self::EndpointRequired => Gov::SiemEndpointRequired.get(lang).to_owned(),
            Self::EnabledNeedsEndpoint => Gov::SiemEnabledNeedsEndpoint.get(lang).to_owned(),
            Self::EndpointTooLong => fill(
                Gov::SiemEndpointTooLong.get(lang),
                &[("max", &ENDPOINT_MAX.to_string())],
            ),
        }
    }
}

/// The export as it stands — a pure component, the readers' whole view.
#[component]
pub fn SiemState(lang: Lang, config: SiemConfigView) -> Element {
    let l = lang;
    let ca_unreadable = config
        .tls_ca_pem
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty())
        && config.tls_ca_subject.is_none();
    rsx! {
        div { class: "card",
            h2 { {Gov::SiemStateTitle.get(l)} " "
                span { class: if config.enabled { "tag verdict-passing" } else { "tag" },
                    {if config.enabled { Gov::SiemOn.get(l) } else { Gov::SiemOff.get(l) }} } }
            ul {
                li { strong { {Gov::SiemProtocol.get(l)} } " — " {word_of(&PROTOCOLS, &config.protocol, l)} }
                li { strong { {Gov::SiemCollector.get(l)} } " "
                    match config.endpoint.as_deref().filter(|e| !e.is_empty()) {
                        Some(endpoint) => rsx! { code { "{endpoint}" } },
                        None => rsx! { {Gov::SiemNoCollector.get(l)} },
                    } }
                li { strong { {Gov::SiemMinSeverity.get(l)} } " — " {word_of(&SEVERITIES, &config.min_severity, l)} }
                if config.protocol == "WEBHOOK" {
                    li { {if config.has_auth_header { Gov::SiemHeaderSaved.get(l) } else { Gov::SiemNoHeader.get(l) }} }
                }
                if let (Some(subject), Some(until)) = (&config.tls_ca_subject, config.tls_ca_not_after) {
                    li { {fill(Gov::SiemCaPinned.get(l), &[("subject", subject), ("date", &day(until))])} }
                }
                if ca_unreadable { li { class: "warning", {Gov::SiemCaUnreadable.get(l)} } }
                match config.updated_at {
                    Some(at) => rsx! { li { class: "muted", {fill(Gov::SiemSavedOn.get(l), &[("when", &at.display_seconds())])} } },
                    None => rsx! { li { class: "muted", {Gov::SiemNeverSaved.get(l)} } },
                }
            }
        }
    }
}

/// What a security lead's button asks of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum SiemGesture {
    Save(SiemConfigRequest),
    Test(SiemTestRequest),
}

/// The form — a pure component. `outcome` is the last test's; `error` the last refusal, the client's or the
/// server's.
#[component]
pub fn SiemForm(
    lang: Lang,
    config: SiemConfigView,
    busy: bool,
    error: Option<String>,
    outcome: Option<TestResult>,
    on_gesture: EventHandler<SiemGesture>,
) -> Element {
    let l = lang;
    let mut draft = use_signal(|| SiemDraft::of(&config));
    let mut refused = use_signal(|| None::<String>);
    let current = draft();
    let mut change = move |edit: &dyn Fn(&mut SiemDraft)| {
        let mut next = draft();
        edit(&mut next);
        draft.set(next);
        refused.set(None);
    };
    let save = move |event: FormEvent| {
        event.prevent_default();
        match draft().request() {
            Ok(request) => on_gesture.call(SiemGesture::Save(request)),
            Err(why) => refused.set(Some(why.text(l))),
        }
    };
    let test = move |_| match draft().test_request() {
        Ok(request) => on_gesture.call(SiemGesture::Test(request)),
        Err(why) => refused.set(Some(why.text(l))),
    };
    let placeholder = match current.protocol.as_str() {
        "SYSLOG_TLS" => "siem-collector.internal.corp:6514",
        "SYSLOG_UDP" | "SYSLOG_TCP" => "siem-collector.internal.corp:514",
        _ => "https://siem-collector.internal.corp/api/v1/cef-receiver",
    };
    let shown = refused().or(error);
    rsx! {
        form { class: "panel", onsubmit: save,
            label {
                input { r#type: "checkbox", checked: current.enabled,
                    onchange: move |e| change(&|d: &mut SiemDraft| d.enabled = e.checked()) }
                " " {Gov::SiemEnable.get(l)}
            }
            label { {Gov::SiemProtocol.get(l)}
                select { value: "{current.protocol}",
                    onchange: move |e| { let v = e.value(); change(&|d: &mut SiemDraft| d.protocol = v.clone()) },
                    for (wire, word) in PROTOCOLS {
                        option { key: "{wire}", value: wire, selected: current.protocol == wire, {word.get(l)} }
                    }
                }
            }
            label { {Gov::SiemMinSeverity.get(l)}
                select { value: "{current.min_severity}",
                    onchange: move |e| { let v = e.value(); change(&|d: &mut SiemDraft| d.min_severity = v.clone()) },
                    for (wire, word) in SEVERITIES {
                        option { key: "{wire}", value: wire, selected: current.min_severity == wire, {word.get(l)} }
                    }
                }
                small { {Gov::SiemMinSeverityHint.get(l)} }
            }
            label { {Gov::SiemEndpoint.get(l)}
                input { value: "{current.endpoint}", placeholder, autocomplete: "off", spellcheck: "false",
                    oninput: move |e| { let v = e.value(); change(&|d: &mut SiemDraft| d.endpoint = v.clone()) } }
                small { {if current.webhook() { Gov::SiemEndpointHintWebhook.get(l) } else { Gov::SiemEndpointHintSyslog.get(l) }} }
            }
            if current.webhook() {
                label { {Gov::SiemAuth.get(l)} " (" {crate::i18n::Text::CommonOptional.get(l)} ")"
                    input { r#type: "password", value: "{current.auth_header}", autocomplete: "off",
                        placeholder: Gov::SiemAuthPlaceholder.get(l),
                        oninput: move |e| { let v = e.value(); change(&|d: &mut SiemDraft| d.auth_header = v.clone()) } }
                    small { {Gov::SiemAuthHint.get(l)} }
                }
            }
            if current.tls() {
                label { {Gov::SiemCa.get(l)} " (" {crate::i18n::Text::CommonOptional.get(l)} ")"
                    textarea { rows: "6", spellcheck: "false", value: "{current.tls_ca_pem}",
                        oninput: move |e| { let v = e.value(); change(&|d: &mut SiemDraft| d.tls_ca_pem = v.clone()) } }
                    small { {Gov::SiemCaHint.get(l)} }
                }
            }
            if let Some(message) = shown { p { class: "error", role: "alert", "{message}" } }
            if let Some(result) = outcome {
                p { class: if result.success { "ok" } else { "error" }, role: "status",
                    {if result.success { Gov::SiemTestDelivered.get(l) } else { Gov::SiemTestNotDelivered.get(l) }} " {result.message}" }
            }
            div { class: "actions",
                button { r#type: "submit", disabled: busy, {Gov::SiemSave.get(l)} }
                button { r#type: "button", disabled: busy, onclick: test,
                    {if busy { Gov::SiemTesting.get(l) } else { Gov::SiemTest.get(l) }} }
            }
        }
    }
}

#[component]
pub fn Siem() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let writes = session().is_some_and(|s| s.can_write_governance());
    let mut config = use_api(move |api, token| async move { api.siem_config(&token).await });
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut outcome = use_signal(|| None::<TestResult>);
    // The form is mounted again on each save, from what the server stored: the CA as it was read, the header
    // field blank again.
    let mut generation = use_signal(|| 0_u32);
    let refused = move |what: Gov, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };
    let gesture = move |gesture: SiemGesture| {
        let api = api.clone();
        busy.set(true);
        notice.set(None);
        spawn(async move {
            match gesture {
                SiemGesture::Save(request) => {
                    match api.save_siem_config(&token(), &request).await {
                        Ok(_) => {
                            error.set(None);
                            notice.set(Some(Gov::SiemSaved.get(l).to_owned()));
                            generation += 1;
                            config.restart();
                        }
                        Err(failure) => error.set(Some(refused(Gov::SiemErrorSave, &failure))),
                    }
                }
                SiemGesture::Test(request) => match api.test_siem(&token(), &request).await {
                    Ok(result) => {
                        error.set(None);
                        outcome.set(Some(result));
                    }
                    Err(failure) => {
                        outcome.set(None);
                        error.set(Some(refused(Gov::SiemErrorTest, &failure)));
                    }
                },
            }
            busy.set(false);
        });
    };
    rsx! {
        section {
            h1 { {Gov::SiemTitle.get(l)} }
            crate::pages::Explained { lang: l, class: "subtitle", text: Gov::SiemSubtitle.get(l).to_owned() }
            if !writes { p { class: "hint", {Gov::SiemReadOnly.get(l)} } }
            if let Some(message) = notice() { p { class: "ok", role: "status", "{message}" } }
            {Loaded::of(l, config).lead(Gov::SiemErrorLoad.get(l)).show(|stored| rsx! {
                // What is in force beside what can change it: one under the other, the state scrolled away as
                // soon as the form was read.
                div { class: if writes { "siem-grid" } else { "" },
                    SiemState { lang: l, config: stored.clone() }
                    if writes {
                        SiemForm { key: "{generation}", lang: l, config: stored.clone(), busy: busy(), error: error(), outcome: outcome(),
                            on_gesture: gesture.clone() }
                    }
                }
            })}
        }
    }
}
