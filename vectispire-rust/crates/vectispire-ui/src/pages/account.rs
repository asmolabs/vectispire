//! One's own account — the second factor. What the Angular account screen let one do: see whether it is
//! on, turn it on (a secret to add to an authenticator app, then the current password and the app's first
//! code, then the backup codes shown once), turn it off with a current code or a backup code.
//!
//! **The secret and the backup codes live in this component's memory only**, and are forgotten when it
//! closes: nothing of them reaches `localStorage`, and the backup codes are never asked for again.

use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::Lang;
use crate::i18n::access::AccessWords;
use crate::session::{Session, use_session};
use dioxus::prelude::*;
use vectispire_domain::mfa::MfaSetup;

/// Where the enrolment stands.
#[derive(Clone, PartialEq)]
pub enum Enrolment {
    /// Nothing asked yet.
    Idle,
    /// A secret handed out, waiting for the password and the first code.
    Scanning(MfaSetup),
    /// Turned on: the backup codes, shown this once.
    Codes(Vec<String>),
}

impl std::fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Idle => f.write_str("Idle"),
            Self::Scanning(_) => f.write_str("Scanning(<secret>)"),
            Self::Codes(codes) => write!(f, "Codes({})", codes.len()),
        }
    }
}

/// The secret in groups of four, as an app's manual entry reads it best.
#[must_use]
pub fn grouped(secret: &str) -> String {
    secret
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The second factor's section — a pure component: its state and its gestures are the page's.
#[component]
pub fn SecondFactorPanel(
    lang: Lang,
    enabled: bool,
    enrolment: Enrolment,
    error: Option<String>,
    on_start: EventHandler<()>,
    on_enable: EventHandler<(String, String)>,
    on_disable: EventHandler<String>,
    on_done: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut password = use_signal(String::new);
    let mut code = use_signal(String::new);
    let mut disabling = use_signal(String::new);
    rsx! {
        section { class: "second-factor",
            h2 { {AccessWords::MfaSection.get(l)} " — "
                strong { {if enabled { AccessWords::MfaOn.get(l) } else { AccessWords::MfaOff.get(l) }} } }
            p { class: "hint", {AccessWords::MfaHelp.get(l)} }
            if let Some(message) = error {
                p { class: "error", role: "alert", "{message}" }
            }
            match enrolment {
                Enrolment::Codes(codes) => rsx! {
                    div { class: "secret-once", role: "alert",
                        p { strong { {AccessWords::BackupWarning.get(l)} } }
                        ul { class: "backup-codes",
                            for c in codes.iter() { li { key: "{c}", code { "{c}" } } }
                        }
                        button { r#type: "button", onclick: move |_| on_done.call(()), {AccessWords::BackupDone.get(l)} }
                    }
                },
                Enrolment::Scanning(setup) => rsx! {
                    form { class: "panel",
                        onsubmit: move |e: FormEvent| {
                            e.prevent_default();
                            on_enable.call((password(), code()));
                            password.set(String::new());
                            code.set(String::new());
                        },
                        p { {AccessWords::MfaScan.get(l)} }
                        p { {AccessWords::MfaSecret.get(l)} ": " code { class: "secret", {grouped(&setup.secret)} } }
                        p { {AccessWords::MfaLink.get(l)} ": " code { class: "secret", "{setup.qr_code_uri}" } }
                        label { {AccessWords::MfaPassword.get(l)}
                            input { r#type: "password", autocomplete: "current-password", required: true,
                                value: "{password}", oninput: move |e| password.set(e.value()) } }
                        label { {AccessWords::MfaCode.get(l)}
                            input { autocomplete: "one-time-code", inputmode: "numeric", required: true, maxlength: "6",
                                value: "{code}", oninput: move |e| code.set(e.value()) } }
                        button { r#type: "submit", {AccessWords::MfaConfirm.get(l)} }
                    }
                },
                Enrolment::Idle if enabled => rsx! {
                    form { class: "panel",
                        onsubmit: move |e: FormEvent| {
                            e.prevent_default();
                            on_disable.call(disabling());
                            disabling.set(String::new());
                        },
                        p { class: "hint", {AccessWords::MfaDisableHelp.get(l)} }
                        label { {AccessWords::MfaCode.get(l)}
                            input { autocomplete: "one-time-code", required: true, maxlength: "16",
                                value: "{disabling}", oninput: move |e| disabling.set(e.value()) } }
                        button { r#type: "submit", class: "danger", {AccessWords::MfaDisable.get(l)} }
                    }
                },
                Enrolment::Idle => rsx! {
                    button { r#type: "button", onclick: move |_| on_start.call(()), {AccessWords::MfaEnable.get(l)} }
                },
            }
        }
    }
}

#[component]
pub fn MyAccount() -> Element {
    let l = use_lang()();
    let mut session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let mut enrolment = use_signal(|| Enrolment::Idle);
    let mut error = use_signal(|| None::<String>);
    let enabled = session().is_some_and(|s| s.user.mfa_enabled);
    let username = session().map(|s| s.user.username).unwrap_or_default();

    // The session's own copy of the account says whether the factor is on; kept in step with each gesture.
    let mut mark = move |on: bool| {
        if let Some(Session { token, mut user }) = session() {
            user.mfa_enabled = on;
            session.set(Some(Session { token, user }));
        }
    };

    let start = {
        let api = api.clone();
        move |()| {
            let api = api.clone();
            spawn(async move {
                match api.mfa_setup(&token()).await {
                    Ok(setup) => {
                        error.set(None);
                        enrolment.set(Enrolment::Scanning(setup));
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        AccessWords::MfaSetupFailed.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };
    let enable = {
        let api = api.clone();
        move |(password, code): (String, String)| {
            let Enrolment::Scanning(setup) = enrolment() else {
                return;
            };
            let api = api.clone();
            spawn(async move {
                match api
                    .mfa_enable(&token(), password, setup.secret.clone(), code)
                    .await
                {
                    Ok(enabled) => {
                        error.set(None);
                        mark(true);
                        enrolment.set(Enrolment::Codes(enabled.backup_codes));
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        AccessWords::MfaEnableFailed.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };
    let disable = move |code: String| {
        let api = api.clone();
        spawn(async move {
            match api.mfa_disable(&token(), code).await {
                Ok(_) => {
                    error.set(None);
                    mark(false);
                }
                Err(failure) if failure.status == 400 => {
                    error.set(Some(AccessWords::MfaDisableFailed.get(l).to_owned()));
                }
                Err(failure) => error.set(Some(failure_text(l, &failure))),
            }
        });
    };

    rsx! {
        section {
            h1 { {AccessWords::AccountTitle.get(l)} }
            p { class: "subtitle", {AccessWords::AccountSubtitle.get(l)} }
            p { strong { "{username}" } }
            SecondFactorPanel { lang: l, enabled, enrolment: enrolment(), error: error(),
                on_start: start, on_enable: enable, on_disable: disable,
                on_done: move |()| enrolment.set(Enrolment::Idle) }
        }
    }
}
