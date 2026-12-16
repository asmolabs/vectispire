//! One's own account — the second factor. What the Angular account screen let one do: see whether it is
//! on, turn it on (a secret to add to an authenticator app, then the current password and the app's first
//! code, then the backup codes shown once), turn it off with a current code or a backup code — never an
//! administrator's, which the server refuses too —, and, beyond it, replace it on proof of the current one (a
//! new secret, its first code, a current code or a backup code, the password; new backup codes shown once). And, before anything else, an administrator's enrolment
//! when the password opened a session without a second factor (ASVS V6.3.3): the same panel, alone.
//!
//! **The secret and the backup codes live in this component's memory only**, and are forgotten when it
//! closes: nothing of them reaches `localStorage`, and the backup codes are never asked for again.
//!
//! What is typed — the password, a code — is a `String` in a signal while it is being typed, as the input's
//! own value is in the DOM: `oninput` hands the page a fresh `String` per keystroke, from JavaScript's own
//! string, and neither copy can be wiped from wasm. It becomes a [`Secret`] when the form is sent, and every
//! type that carries it from there — [`ReplacementForm`], the gestures' payloads, the request bodies — is one
//! (`tests/secrets_redacted.rs`).

use super::failure_text;
use crate::api::Api;
use crate::app::Route;
use crate::app::use_lang;
use crate::i18n::Lang;
use crate::i18n::Text;
use crate::i18n::access::AccessWords;
use crate::session::{Bearer, Session, SessionNotice, use_notice, use_session};
use dioxus::prelude::*;
use vectispire_contracts::mfa::MfaSetup;
use vectispire_kernel::secret::Secret;

/// Where the enrolment stands.
#[derive(Debug, Clone, PartialEq)]
pub enum Enrolment {
    /// Nothing asked yet.
    Idle,
    /// A secret handed out, waiting for the password and the first code.
    Scanning(MfaSetup),
    /// Turned on: the backup codes, shown this once.
    Codes(Vec<Secret>),
    /// A new secret handed out to replace the current factor, waiting for its code, a current one and the
    /// password. The current factor works until then.
    Replacing(MfaSetup),
    /// Replaced: the new backup codes, shown this once — the old ones are void, the other sessions ended.
    Replaced(Vec<Secret>),
}

/// What a replacement's form sends: the password, the new secret's code, and a current code or a backup code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacementForm {
    pub password: Secret,
    pub code: Secret,
    pub current_code: Secret,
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
    /// The password and the first code.
    on_enable: EventHandler<(Secret, Secret)>,
    /// A current code or a backup code.
    on_disable: EventHandler<Secret>,
    on_done: EventHandler<()>,
    /// Whether its holder may turn it off: never an administrator.
    #[props(default = true)]
    removable: bool,
    /// A new secret asked for, to replace the factor.
    #[props(default)]
    on_replace_start: EventHandler<()>,
    #[props(default)] on_replace: EventHandler<ReplacementForm>,
) -> Element {
    let l = lang;
    let mut password = use_signal(String::new);
    let mut code = use_signal(String::new);
    let mut current = use_signal(String::new);
    let mut disabling = use_signal(String::new);
    let codes_once = |codes: Vec<Secret>| {
        rsx! {
            div { class: "secret-once", role: "alert",
                p { strong { {AccessWords::BackupWarning.get(l)} } }
                ul { class: "backup-codes",
                    for (i, c) in codes.iter().enumerate() { li { key: "{i}", code { {c.expose().to_owned()} } } }
                }
                button { r#type: "button", onclick: move |_| on_done.call(()), {AccessWords::BackupDone.get(l)} }
            }
        }
    };
    let replace_offer = rsx! {
        div { class: "panel",
            p { class: "hint", {AccessWords::MfaReplaceHelp.get(l)} }
            button { r#type: "button", onclick: move |_| on_replace_start.call(()), {AccessWords::MfaReplace.get(l)} }
        }
    };
    rsx! {
        section { class: "second-factor",
            h2 { {AccessWords::MfaSection.get(l)} " — "
                strong { {if enabled { AccessWords::MfaOn.get(l) } else { AccessWords::MfaOff.get(l) }} } }
            p { class: "hint", {AccessWords::MfaHelp.get(l)} }
            if let Some(message) = error {
                p { class: "error", role: "alert", "{message}" }
            }
            match enrolment {
                Enrolment::Codes(codes) => codes_once(codes),
                Enrolment::Replaced(codes) => rsx! {
                    p { class: "notice", role: "status", {AccessWords::MfaReplaced.get(l)} }
                    {codes_once(codes)}
                },
                Enrolment::Replacing(setup) => rsx! {
                    form { class: "panel",
                        onsubmit: move |e: FormEvent| {
                            e.prevent_default();
                            on_replace.call(ReplacementForm {
                                password: Secret::new(password()),
                                code: Secret::new(code()),
                                current_code: Secret::new(current()),
                            });
                            password.set(String::new());
                            code.set(String::new());
                            current.set(String::new());
                        },
                        p { {AccessWords::MfaReplaceScan.get(l)} }
                        p { {AccessWords::MfaSecret.get(l)} ": " code { class: "secret", {grouped(setup.secret.expose())} } }
                        p { {AccessWords::MfaLink.get(l)} ": " code { class: "secret", {setup.qr_code_uri.expose().to_owned()} } }
                        label { {AccessWords::MfaNewCode.get(l)}
                            input { name: "new-code", autocomplete: "one-time-code", inputmode: "numeric", required: true, maxlength: "6",
                                value: "{code}", oninput: move |e| code.set(e.value()) } }
                        label { {AccessWords::MfaCurrentCode.get(l)}
                            input { name: "current-code", autocomplete: "one-time-code", required: true, maxlength: "16",
                                value: "{current}", oninput: move |e| current.set(e.value()) } }
                        label { {AccessWords::MfaPassword.get(l)}
                            input { r#type: "password", autocomplete: "current-password", required: true,
                                value: "{password}", oninput: move |e| password.set(e.value()) } }
                        button { r#type: "submit", {AccessWords::MfaReplaceConfirm.get(l)} }
                        button { r#type: "button", class: "secondary", onclick: move |_| on_done.call(()), {Text::CommonCancel.get(l)} }
                    }
                },
                Enrolment::Scanning(setup) => rsx! {
                    form { class: "panel",
                        onsubmit: move |e: FormEvent| {
                            e.prevent_default();
                            on_enable.call((Secret::new(password()), Secret::new(code())));
                            password.set(String::new());
                            code.set(String::new());
                        },
                        p { {AccessWords::MfaScan.get(l)} }
                        p { {AccessWords::MfaSecret.get(l)} ": " code { class: "secret", {grouped(setup.secret.expose())} } }
                        p { {AccessWords::MfaLink.get(l)} ": " code { class: "secret", {setup.qr_code_uri.expose().to_owned()} } }
                        label { {AccessWords::MfaPassword.get(l)}
                            input { r#type: "password", autocomplete: "current-password", required: true,
                                value: "{password}", oninput: move |e| password.set(e.value()) } }
                        label { {AccessWords::MfaCode.get(l)}
                            input { autocomplete: "one-time-code", inputmode: "numeric", required: true, maxlength: "6",
                                value: "{code}", oninput: move |e| code.set(e.value()) } }
                        button { r#type: "submit", {AccessWords::MfaConfirm.get(l)} }
                    }
                },
                Enrolment::Idle if enabled && !removable => rsx! {
                    {replace_offer}
                    p { class: "hint", {AccessWords::MfaKept.get(l)} }
                },
                Enrolment::Idle if enabled => rsx! {
                    {replace_offer}
                    form { class: "panel",
                        onsubmit: move |e: FormEvent| {
                            e.prevent_default();
                            on_disable.call(Secret::new(disabling()));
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

/// One's own second factor, with its gestures: on the account page, and alone for an administrator who owes
/// one. **An enrolment that ends the session** — the server says so (`signInAgain`) for an administrator's
/// restricted one — shows the backup codes, then signs out to the sign-in, which says why.
#[component]
fn OwnSecondFactor(lang: Lang) -> Element {
    let l = lang;
    let mut session = use_session();
    let mut notice = use_notice();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session.peek());
    let mut enrolment = use_signal(|| Enrolment::Idle);
    let mut error = use_signal(|| None::<String>);
    let mut ended = use_signal(|| false);
    let enabled = session().is_some_and(|s| s.user.mfa_enabled);
    let removable = !session().is_some_and(|s| s.owes_second_factor());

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
        move |(password, code): (Secret, Secret)| {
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
                        ended.set(enabled.sign_in_again);
                        // The session is over: the codes are shown, the shell keeps it until they are noted.
                        if !enabled.sign_in_again {
                            mark(true);
                        }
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
    let replace_start = {
        let api = api.clone();
        move |()| {
            let api = api.clone();
            spawn(async move {
                match api.mfa_setup(&token()).await {
                    Ok(setup) => {
                        error.set(None);
                        enrolment.set(Enrolment::Replacing(setup));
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
    // A refusal keeps the new secret on screen: a typo should not mean scanning another one.
    let replace = {
        let api = api.clone();
        move |form: ReplacementForm| {
            let Enrolment::Replacing(setup) = enrolment() else {
                return;
            };
            let api = api.clone();
            spawn(async move {
                match api
                    .mfa_replace(
                        &token(),
                        form.password,
                        setup.secret.clone(),
                        form.code,
                        form.current_code,
                    )
                    .await
                {
                    Ok(replaced) => {
                        error.set(None);
                        enrolment.set(Enrolment::Replaced(replaced.backup_codes));
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        AccessWords::MfaReplaceFailed.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };
    let disable = move |code: Secret| {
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
    let done = move |()| {
        error.set(None);
        enrolment.set(Enrolment::Idle);
        if ended() {
            // Signed out here: the server already ended the session.
            session.set(None);
            notice.set(Some(SessionNotice::SignInAgain));
        }
    };

    rsx! {
        SecondFactorPanel { lang: l, enabled, enrolment: enrolment(), error: error(),
            on_start: start, on_enable: enable, on_disable: disable, on_done: done, removable,
            on_replace_start: replace_start, on_replace: replace }
    }
}

/// An administrator signed in without a second factor: its enrolment and the sign-out, nothing else — the
/// server refuses every other route to this session anyway, and a menu of screens that all answer 403 is no
/// use to anyone.
#[component]
pub fn RequiredSecondFactor() -> Element {
    let l = use_lang()();
    let mut session = use_session();
    let api = use_context::<Api>();
    let sign_out = move |_| {
        let api = api.clone();
        let token = Bearer::of(&session.peek());
        spawn(async move {
            // Signed out locally whatever the server answers: the token is forgotten either way.
            let _ = api.logout(&token).await;
            session.set(None);
        });
    };
    rsx! {
        section { class: "second-factor-required",
            h1 { {AccessWords::MfaRequiredTitle.get(l)} }
            p { {AccessWords::MfaRequiredHelp.get(l)} }
            OwnSecondFactor { lang: l }
            button { r#type: "button", class: "secondary", onclick: sign_out, {Text::TopbarSignOut.get(l)} }
        }
    }
}

/// The password changed on one's own, in a dialog: the forced change at sign-in is `auth::ChangePassword`. The
/// server closes every other session; this one goes on.
#[component]
fn OwnPassword(lang: Lang) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut open = use_signal(|| false);
    let mut done = use_signal(|| false);
    let mut current = use_signal(String::new);
    let mut next = use_signal(String::new);
    let mut confirmation = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let mut close = move || {
        open.set(false);
        current.set(String::new());
        next.set(String::new());
        confirmation.set(String::new());
        error.set(None);
    };
    let submit = move |event: FormEvent| {
        event.prevent_default();
        if next() != confirmation() {
            error.set(Some(Text::AuthErrorConfirmationDiffers.get(l).to_owned()));
            return;
        }
        let Some(signed_in) = session() else { return };
        let api = api.clone();
        spawn(async move {
            match api
                .change_password(
                    &Bearer::Session(signed_in.token.clone()),
                    Secret::new(current()),
                    Secret::new(next()),
                )
                .await
            {
                Ok(_) => {
                    close();
                    done.set(true);
                }
                Err(failure) => error.set(Some(failure_text(l, &failure))),
            }
        });
    };
    rsx! {
        article { class: "card account-card",
            h2 { {AccessWords::AccountPassword.get(l)} }
            p { class: "hint", {Text::AuthOtherSessionsMsg.get(l)} }
            if done() {
                p { class: "notice", role: "status", {AccessWords::AccountPasswordChanged.get(l)} }
            }
            button { r#type: "button", class: "secondary", onclick: move |_| { done.set(false); open.set(true); },
                {AccessWords::AccountPasswordChange.get(l)} }
        }
        if open() {
            super::Dialog { label: AccessWords::AccountPassword.get(l).to_owned(), class: "form-dialog",
                on_cancel: move |()| close(),
                h2 { {AccessWords::AccountPassword.get(l)} }
                p { class: "hint", {Text::AuthOtherSessionsMsg.get(l)} }
                form { class: "stacked", onsubmit: submit,
                    label { r#for: "own-current", {Text::AuthCurrentPwLabel.get(l)} }
                    input { id: "own-current", r#type: "password", autocomplete: "current-password", required: true,
                        value: "{current}", oninput: move |e| current.set(e.value()) }
                    label { r#for: "own-next", {Text::AuthNextPwLabel.get(l)} }
                    input { id: "own-next", r#type: "password", autocomplete: "new-password", required: true, minlength: "12",
                        value: "{next}", oninput: move |e| next.set(e.value()) }
                    small { {Text::AuthMinLengthMsg.get(l)} }
                    label { r#for: "own-confirmation", {Text::AuthConfirmPwLabel.get(l)} }
                    input { id: "own-confirmation", r#type: "password", autocomplete: "new-password", required: true,
                        value: "{confirmation}", oninput: move |e| confirmation.set(e.value()) }
                    if let Some(message) = error() {
                        p { class: "error", role: "alert", "{message}" }
                    }
                    div { class: "actions",
                        button { r#type: "button", class: "secondary", onclick: move |_| close(), {Text::CommonCancel.get(l)} }
                        button { r#type: "submit", {Text::AuthChangePwBtn.get(l)} }
                    }
                }
            }
        }
    }
}

#[component]
pub fn MyAccount() -> Element {
    let l = use_lang()();
    let session = use_session();
    let user = session().map(|s| s.user);
    let open_sessions = super::use_api(|api, token| async move { api.my_sessions(&token).await });
    let count = super::LoadedValue::loaded(&open_sessions).map(|rows| rows.len());
    let Some(user) = user else {
        return rsx! {};
    };
    rsx! {
        section { class: "my-account",
            div { class: "page-head",
                div {
                    h1 { {AccessWords::AccountTitle.get(l)} " "
                        span { class: "tag", {super::admin::role_label(l, user.role)} } }
                    p { class: "subtitle", {AccessWords::AccountSubtitle.get(l)} }
                }
            }
            div { class: "account-grid",
                article { class: "card account-card",
                    h2 { {AccessWords::AccountIdentity.get(l)} }
                    dl { class: "facts",
                        dt { {AccessWords::AccountUsername.get(l)} }
                        dd { strong { "{user.username}" } }
                        if let Some(name) = user.display_name.as_ref().filter(|n| !n.is_empty()) {
                            dt { {AccessWords::AccountDisplayName.get(l)} }
                            dd { "{name}" }
                        }
                        dt { {AccessWords::AccountRole.get(l)} }
                        dd { {super::admin::role_label(l, user.role)} }
                    }
                }
                OwnPassword { lang: l }
                article { class: "card account-card",
                    h2 { {AccessWords::SessionsTitle.get(l)} " "
                        if let Some(count) = count {
                            span { class: "tag verdict-passing", {crate::i18n::fill(AccessWords::AccountSessionsOpen.get(l), &[("count", &count.to_string())])} }
                        }
                    }
                    p { class: "hint", {AccessWords::AccountSessionsHint.get(l)} }
                    Link { to: Route::MySessions {}, {AccessWords::AccountSessionsSee.get(l)} " \u{2192}" }
                }
            }
            OwnSecondFactor { lang: l }
        }
    }
}
