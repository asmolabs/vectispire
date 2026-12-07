//! Sign-in and the password change.

use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::{Lang, Text};
use crate::session::{Session, use_session};
use dioxus::prelude::*;

/// The second step of a sign-in: the challenge's token, held in memory only while the code is typed.
#[derive(Clone, PartialEq)]
struct Pending {
    challenge: String,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pending(<challenge>)")
    }
}

/// The sign-in: the password, then — for an account with a second factor — the code, on the challenge
/// the password step answered. **No session exists until the code is verified**: the server opens none.
#[component]
pub fn Login() -> Element {
    let mut session = use_session();
    let l = use_lang()();
    let api = use_context::<Api>();
    let mut username = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut code = use_signal(String::new);
    let mut pending = use_signal(|| None::<Pending>);
    let mut error = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);

    let submit = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            busy.set(true);
            spawn(async move {
                match api.login(username(), password()).await {
                    // The password is forgotten as soon as it has been answered, whatever the answer.
                    Ok(answer) => {
                        password.set(String::new());
                        match (answer.token, answer.user, answer.mfa_token) {
                            (Some(token), Some(user), _) => {
                                session.set(Some(Session { token, user }));
                            }
                            (_, _, Some(challenge)) if answer.mfa_required => {
                                error.set(None);
                                pending.set(Some(Pending { challenge }));
                            }
                            _ => {
                                error.set(Some(Text::AuthErrorInvalidCredentials.get(l).to_owned()))
                            }
                        }
                    }
                    Err(failure) if failure.status == 401 => {
                        error.set(Some(Text::AuthErrorInvalidCredentials.get(l).to_owned()));
                    }
                    Err(failure) => error.set(Some(failure_text(l, &failure))),
                }
                busy.set(false);
            });
        }
    };

    let verify = move |event: FormEvent| {
        event.prevent_default();
        let Some(Pending { challenge }) = pending() else {
            return;
        };
        let api = api.clone();
        busy.set(true);
        spawn(async move {
            match api.verify_mfa(challenge, code()).await {
                Ok(answer) => {
                    code.set(String::new());
                    if let (Some(token), Some(user)) = (answer.token, answer.user) {
                        pending.set(None);
                        session.set(Some(Session { token, user }));
                    }
                }
                Err(failure) => {
                    code.set(String::new());
                    match second_step_refusal(&failure.detail, failure.status) {
                        // The challenge is gone: back to the password.
                        SecondStep::Over => {
                            pending.set(None);
                            error.set(Some(AccessWords::MfaChallengeOver.get(l).to_owned()));
                        }
                        SecondStep::WrongCode => {
                            error.set(Some(AccessWords::MfaInvalid.get(l).to_owned()));
                        }
                        SecondStep::Other => error.set(Some(failure_text(l, &failure))),
                    }
                }
            }
            busy.set(false);
        });
    };

    if pending().is_some() {
        return rsx! {
            SecondStepForm { lang: l, code: code(), error: error(), busy: busy(),
                on_code: move |typed: String| code.set(typed),
                on_submit: verify,
                on_back: move |()| { pending.set(None); code.set(String::new()); error.set(None); } }
        };
    }

    rsx! {
        section { class: "sign-in",
            h1 { "Vectispire" }
            p { {Text::AuthLoginSubtitle.get(l)} }
            form { onsubmit: submit,
                label { r#for: "username", {Text::AuthUsernameLabel.get(l)} }
                input { id: "username", autocomplete: "username", required: true, value: "{username}",
                    oninput: move |e| username.set(e.value()) }
                label { r#for: "password", {Text::AuthPasswordLabel.get(l)} }
                input { id: "password", r#type: "password", autocomplete: "current-password", required: true, value: "{password}",
                    oninput: move |e| password.set(e.value()) }
                if let Some(message) = error() {
                    p { class: "error", role: "alert", "{message}" }
                }
                button { r#type: "submit", disabled: busy(), {Text::AuthSigninBtn.get(l)} }
            }
        }
    }
}

/// How the second step's refusal reads to the person typing: their code was wrong — try the next one —
/// or the challenge is over — sign in again. Told apart by the server's sentence, which Java fixed; a
/// throttle or an outage is shown as the problem it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondStep {
    WrongCode,
    Over,
    Other,
}

#[must_use]
pub fn second_step_refusal(detail: &str, status: u16) -> SecondStep {
    match (status, detail) {
        (401, "Invalid verification code.") => SecondStep::WrongCode,
        (401, _) => SecondStep::Over,
        _ => SecondStep::Other,
    }
}

/// The code's form — a pure component, rendered in the tests without a server.
#[component]
pub fn SecondStepForm(
    lang: Lang,
    code: String,
    error: Option<String>,
    busy: bool,
    on_code: EventHandler<String>,
    on_submit: EventHandler<FormEvent>,
    on_back: EventHandler<()>,
) -> Element {
    let l = lang;
    rsx! {
        section { class: "sign-in",
            h1 { {AccessWords::MfaTitle.get(l)} }
            p { {AccessWords::MfaDesc.get(l)} }
            form { onsubmit: move |e| on_submit.call(e),
                label { r#for: "mfa-code", {AccessWords::MfaCodeLabel.get(l)} }
                // A backup code is `xxxx-xxxx`: the field takes text, not only digits.
                input { id: "mfa-code", autocomplete: "one-time-code", inputmode: "text", required: true,
                    maxlength: "16", value: "{code}", oninput: move |e| on_code.call(e.value()) }
                if let Some(message) = error {
                    p { class: "error", role: "alert", "{message}" }
                }
                button { r#type: "submit", disabled: busy, {AccessWords::MfaVerifyBtn.get(l)} }
                button { r#type: "button", onclick: move |_| on_back.call(()), {AccessWords::MfaBackBtn.get(l)} }
            }
        }
    }
}

#[component]
pub fn ChangePassword() -> Element {
    let mut session = use_session();
    let l = use_lang()();
    let api = use_context::<Api>();
    let mut current = use_signal(String::new);
    let mut next = use_signal(String::new);
    let mut confirmation = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);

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
                .change_password(&signed_in.token, current(), next())
                .await
            {
                Ok(_) => {
                    let mut user = signed_in.user.clone();
                    user.must_change_password = false;
                    session.set(Some(Session {
                        token: signed_in.token.clone(),
                        user,
                    }));
                }
                Err(failure) => error.set(Some(failure_text(l, &failure))),
            }
        });
    };

    rsx! {
        section { class: "change-password",
            h1 { {Text::AuthChangePwTitle.get(l)} }
            p { {Text::AuthTemporaryPwMsg.get(l)} " " {Text::AuthOtherSessionsMsg.get(l)} }
            form { onsubmit: submit,
                label { r#for: "current", {Text::AuthCurrentPwLabel.get(l)} }
                input { id: "current", r#type: "password", autocomplete: "current-password", required: true,
                    oninput: move |e| current.set(e.value()) }
                label { r#for: "next", {Text::AuthNextPwLabel.get(l)} }
                input { id: "next", r#type: "password", autocomplete: "new-password", required: true, minlength: "12",
                    oninput: move |e| next.set(e.value()) }
                small { {Text::AuthMinLengthMsg.get(l)} }
                label { r#for: "confirmation", {Text::AuthConfirmPwLabel.get(l)} }
                input { id: "confirmation", r#type: "password", autocomplete: "new-password", required: true,
                    oninput: move |e| confirmation.set(e.value()) }
                if let Some(message) = error() {
                    p { class: "error", role: "alert", "{message}" }
                }
                button { r#type: "submit", {Text::AuthChangePwBtn.get(l)} }
            }
        }
    }
}
