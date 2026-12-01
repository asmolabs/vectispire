//! Sign-in and the password change.

use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::Text;
use crate::session::{Session, use_session};
use dioxus::prelude::*;

#[component]
pub fn Login() -> Element {
    let mut session = use_session();
    let l = use_lang()();
    let api = use_context::<Api>();
    let mut username = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);

    let submit = move |event: FormEvent| {
        event.prevent_default();
        let api = api.clone();
        busy.set(true);
        spawn(async move {
            match api.login(username(), password()).await {
                Ok(answer) => match (answer.token, answer.user) {
                    (Some(token), Some(user)) => {
                        password.set(String::new());
                        session.set(Some(Session { token, user }));
                    }
                    // A second factor owed: not offered by this control plane yet, which refuses
                    // the sign-in itself — reaching here means a server this screen does not know.
                    _ => error.set(Some(Text::AuthErrorInvalidCredentials.get(l).to_owned())),
                },
                Err(failure) if failure.status == 401 => {
                    error.set(Some(Text::AuthErrorInvalidCredentials.get(l).to_owned()))
                }
                Err(failure) => error.set(Some(failure_text(l, &failure))),
            }
            busy.set(false);
        });
    };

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
