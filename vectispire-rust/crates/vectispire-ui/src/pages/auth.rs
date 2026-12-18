//! Sign-in — the password, its second step, and single sign-on — and the password change.

use super::failure_text;
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::shell::Words as ShellWords;
use crate::i18n::{KnownProblem, Lang, Text};
use crate::icons::BrandMark;
use crate::session::{Bearer, Session, SessionNotice, use_notice, use_session};
use dioxus::prelude::*;
use vectispire_contracts::api::SignInMethods;
use vectispire_contracts::oidc::Refusal;
use vectispire_contracts::return_path::{ReturnPath, form_encoded};
use vectispire_kernel::secret::Secret;

/// The second step of a sign-in: the challenge's token, held in memory only while the code is typed.
#[derive(Debug, Clone, PartialEq)]
struct Pending {
    challenge: Secret,
}

/// The page's address, as the browser has it: its path and its query. Empty outside a browser.
fn location() -> (String, String) {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .map(|w| w.location())
            .map(|l| {
                (
                    l.pathname().unwrap_or_default(),
                    l.search().unwrap_or_default(),
                )
            })
            .unwrap_or_default()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        (String::new(), String::new())
    }
}

/// The sign-in: the password, then — for an account with a second factor — the code, on the challenge
/// the password step answered. **No session exists until the code is verified**: the server opens none.
/// Beside it, or instead of it, the identity provider's button; and back from the provider, the hand-off
/// traded for the session.
#[component]
pub fn Login() -> Element {
    let mut session = use_session();
    let notice = use_notice();
    let l = use_lang()();
    let api = use_context::<Api>();
    let mut username = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut code = use_signal(String::new);
    let mut pending = use_signal(|| None::<Pending>);
    // The server answered `account-throttled`: the account's budget across clients is spent, and from a
    // place it does not know, only the password with the second factor goes through.
    let mut budget_spent = use_signal(|| false);
    let mut code_with_password = use_signal(String::new);
    // Where the person was going, and what the provider's redirect back says — read once.
    let arrival = use_hook(|| {
        let (path, query) = location();
        Arrival::read(&path, &query)
    });
    let outcome = arrival.outcome;
    let mut error = use_signal(move || arrival_words(outcome).map(|w| w.get(l).to_owned()));
    let mut busy = use_signal(move || outcome == Some(SignOnOutcome::Complete));
    // A hint, not content: unread, the methods are `None`, which offers the password form and no provider
    // button (`password_offered`). The server decides what it accepts — a password refused there is said as
    // its refusal — and a page that hid the form because one read failed would leave nobody a way in.
    let methods = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            async move { api.sign_in_methods().await.ok() }
        }
    });
    use_hook({
        let api = api.clone();
        move || {
            // The hand-off is in an `HttpOnly` cookie: the server trades it, once. The session it answers
            // opens the page the person was going to (`LoginLanding`).
            if outcome == Some(SignOnOutcome::Complete) {
                spawn(async move {
                    match api.complete_sign_on().await {
                        Ok(answer) => {
                            if let (Some(token), Some(user)) = (answer.token, answer.user) {
                                error.set(None);
                                session.set(Some(Session { token, user }));
                            }
                        }
                        Err(_) => error.set(Some(AccessWords::SsoIncomplete.get(l).to_owned())),
                    }
                    busy.set(false);
                });
            }
        }
    });

    let submit = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            busy.set(true);
            spawn(async move {
                let sent_code =
                    Some(code_with_password()).filter(|c| budget_spent() && !c.trim().is_empty());
                match api
                    .login(username(), password().into(), sent_code.map(Secret::from))
                    .await
                {
                    // The password is forgotten as soon as it has been answered, whatever the answer.
                    Ok(answer) => {
                        password.set(String::new());
                        code_with_password.set(String::new());
                        budget_spent.set(false);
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
                    Err(failure) => {
                        code_with_password.set(String::new());
                        budget_spent.set(failure.known() == Some(KnownProblem::AccountThrottled));
                        error.set(Some(failure_text(l, &failure)));
                    }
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
            match api.verify_mfa(challenge, code().into()).await {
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

    let offered = methods.read().clone().flatten();
    let start = provider_start(arrival.return_path.as_ref());
    rsx! {
        section { class: "sign-in",
            h1 { class: "sign-in-title",
                span { class: "brand-mark brand-mark-lg", aria_hidden: "true", BrandMark {} }
                span { "Vectispire" }
            }
            p { {Text::AuthLoginSubtitle.get(l)} }
            SessionNoticeLine { lang: l, notice: notice() }
            if !password_offered(offered.as_ref()) {
                p { class: "notice", {AccessWords::SsoOnly.get(l)} }
                if let Some(message) = error() {
                    p { class: "error", role: "alert", "{message}" }
                }
            } else {
            form { onsubmit: submit,
                label { r#for: "username", {Text::AuthUsernameLabel.get(l)} }
                input { id: "username", autocomplete: "username", required: true, value: "{username}",
                    oninput: move |e| username.set(e.value()) }
                label { r#for: "password", {Text::AuthPasswordLabel.get(l)} }
                input { id: "password", r#type: "password", autocomplete: "current-password", required: true, value: "{password}",
                    oninput: move |e| password.set(e.value()) }
                if budget_spent() {
                    label { r#for: "mfa-code-with-password", {AccessWords::MfaCodeLabel.get(l)} }
                    input { id: "mfa-code-with-password", autocomplete: "one-time-code", inputmode: "text",
                        maxlength: "16", value: "{code_with_password}",
                        oninput: move |e| code_with_password.set(e.value()) }
                }
                if let Some(message) = error() {
                    p { class: "error", role: "alert", "{message}" }
                }
                button { r#type: "submit", disabled: busy(), aria_busy: busy(), {Text::AuthSigninBtn.get(l)} }
            }
            }
            ProviderChoice { lang: l, methods: offered, start }
        }
    }
}

/// Why the sign-in is in the page's place: the session the server stopped accepting. A pure component.
#[component]
pub fn SessionNoticeLine(lang: Lang, notice: Option<SessionNotice>) -> Element {
    match notice {
        Some(SessionNotice::Expired) => rsx! {
            p { class: "notice", role: "status", {ShellWords::SessionExpired.get(lang)} }
        },
        Some(SessionNotice::SignInAgain) => rsx! {
            p { class: "notice", role: "status", {AccessWords::MfaSignInAgain.get(lang)} }
        },
        None => rsx! {},
    }
}

/// The provider's button — a real navigation to `/oauth2/authorization/oidc`, the browser handed to another
/// origin to come back with a code —, with "or" above it while the password is offered too. Nothing without a
/// provider. A pure component, rendered in the tests.
#[component]
pub fn ProviderChoice(lang: Lang, methods: Option<SignInMethods>, start: String) -> Element {
    let l = lang;
    let Some(methods) = methods.filter(|m| m.configured) else {
        return rsx! {};
    };
    let label = methods
        .label
        .clone()
        .filter(|label| !label.trim().is_empty())
        .unwrap_or_else(|| AccessWords::SsoButton.get(l).to_owned());
    rsx! {
        div { class: "sign-on",
            if methods.password {
                p { class: "divider", {AccessWords::SsoOr.get(l)} }
            }
            a { class: "button secondary", href: "{start}", "{label}" }
        }
    }
}

/// Whether the password form is shown: unless the deployment says it accepts none. Methods not known yet — the
/// request pending or failed — show it: the password is the way in while a provider is unreachable.
#[must_use]
pub fn password_offered(methods: Option<&SignInMethods>) -> bool {
    methods.is_none_or(|m| m.password)
}

/// What the provider's redirect back to `/login` says (`?sso=…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOnOutcome {
    /// Signed on: the hand-off waits in its cookie.
    Complete,
    /// Refused, with the code the server sent — `None` for one this screen does not know.
    Refused(Option<Refusal>),
    Failed,
}

/// The address the sign-in screen was opened at, read: the provider's outcome, and the page to go to after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrival {
    pub outcome: Option<SignOnOutcome>,
    /// The page the person was going to — the one asked for when the screen stands in for it, or the
    /// `returnUrl` the sign-in screen carries — held to [`ReturnPath`], as the server holds it.
    pub return_path: Option<ReturnPath>,
}

impl Arrival {
    /// From the page's path and its query (`?a=b&c=d`, the `?` optional).
    #[must_use]
    pub fn read(path: &str, query: &str) -> Self {
        let pairs = query_pairs(query);
        let get = |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let outcome = match get("sso") {
            Some("complete") => Some(SignOnOutcome::Complete),
            Some("refused") => Some(SignOnOutcome::Refused(
                get("reason").and_then(Refusal::from_wire),
            )),
            Some("failed") => Some(SignOnOutcome::Failed),
            _ => None,
        };
        let return_path = if path == "/login" {
            get("returnUrl").and_then(ReturnPath::parse)
        } else {
            // Signed out on a deep link: the screen stands in for the page, which is the one to come back to.
            ReturnPath::parse(&format!("{path}{query}"))
        };
        Self {
            outcome,
            return_path,
        }
    }
}

/// The provider's start, carrying the page to come back to — only one [`ReturnPath`] accepts: the server
/// holds it to the rule again, but the screen never hands on an address it would itself refuse to follow.
#[must_use]
pub fn provider_start(return_path: Option<&ReturnPath>) -> String {
    match return_path {
        Some(path) => format!(
            "/oauth2/authorization/oidc?returnUrl={}",
            form_encoded(path.as_str())
        ),
        None => "/oauth2/authorization/oidc".to_owned(),
    }
}

/// What the screen says on arriving back from the provider, before anything else happens.
#[must_use]
pub(super) const fn arrival_words(outcome: Option<SignOnOutcome>) -> Option<AccessWords> {
    match outcome {
        Some(SignOnOutcome::Complete) => Some(AccessWords::SsoCompleting),
        Some(SignOnOutcome::Refused(reason)) => Some(refusal_words(reason)),
        Some(SignOnOutcome::Failed) => Some(AccessWords::SsoFailed),
        None => None,
    }
}

/// The screen's own words for a refusal's code — never a sentence the address carried.
#[must_use]
pub const fn refusal_words(reason: Option<Refusal>) -> AccessWords {
    match reason {
        Some(Refusal::NoSubject) => AccessWords::SsoRefusedNoSubject,
        Some(Refusal::NoAccount) => AccessWords::SsoRefusedNoAccount,
        Some(Refusal::AlreadyLinked) => AccessWords::SsoRefusedAlreadyLinked,
        Some(Refusal::Privileged) => AccessWords::SsoRefusedPrivileged,
        Some(Refusal::NoUsername) => AccessWords::SsoRefusedNoUsername,
        Some(Refusal::UnverifiedEmail) => AccessWords::SsoRefusedUnverifiedEmail,
        Some(Refusal::Deactivated) => AccessWords::SsoRefusedDeactivated,
        Some(Refusal::NoIdentity) => AccessWords::SsoRefusedNoIdentity,
        Some(Refusal::MfaRequired) => AccessWords::SsoRefusedMfaRequired,
        Some(Refusal::LocalMfa) => AccessWords::SsoRefusedLocalMfa,
        Some(Refusal::NoVerifiedEmail) => AccessWords::SsoRefusedNoVerifiedEmail,
        None => AccessWords::SsoRefused,
    }
}

/// A query's pairs, each percent-decoded once (`+` a space), as a form-encoded query reads.
fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .trim_start_matches('?')
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((decoded(key)?, decoded(value)?))
        })
        .collect()
}

fn decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = text.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            other => out.push(other),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// `/login` once signed in — after a password, or after single sign-on's exchange: on to the page the person
/// was going to, the dashboard when none.
#[component]
pub fn LoginLanding() -> Element {
    let navigator = use_navigator();
    use_effect(move || {
        let (path, query) = location();
        let target = Arrival::read(&path, &query)
            .return_path
            .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
        navigator.replace(target);
    });
    rsx! {}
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
                // The field takes the focus as the step appears: the button the reader pressed is gone with the
                // password form, and the focus would otherwise fall to `<body>`, the next Tab from the top.
                input { id: "mfa-code", autocomplete: "one-time-code", inputmode: "text", required: true,
                    maxlength: "16", value: "{code}", oninput: move |e| on_code.call(e.value()),
                    onmounted: move |mounted: Event<MountedData>| async move {
                        // Best effort: a renderer without focus (the tests' SSR) leaves it where it was.
                        let _ = mounted.set_focus(true).await;
                    } }
                if let Some(message) = error {
                    p { class: "error", role: "alert", "{message}" }
                }
                button { r#type: "submit", disabled: busy, aria_busy: busy, {AccessWords::MfaVerifyBtn.get(l)} }
                button { r#type: "button", onclick: move |_| on_back.call(()), {AccessWords::MfaBackBtn.get(l)} }
            }
        }
    }
}

/// The head of a step owed before any screen — the forced password change, an administrator's enrolment: the
/// brand, as on the sign-in it follows, and whose account it is, so a reader on the wrong one sees it.
#[component]
pub(crate) fn OwedStepHead(lang: Lang, title: String) -> Element {
    let session = use_session();
    let name = session().map(|s| s.user.username).unwrap_or_default();
    rsx! {
        p { class: "sign-in-title owed-brand",
            span { class: "brand-mark", aria_hidden: "true", BrandMark {} }
            span { "Vectispire" }
        }
        h1 { "{title}" }
        p { class: "owed-who", {crate::i18n::fill(Text::AuthSignedInAs.get(lang), &[("name", &name)])} }
    }
}

/// The way out of an owed step: without it, a reader signed in on the wrong account could only close the tab.
#[component]
pub(crate) fn OwedStepSignOut(lang: Lang) -> Element {
    let mut session = use_session();
    let api = use_context::<Api>();
    rsx! {
        p { class: "owed-exit",
            button { r#type: "button", class: "link",
                onclick: move |_| {
                    let api = api.clone();
                    let token = Bearer::of(&session.peek());
                    spawn(async move {
                        // Signed out locally whatever the server answers: the token is forgotten either way.
                        let _ = api.logout(&token).await;
                        session.set(None);
                    });
                },
                {Text::TopbarSignOut.get(lang)}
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
                .change_password(
                    &Bearer::Session(signed_in.token.clone()),
                    current().into(),
                    next().into(),
                )
                .await
            {
                Ok(_) => {
                    // An administrator's enrolment comes next, if it is owed: `second_factor_required` stays.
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
            OwedStepHead { lang: l, title: Text::AuthChangePwTitle.get(l).to_owned() }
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
            OwedStepSignOut { lang: l }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The challenge held while the code is typed — private, so checked here rather than in
    /// `tests/secrets_redacted.rs`.
    #[test]
    fn the_pending_challenge_is_never_printed() {
        let challenge = "challenge-hunter2-correct-horse";
        vectispire_kernel::secret::assert_redacted(
            &Pending {
                challenge: Secret::new(challenge),
            },
            challenge,
        );
    }
}
