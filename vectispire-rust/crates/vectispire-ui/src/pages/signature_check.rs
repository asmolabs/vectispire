//! The compliance screen's signature check (Angular's Cosign / Sigstore dialog): a signed document, its
//! signature, and optionally a public key, checked by the server — `POST /api/v1/crypto/verify` — with the
//! equivalent `cosign` command for a reader who wants to check it without Vectispire.
//!
//! **Three verdicts, never two.** A signature valid under the platform's own key is the proof; one valid under a
//! key the reader pasted proves only that the document matches *that* key, and showing it in the same green is
//! the confusion Angular's screen once invited. The answer's `vectispire_key` tells them apart.

use super::{Dialog, Loaded, failure_text, use_api};
use crate::api::{Api, VerifyBody};
use crate::i18n::Lang;
use crate::i18n::evidence::Words;
use crate::i18n::fill;
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::signing::VerifyResponse;

/// What a verification answered, in the three cases a reader must tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Valid under one of the platform's keys.
    Authentic,
    /// Valid under the key the reader supplied — not the platform's.
    Foreign,
    Invalid,
}

impl Verdict {
    #[must_use]
    pub const fn of(answer: &VerifyResponse) -> Self {
        match (answer.valid, answer.vectispire_key) {
            (true, true) => Self::Authentic,
            (true, false) => Self::Foreign,
            (false, _) => Self::Invalid,
        }
    }
}

/// Where the check stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checking {
    Idle,
    Running,
    Answered(VerifyResponse),
    Failed(String),
}

/// The dialog: the three fields, the check, and the cosign command read as it opens.
#[component]
pub fn SignatureCheck(lang: Lang, on_close: EventHandler<()>) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut payload = use_signal(String::new);
    let mut signature = use_signal(String::new);
    let mut key = use_signal(String::new);
    let mut checking = use_signal(|| Checking::Idle);
    let mut unreadable = use_signal(|| None::<String>);
    let helper = use_api(move |api, token| async move { api.cosign_helper(&token).await });
    let check = move |event: FormEvent| {
        event.prevent_default();
        if checking() == Checking::Running {
            return;
        }
        let body = VerifyBody {
            payload: payload(),
            signature: signature().trim().to_owned(),
            public_key: Some(key().trim().to_owned()).filter(|k| !k.is_empty()),
        };
        checking.set(Checking::Running);
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api.verify_signature(&token, &body).await {
                Ok(answer) => checking.set(Checking::Answered(answer)),
                Err(failure) => checking.set(Checking::Failed(failure_text(l, &failure))),
            }
        });
    };
    // A file read into its field. One that is not text says so: an empty field after a pick reads as a file
    // with nothing in it.
    let read_into = move |mut field: Signal<String>| {
        move |event: FormEvent| {
            let picked = event.files().into_iter().next();
            spawn(async move {
                let Some(file) = picked else { return };
                match file.read_string().await {
                    Ok(text) => {
                        unreadable.set(None);
                        field.set(text);
                    }
                    Err(_) => unreadable.set(Some(fill(
                        Words::FileUnreadable.get(l),
                        &[("name", &file.name())],
                    ))),
                }
            });
        }
    };
    let ready = !payload().trim().is_empty() && !signature().trim().is_empty();
    let running = checking() == Checking::Running;
    rsx! {
        Dialog { label: Words::VerifierTitle.get(l).to_owned(), on_cancel: on_close,
            h2 { {Words::VerifierTitle.get(l)} }
            p { class: "muted", {Words::VerifyHelp.get(l)} }
            form { class: "signature-check", onsubmit: check,
                label { r#for: "verify-payload", {Words::Payload.get(l)} }
                textarea { id: "verify-payload", rows: "5", value: "{payload}",
                    oninput: move |e| payload.set(e.value()) }
                label { {Words::PayloadFile.get(l)} " "
                    input { r#type: "file", onchange: read_into(payload) } }
                label { r#for: "verify-signature", {Words::Signature.get(l)} }
                textarea { id: "verify-signature", rows: "3", value: "{signature}",
                    oninput: move |e| signature.set(e.value()) }
                label { {Words::SignatureFile.get(l)} " "
                    input { r#type: "file", onchange: read_into(signature) } }
                label { r#for: "verify-key", {Words::KeyField.get(l)} }
                textarea { id: "verify-key", rows: "3", value: "{key}",
                    placeholder: "-----BEGIN PUBLIC KEY----- …",
                    oninput: move |e| key.set(e.value()) }
                if let Some(message) = unreadable() { p { class: "error", role: "alert", "{message}" } }
                div { class: "actions",
                    // Busy said by `aria-disabled`, not `disabled`: a disabled button drops the focus to the page,
                    // outside the dialog, where Escape and Tab's containment no longer reach it.
                    button { r#type: "submit", disabled: !ready, aria_disabled: running,
                        {if running { Words::Verifying.get(l) } else { Words::VerifySubmit.get(l) }} }
                    button { r#type: "button", class: "link", onclick: move |_| on_close.call(()),
                        {crate::i18n::Text::CommonClose.get(l)} }
                }
            }
            div { aria_live: "polite",
                match checking() {
                    Checking::Idle | Checking::Running => rsx! {},
                    Checking::Answered(answer) => rsx! { VerificationAnswer { lang: l, answer } },
                    Checking::Failed(message) => rsx! {
                        p { class: "error", role: "alert", {Words::VerifyFailed.get(l)} " {message}" }
                    },
                }
            }
            // A failure is said, not hidden: the check works without the command, and the reader knows why it is
            // missing.
            {Loaded::of(l, helper).lead(Words::CosignFailed.get(l)).pending(rsx! {}).show(|found| {
                let command = found.commands.cosign_verify_manifest.clone();
                rsx! {
                    if !command.is_empty() {
                        p { class: "muted", {Words::CosignEquivalent.get(l)} }
                        // Focusable: a command wider than the dialog scrolls, and a keyboard reader has to
                        // reach it to scroll it (WCAG 2.1.1).
                        pre { tabindex: "0", aria_label: Words::CosignEquivalent.get(l), code { "{command}" } }
                    }
                }
            })}
        }
    }
}

/// The answer — a pure component: the verdict in words and its tone, then the algorithm and the key.
#[component]
pub fn VerificationAnswer(lang: Lang, answer: VerifyResponse) -> Element {
    let l = lang;
    let (class, words) = match Verdict::of(&answer) {
        Verdict::Authentic => ("ok", Words::Authentic),
        Verdict::Foreign => ("warning", Words::Foreign),
        Verdict::Invalid => ("error", Words::Invalid),
    };
    let key = answer
        .key_id
        .clone()
        .unwrap_or_else(|| Words::NoKey.get(l).to_owned());
    rsx! {
        p { class: "{class}", role: "status",
            strong { {words.get(l)} }
            br {}
            small { {fill(Words::VerifyMeta.get(l), &[("algorithm", &answer.algorithm), ("key", &key)])} }
            if !answer.message.is_empty() { br {} small { "{answer.message}" } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Verdict;
    use vectispire_contracts::signing::VerifyResponse;

    fn answer(valid: bool, vectispire_key: bool) -> VerifyResponse {
        VerifyResponse {
            valid,
            key_id: Some("k".to_owned()),
            vectispire_key,
            key_status: None,
            algorithm: "SHA256withECDSA".to_owned(),
            message: String::new(),
        }
    }

    /// Green only under the platform's own key; a valid signature under the reader's key is the amber case.
    #[test]
    fn a_valid_signature_is_authentic_only_under_the_platform_s_key() {
        assert_eq!(Verdict::of(&answer(true, true)), Verdict::Authentic);
        assert_eq!(Verdict::of(&answer(true, false)), Verdict::Foreign);
        assert_eq!(Verdict::of(&answer(false, true)), Verdict::Invalid);
        assert_eq!(Verdict::of(&answer(false, false)), Verdict::Invalid);
    }
}
