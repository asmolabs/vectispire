//! The clone credentials — administrators: the SSH deployment keys and the HTTPS tokens repositories
//! clone with. What the Angular SSH keys and HTTPS tokens screens let one do, on one page: list them with
//! whether the configured keys still open each, add one, and delete one nothing uses.
//!
//! **The secret is typed once.** It lives in the form's field until the form is sent, is emptied then
//! whatever the answer, and no answer carries it back: the list says a name, a host, a public key and an
//! encryption state. There is no "show" and no "edit" — a credential is replaced by adding the new one,
//! moving the repositories to it, and deleting the old, as on the server.

use super::admin::{Confirm, Dialog};
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::day;
use super::{Loaded, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use uuid::Uuid;
use vectispire_contracts::credentials::{
    GitTokenRequest, GitTokenSummary, SshKeyRequest, SshKeySummary,
};
use vectispire_kernel::encryption::EncryptionState;
use vectispire_kernel::secret::Secret;

/// Which credential a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    SshKey,
    HttpsToken,
}

/// An encryption state in words, with what to do about it.
#[must_use]
pub fn encryption_words(
    lang: Lang,
    kind: Credential,
    state: EncryptionState,
) -> (&'static str, &'static str) {
    let (label, hint) = match (state, kind) {
        (EncryptionState::Current, _) => (Text::SshKeysEncryptionCurrent, Text::SshKeysCurrentHint),
        (EncryptionState::PreviousKey, Credential::SshKey) => {
            (Text::SshKeysEncryptionRotate, Text::SshKeysPreviousKeyHint)
        }
        (EncryptionState::PreviousKey, Credential::HttpsToken) => (
            Text::SshKeysEncryptionRotate,
            Text::GitTokensPreviousKeyHint,
        ),
        (EncryptionState::Unreadable, Credential::SshKey) => (
            Text::SshKeysEncryptionUnreadable,
            Text::SshKeysUnreadableHint,
        ),
        (EncryptionState::Unreadable, Credential::HttpsToken) => (
            Text::SshKeysEncryptionUnreadable,
            Text::GitTokensUnreadableHint,
        ),
    };
    (label.get(lang), hint.get(lang))
}

/// A row's last cell: the deletion, offered only when nothing uses the credential — the server refuses
/// it otherwise (409), and saying so before the click is kinder than after.
#[component]
fn DeleteCell(lang: Lang, name: String, used_by: i64, on_delete: EventHandler<()>) -> Element {
    let l = lang;
    rsx! {
        td { class: "actions",
            if used_by == 0 {
                button { r#type: "button", class: "secondary danger-ink",
                    aria_label: fill(Text::SshKeysAriaDelete.get(l), &[("name", &name)]),
                    onclick: move |_| on_delete.call(()), {Text::CommonDelete.get(l)}
                }
            } else {
                // Shown and held back rather than missing: the reader sees why there is nothing to click.
                button { r#type: "button", class: "secondary", disabled: true,
                    title: fill(Text::CredentialsInUse.get(l), &[("count", &used_by.to_string())]),
                    {Text::CommonDelete.get(l)}
                }
                small { class: "muted in-use",
                    {if used_by == 1 { Text::CredentialsUsedByOne.get(l).to_owned() }
                     else { fill(Text::CredentialsUsedByMany.get(l), &[("count", &used_by.to_string())]) }} }
            }
        }
    }
}

#[component]
fn StateCell(lang: Lang, kind: Credential, state: EncryptionState) -> Element {
    let (label, hint) = encryption_words(lang, kind, state);
    let class = match state {
        EncryptionState::Current => "badge",
        EncryptionState::PreviousKey => "badge warning",
        EncryptionState::Unreadable => "badge danger",
    };
    // The badge alone: a hint of three lines here stretched the whole row; it is said under the row instead.
    rsx! { td { span { class, title: "{hint}", "{label}" } } }
}

/// What a secret not sealed with the current key asks of the reader, on a line of its own under its row.
#[component]
fn StateNote(lang: Lang, kind: Credential, state: EncryptionState, columns: u8) -> Element {
    let (_, hint) = encryption_words(lang, kind, state);
    rsx! {
        if state != EncryptionState::Current {
            tr { class: "row-note",
                td { colspan: "{columns}", small { "{hint}" } }
            }
        }
    }
}

/// The SSH keys' table — no private half anywhere, since none is ever received.
#[component]
pub fn SshKeyTable(lang: Lang, rows: Vec<SshKeySummary>, on_delete: EventHandler<Uuid>) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "key" => SortKey::text(row.public_key.as_deref().unwrap_or_default()),
        "added" => SortKey::instant(Some(row.created_at)),
        // Declared from sound to unreadable: descending puts the secrets to deal with first.
        "encryption" => SortKey::number(Some(row.encryption_state as i64)),
        "repositories" => SortKey::number(Some(row.used_by_repositories)),
        _ => SortKey::text(&row.name),
    });
    rsx! {
        if rows.is_empty() {
            p { {Text::SshKeysNoKeys.get(l)} }
        } else {
            div { class: "table-scroll card flush",
            table {
                thead { tr {
                    SortHeader { table, column: "name", label: Text::CommonName.get(l) }
                    SortHeader { table, column: "key", label: Text::SshKeysPublicKeyLabel.get(l) }
                    SortHeader { table, column: "added", label: Text::SshKeysAdded.get(l) }
                    SortHeader { table, column: "encryption", label: Text::SshKeysEncryption.get(l) }
                    SortHeader { table, column: "repositories", label: Text::SshKeysRepositories.get(l) }
                    th { {Text::CommonActions.get(l)} }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { class: "nowrap", strong { "{row.name}" } }
                            // A public key is some 100 characters: cut on one line, whole in its title.
                            td { class: "public-key", title: row.public_key.clone().unwrap_or_default(),
                                code { {row.public_key.clone().unwrap_or_else(|| "—".to_owned())} } }
                            td { class: "nowrap", {day(row.created_at)} }
                            StateCell { lang: l, kind: Credential::SshKey, state: row.encryption_state }
                            td { "{row.used_by_repositories}" }
                            {
                                let id = row.id;
                                rsx! { DeleteCell { lang: l, name: row.name.clone(), used_by: row.used_by_repositories,
                                    on_delete: move |()| on_delete.call(id) } }
                            }
                        }
                        StateNote { lang: l, kind: Credential::SshKey, state: row.encryption_state, columns: 6 }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
        }
    }
}

/// The HTTPS tokens' table — the host each is bound to, never the token.
#[component]
pub fn GitTokenTable(
    lang: Lang,
    rows: Vec<GitTokenSummary>,
    on_delete: EventHandler<Uuid>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "host" => SortKey::text(&row.host),
        "username" => SortKey::text(row.username.as_deref().unwrap_or_default()),
        "added" => SortKey::instant(Some(row.created_at)),
        "encryption" => SortKey::number(Some(row.encryption_state as i64)),
        "repositories" => SortKey::number(Some(row.used_by_repositories)),
        _ => SortKey::text(&row.name),
    });
    rsx! {
        if rows.is_empty() {
            p { {Text::GitTokensNone.get(l)} }
        } else {
            div { class: "table-scroll card flush",
            table {
                thead { tr {
                    SortHeader { table, column: "name", label: Text::CommonName.get(l) }
                    SortHeader { table, column: "host", label: Text::GitTokensHost.get(l) }
                    SortHeader { table, column: "username", label: Text::GitTokensUsername.get(l) }
                    SortHeader { table, column: "added", label: Text::SshKeysAdded.get(l) }
                    SortHeader { table, column: "encryption", label: Text::SshKeysEncryption.get(l) }
                    SortHeader { table, column: "repositories", label: Text::SshKeysRepositories.get(l) }
                    th { {Text::CommonActions.get(l)} }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { class: "nowrap", strong { "{row.name}" } }
                            td { code { "{row.host}" } }
                            td { {row.username.clone().unwrap_or_else(|| "—".to_owned())} }
                            td { class: "nowrap", {day(row.created_at)} }
                            StateCell { lang: l, kind: Credential::HttpsToken, state: row.encryption_state }
                            td { "{row.used_by_repositories}" }
                            {
                                let id = row.id;
                                rsx! { DeleteCell { lang: l, name: row.name.clone(), used_by: row.used_by_repositories,
                                    on_delete: move |()| on_delete.call(id) } }
                            }
                        }
                        StateNote { lang: l, kind: Credential::HttpsToken, state: row.encryption_state, columns: 7 }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
        }
    }
}

/// Adding a key: the private half typed once, emptied when the form is sent.
#[component]
pub fn AddSshKeyForm(lang: Lang, on_add: EventHandler<SshKeyRequest>) -> Element {
    let l = lang;
    let mut name = use_signal(String::new);
    let mut private_key = use_signal(String::new);
    let mut public_key = use_signal(String::new);
    let submit = move |event: FormEvent| {
        event.prevent_default();
        on_add.call(SshKeyRequest {
            name: Some(name()),
            private_key: Some(Secret::new(private_key())),
            public_key: Some(public_key()),
        });
        // Forgotten at once, whatever the server answers: a refused key is pasted again.
        private_key.set(String::new());
    };
    rsx! {
        form { class: "credential", onsubmit: submit,
            h2 { {Text::SshKeysModalTitle.get(l)} }
            p { small { {Text::SshKeysGenerationNotice.get(l)} } }
            label { {Text::CommonName.get(l)}
                input { value: "{name}", required: true, placeholder: Text::SshKeysNamePlaceholder.get(l),
                    oninput: move |e| name.set(e.value()) } }
            label { {Text::SshKeysPrivateKeyLabel.get(l)}
                textarea { value: "{private_key}", required: true, rows: "6", spellcheck: "false", autocomplete: "off",
                    placeholder: Text::SshKeysPrivateKeyPlaceholder.get(l),
                    oninput: move |e| private_key.set(e.value()) }
                small { {Text::SshKeysPrivateKeyHint.get(l)} } }
            label { {Text::SshKeysPublicKeyLabel.get(l)} " (" {Text::CommonOptional.get(l)} ")"
                input { value: "{public_key}", spellcheck: "false",
                    oninput: move |e| public_key.set(e.value()) }
                small { {Text::SshKeysPublicKeyHint.get(l)} } }
            button { r#type: "submit", {Text::SshKeysAddKeyBtn.get(l)} }
        }
    }
}

/// Adding a token: bound to one host, the token typed once in a masked field.
#[component]
pub fn AddGitTokenForm(lang: Lang, on_add: EventHandler<GitTokenRequest>) -> Element {
    let l = lang;
    let mut name = use_signal(String::new);
    let mut host = use_signal(String::new);
    let mut username = use_signal(String::new);
    let mut token = use_signal(String::new);
    let submit = move |event: FormEvent| {
        event.prevent_default();
        on_add.call(GitTokenRequest {
            name: Some(name()),
            host: Some(host()),
            username: Some(username()),
            token: Some(Secret::new(token())),
        });
        token.set(String::new());
    };
    rsx! {
        form { class: "credential", onsubmit: submit,
            h2 { {Text::GitTokensModalTitle.get(l)} }
            label { {Text::CommonName.get(l)}
                input { value: "{name}", required: true, placeholder: Text::GitTokensNamePlaceholder.get(l),
                    oninput: move |e| name.set(e.value()) } }
            label { {Text::GitTokensHost.get(l)}
                input { value: "{host}", required: true, placeholder: "gitlab.example.com",
                    oninput: move |e| host.set(e.value()) }
                small { {Text::GitTokensHostHint.get(l)} } }
            label { {Text::GitTokensUsername.get(l)} " (" {Text::CommonOptional.get(l)} ")"
                input { value: "{username}", autocomplete: "off", oninput: move |e| username.set(e.value()) }
                small { {Text::GitTokensUsernameHint.get(l)} } }
            label { {Text::GitTokensToken.get(l)}
                input { r#type: "password", value: "{token}", required: true, autocomplete: "new-password",
                    oninput: move |e| token.set(e.value()) }
                small { {Text::GitTokensTokenHint.get(l)} } }
            button { r#type: "submit", {Text::GitTokensAddBtn.get(l)} }
        }
    }
}

/// What a deletion awaits confirmation of.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Deleting {
    kind: Credential,
    id: Uuid,
    name: String,
}

#[component]
pub fn Credentials() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut keys = use_api(move |api, token| async move { api.ssh_keys(&token).await });
    let mut tokens = use_api(move |api, token| async move { api.git_tokens(&token).await });
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut deleting = use_signal(|| None::<Deleting>);
    let mut adding = use_signal(|| None::<Credential>);
    let mut refused = move |what: Text, failure: &ApiFailure| {
        notice.set(None);
        error.set(Some(format!(
            "{} {}",
            what.get(l),
            failure_text(l, failure)
        )));
    };
    let mut added = move |name: &str| {
        error.set(None);
        notice.set(Some(fill(Text::CredentialsAdded.get(l), &[("name", name)])));
    };

    let add_key = {
        let api = api.clone();
        move |request: SshKeyRequest| {
            let api = api.clone();
            spawn(async move {
                match api.add_ssh_key(&token(), &request).await {
                    Ok(key) => {
                        adding.set(None);
                        added(&key.name);
                        keys.restart();
                    }
                    Err(failure) => refused(Text::SshKeysErrorAdd, &failure),
                }
            });
        }
    };
    let add_token = {
        let api = api.clone();
        move |request: GitTokenRequest| {
            let api = api.clone();
            spawn(async move {
                match api.add_git_token(&token(), &request).await {
                    Ok(added_token) => {
                        adding.set(None);
                        added(&added_token.name);
                        tokens.restart();
                    }
                    Err(failure) => refused(Text::GitTokensErrorAdd, &failure),
                }
            });
        }
    };
    let delete = {
        let api = api.clone();
        move |target: Deleting| {
            deleting.set(None);
            let api = api.clone();
            spawn(async move {
                let outcome = match target.kind {
                    Credential::SshKey => api.delete_ssh_key(&token(), target.id).await,
                    Credential::HttpsToken => api.delete_git_token(&token(), target.id).await,
                };
                match (outcome, target.kind) {
                    (Ok(()), Credential::SshKey) => keys.restart(),
                    (Ok(()), Credential::HttpsToken) => tokens.restart(),
                    (Err(failure), Credential::SshKey) => {
                        refused(Text::SshKeysErrorDelete, &failure)
                    }
                    (Err(failure), Credential::HttpsToken) => {
                        refused(Text::GitTokensErrorDelete, &failure);
                    }
                }
            });
        }
    };
    let key_rows = keys
        .read()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .cloned()
        .unwrap_or_default();
    let token_rows = tokens
        .read()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .cloned()
        .unwrap_or_default();

    rsx! {
        section {
            h1 { {Text::MenuCredentials.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "notice", role: "status", "{message}" } }
            if let Some(target) = deleting() {
                {
                    let (question, consequence) = match target.kind {
                        Credential::SshKey => (Text::SshKeysDeleteQuestion, Text::SshKeysDeleteConsequence),
                        Credential::HttpsToken => (Text::GitTokensDeleteQuestion, Text::GitTokensDeleteConsequence),
                    };
                    rsx! {
                        Confirm { lang: l,
                            question: fill(question.get(l), &[("name", &target.name)]),
                            consequence: consequence.get(l).to_owned(),
                            action: Text::CommonDelete.get(l).to_owned(),
                            on_confirm: { let mut delete = delete.clone(); let target = target.clone(); move |()| delete(target.clone()) },
                            on_cancel: move |()| deleting.set(None),
                        }
                    }
                }
            }
            // Each kind under its own head with its own "add": the two forms always open under the tables made
            // the page a long scroll of empty fields.
            section { class: "credential-kind",
                div { class: "section-head",
                    div { h2 { {Text::SshKeysTitle.get(l)} } p { class: "muted", {Text::SshKeysSubtitle.get(l)} } }
                    button { r#type: "button", onclick: move |_| adding.set(Some(Credential::SshKey)), {Text::SshKeysModalTitle.get(l)} }
                }
                {Loaded::of(l, keys).lead(Text::SshKeysErrorLoad.get(l)).show(|rows| rsx! {
                        SshKeyTable { lang: l, rows: rows.clone(), on_delete: {
                            let rows = key_rows.clone();
                            move |id: Uuid| deleting.set(rows.iter().find(|k| k.id == id).map(|k| Deleting { kind: Credential::SshKey, id, name: k.name.clone() }))
                        } }
                    })}
            }
            section { class: "credential-kind",
                div { class: "section-head",
                    div { h2 { {Text::GitTokensTitle.get(l)} } p { class: "muted", {Text::GitTokensSubtitle.get(l)} } }
                    button { r#type: "button", onclick: move |_| adding.set(Some(Credential::HttpsToken)), {Text::GitTokensModalTitle.get(l)} }
                }
                {Loaded::of(l, tokens).lead(Text::GitTokensErrorLoad.get(l)).show(|rows| rsx! {
                        GitTokenTable { lang: l, rows: rows.clone(), on_delete: {
                            let rows = token_rows.clone();
                            move |id: Uuid| deleting.set(rows.iter().find(|t| t.id == id).map(|t| Deleting { kind: Credential::HttpsToken, id, name: t.name.clone() }))
                        } }
                    })}
            }
            match adding() {
                Some(Credential::SshKey) => rsx! {
                    Dialog { label: Text::SshKeysModalTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| adding.set(None),
                        // Shown here too: the page's own line sits behind the dialog.
                        if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
                        AddSshKeyForm { lang: l, on_add: add_key }
                        button { r#type: "button", class: "secondary", onclick: move |_| adding.set(None), {Text::CommonCancel.get(l)} }
                    }
                },
                Some(Credential::HttpsToken) => rsx! {
                    Dialog { label: Text::GitTokensModalTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| adding.set(None),
                        if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
                        AddGitTokenForm { lang: l, on_add: add_token }
                        button { r#type: "button", class: "secondary", onclick: move |_| adding.set(None), {Text::CommonCancel.get(l)} }
                    }
                },
                None => rsx! {},
            }
        }
    }
}
