//! The integration keys — administrators. What the Angular screen let one do: list the keys, issue one
//! with its scopes, a restriction to one target and a lifetime, and revoke one after a confirmation.
//!
//! **The secret is shown once.** The issuing answer is the only one that carries it; the page holds it
//! in one signal, behind a warning, until the reader closes it — then the signal is emptied and the
//! list is read again from the server, which never sends it. An agent's key is not this screen's: the
//! agent scope is not offered (the server refuses it too) — declaring the agent makes its key.

use super::admin::{Confirm, Dialog, SecretOnce};
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::day;
use super::{Loaded, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::api_key::ApiKeyScope;
use vectispire_contracts::api_key_admin::{ApiKeySummary, KeyRequest, KeyTargets};
use vectispire_contracts::target::TargetKind;
use vectispire_kernel::lenient::Lenient;
use vectispire_kernel::secret::Secret;

/// The scopes this screen issues: every one but the agent's.
fn issuable() -> impl Iterator<Item = ApiKeyScope> {
    ApiKeyScope::ALL
        .iter()
        .copied()
        .filter(|scope| *scope != ApiKeyScope::Agent)
}

/// The scopes a new key starts with — the server's own defaults when none is sent.
const DEFAULT_SCOPES: [ApiKeyScope; 3] =
    [ApiKeyScope::Read, ApiKeyScope::Scan, ApiKeyScope::Export];

pub(crate) const fn scope_label(lang: Lang, scope: ApiKeyScope) -> (&'static str, &'static str) {
    let (name, hint) = match scope {
        ApiKeyScope::Read => (Text::ApiKeysScopesListRead, Text::ApiKeysScopesListReadHint),
        ApiKeyScope::Scan => (Text::ApiKeysScopesListScan, Text::ApiKeysScopesListScanHint),
        ApiKeyScope::Export => (
            Text::ApiKeysScopesListExport,
            Text::ApiKeysScopesListExportHint,
        ),
        ApiKeyScope::SarifImport => (
            Text::ApiKeysScopesListSarifImport,
            Text::ApiKeysScopesListSarifImportHint,
        ),
        ApiKeyScope::ReportImport => (
            Text::ApiKeysScopesListReportImport,
            Text::ApiKeysScopesListReportImportHint,
        ),
        ApiKeyScope::Agent => (
            Text::ApiKeysScopesListAgent,
            Text::ApiKeysScopesListAgentHint,
        ),
    };
    (name.get(lang), hint.get(lang))
}

/// A stored scope in words; one this interface does not know is shown as stored.
fn stored_scope(lang: Lang, stored: &Lenient<ApiKeyScope>) -> String {
    stored.known().map_or_else(
        || stored.to_string(),
        |scope| scope_label(lang, scope).0.to_owned(),
    )
}

/// The keys' table — a pure component.
#[component]
pub fn ApiKeyTable(
    lang: Lang,
    rows: Vec<ApiKeySummary>,
    on_revoke: EventHandler<ApiKeySummary>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "prefix" => SortKey::text(row.prefix.as_deref().unwrap_or_default()),
        "target" => SortKey::text(row.target_label.as_deref().unwrap_or_default()),
        "owner" => SortKey::text(row.owner.as_deref().unwrap_or_default()),
        "used" => SortKey::instant(row.last_used_at),
        "expires" => SortKey::instant(row.expires_at),
        _ => SortKey::text(&row.name),
    });
    rsx! {
        if rows.is_empty() {
            p { {Text::ApiKeysNoKeys.get(l)} }
        } else {
            div { class: "table-scroll card flush",
            table { class: "api-keys",
                thead { tr {
                    SortHeader { table, column: "name", label: Text::ApiKeysName.get(l) }
                    SortHeader { table, column: "prefix", label: Text::ApiKeysPrefix.get(l) }
                    th { {Text::ApiKeysScopes.get(l)} }
                    SortHeader { table, column: "target", label: Text::ApiKeysTarget.get(l) }
                    SortHeader { table, column: "owner", label: Text::ApiKeysOwner.get(l) }
                    SortHeader { table, column: "used", label: Text::ApiKeysLastUsed.get(l) }
                    SortHeader { table, column: "expires", label: Text::ApiKeysExpiration.get(l) }
                    th { span { class: "visually-hidden", {Text::CommonActions.get(l)} } }
                } }
                tbody {
                    for key in rows {
                        {
                            let k = key.clone();
                            rsx! {
                                tr { key: "{key.id}", class: if key.expired { "expired" } else { "" },
                                    td { strong { "{key.name}" } }
                                    td { code { {key.prefix.clone().unwrap_or_else(|| "—".to_owned())} } }
                                    td { class: "scopes",
                                        for (at, scope) in key.scopes.iter().enumerate() {
                                            span { key: "{at}", class: "tag", {stored_scope(l, scope)} } " "
                                        }
                                    }
                                    td { match &key.target_label {
                                        Some(target) => rsx! { code { "{target}" } },
                                        None => rsx! { span { class: "muted", {Text::ApiKeysTargetAll.get(l)} } },
                                    } }
                                    td { match &key.owner {
                                        Some(owner) => rsx! { "{owner}" },
                                        None => rsx! { span { class: "tag severity-medium", {Text::ApiKeysNoOwner.get(l)} } },
                                    } }
                                    td { {key.last_used_at.map_or_else(|| Text::ApiKeysNever.get(l).to_owned(), day)} }
                                    td {
                                        {key.expires_at.map_or_else(|| Text::ApiKeysNever.get(l).to_owned(), day)}
                                        if key.expired { " " span { class: "tag severity-critical", {Text::ApiKeysExpiredBadge.get(l)} } }
                                    }
                                    // A word rather than ✕: revoking cuts a pipeline off, it is not closing a row.
                                    td { class: "actions",
                                        button { r#type: "button", class: "secondary danger-ink",
                                            aria_label: fill(Text::ApiKeysAriaRevoke.get(l), &[("name", &key.name)]),
                                            onclick: move |_| on_revoke.call(k.clone()),
                                            {AccessWords::ApiKeysRevoke.get(l)}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
        }
    }
}

/// A restriction as the select holds it: `repository:4`, `container:9`, or empty for none.
fn restriction(value: &str) -> (Option<String>, Option<i64>) {
    value
        .split_once(':')
        .and_then(|(kind, id)| {
            let kind = TargetKind::from_wire(kind)?;
            Some((Some(kind.wire_name().to_owned()), Some(id.parse().ok()?)))
        })
        .unwrap_or((None, None))
}

/// The issuing form — a pure component but for its own fields; the request is the caller's to send.
#[component]
pub fn IssueKeyForm(
    lang: Lang,
    targets: KeyTargets,
    on_issue: EventHandler<KeyRequest>,
) -> Element {
    let l = lang;
    let mut name = use_signal(String::new);
    let mut scopes = use_signal(|| DEFAULT_SCOPES.to_vec());
    let mut target = use_signal(String::new);
    let mut days = use_signal(String::new);
    let submit = move |event: FormEvent| {
        event.prevent_default();
        let (target_kind, target_id) = restriction(&target());
        // In declaration order, whatever order they were ticked in.
        let chosen: Vec<Option<String>> = issuable()
            .filter(|s| scopes().contains(s))
            .map(|s| Some(s.wire_name().to_owned()))
            .collect();
        on_issue.call(KeyRequest {
            name: Some(name()),
            scopes: Some(chosen),
            target_kind,
            target_id,
            expires_in_days: days().trim().parse().ok(),
        });
        name.set(String::new());
    };
    rsx! {
        form { onsubmit: submit,
            label { {Text::ApiKeysNameLabel.get(l)}
                input { value: "{name}", required: true, placeholder: Text::ApiKeysNamePlaceholder.get(l), oninput: move |e| name.set(e.value()) } }
            fieldset {
                legend { {Text::ApiKeysScopesLabel.get(l)} }
                for scope in issuable() {
                    {
                        let (label, hint) = scope_label(l, scope);
                        rsx! {
                            label { key: "{scope}",
                                input { r#type: "checkbox", checked: scopes().contains(&scope),
                                    onchange: move |_| {
                                        let mut next = scopes();
                                        if let Some(at) = next.iter().position(|s| *s == scope) { next.remove(at); } else { next.push(scope); }
                                        scopes.set(next);
                                    } }
                                strong { "{label}" }
                                br {}
                                small { "{hint}" }
                            }
                        }
                    }
                }
            }
            label { {Text::ApiKeysTargetLabel.get(l)}
                select { value: "{target}", onchange: move |e| target.set(e.value()),
                    option { value: "", {Text::ApiKeysTargetAll.get(l)} }
                    for option in targets.repositories.iter() {
                        option { value: "repository:{option.id}", {format!("{} — {}", Text::ApiKeysTargetRepositoryPrefix.get(l), option.label)} }
                    }
                    for option in targets.containers.iter() {
                        option { value: "container:{option.id}", {format!("{} — {}", Text::ApiKeysTargetContainerPrefix.get(l), option.label)} }
                    }
                } }
            label { {Text::ApiKeysExpiresLabel.get(l)} " (" {Text::CommonOptional.get(l)} ")"
                input { r#type: "number", min: "1", value: "{days}", oninput: move |e| days.set(e.value()) } }
            button { r#type: "submit", {Text::ApiKeysIssueBtn.get(l)} }
        }
    }
}

#[component]
pub fn ApiKeys() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut keys = use_api(move |api, token| async move { api.api_keys(&token).await });
    let targets = use_api(move |api, token| async move { api.key_targets(&token).await });
    let mut error = use_signal(|| None::<String>);
    // The secret, and nothing else holds it.
    let mut secret = use_signal(|| None::<Secret>);
    let mut revoking = use_signal(|| None::<ApiKeySummary>);
    let mut issuing = use_signal(|| false);
    let refused = move |what: Text, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };

    let issue = {
        let api = api.clone();
        move |request: KeyRequest| {
            let api = api.clone();
            spawn(async move {
                match api.issue_api_key(&token(), &request).await {
                    Ok(issued) => {
                        error.set(None);
                        issuing.set(false);
                        secret.set(Some(issued.secret));
                        keys.restart();
                    }
                    Err(failure) => error.set(Some(refused(Text::ApiKeysErrorIssue, &failure))),
                }
            });
        }
    };

    let confirm = {
        let api = api.clone();
        move |()| {
            let Some(key) = revoking() else { return };
            revoking.set(None);
            let api = api.clone();
            spawn(async move {
                match api.revoke_api_key(&token(), key.id).await {
                    Ok(()) => error.set(None),
                    Err(failure) => error.set(Some(refused(Text::ApiKeysErrorRevoke, &failure))),
                }
                keys.restart();
            });
        }
    };

    rsx! {
        section { class: "api-keys-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Text::ApiKeysTitle.get(l)} }
                    p { class: "subtitle", {Text::ApiKeysSubtitle.get(l)} }
                }
                div { class: "head-actions",
                    button { r#type: "button", onclick: move |_| issuing.set(true), {Text::ApiKeysModalTitle.get(l)} }
                }
            }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            if let Some(shown) = secret() {
                SecretOnce { lang: l, title: Text::ApiKeysTokenModalTitle.get(l).to_owned(),
                    warning: Text::ApiKeysTokenModalDesc.get(l).to_owned(), secret: shown,
                    on_dismiss: move |()| secret.set(None) }
            }
            if let Some(key) = revoking() {
                Confirm { lang: l, question: Text::ApiKeysDeleteConfirm.get(l).to_owned(),
                    consequence: key.name.clone(), action: Text::CommonConfirm.get(l).to_owned(),
                    on_confirm: confirm.clone(), on_cancel: move |()| revoking.set(None) }
            }
            {Loaded::of(l, keys).worded(|failure| refused(Text::ApiKeysErrorLoad, failure)).show(|rows| rsx! { ApiKeyTable { lang: l, rows: rows.clone(), on_revoke: move |key| revoking.set(Some(key)) } })}
            if issuing() {
            Dialog { label: Text::ApiKeysModalTitle.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| issuing.set(false),
            h2 { {Text::ApiKeysModalTitle.get(l)} }
            // Shown here too: the page's own line sits behind the dialog.
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            // Without the targets the form would offer no restriction, and a key meant for one repository would
            // be issued for every one: the failure is said, and asked again, rather than the form shown bare.
            {Loaded::of(l, targets).show(|options| rsx! { IssueKeyForm { lang: l, targets: options.clone(), on_issue: issue.clone() } })}
            button { r#type: "button", class: "secondary", onclick: move |_| issuing.set(false), {Text::CommonCancel.get(l)} }
            }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restriction_is_read_from_the_select_or_is_none() {
        assert_eq!(
            restriction("repository:4"),
            (Some("repository".to_owned()), Some(4))
        );
        assert_eq!(
            restriction("container:9"),
            (Some("container".to_owned()), Some(9))
        );
        assert_eq!(restriction(""), (None, None));
        assert_eq!(restriction("project:3"), (None, None));
        assert_eq!(restriction("repository:x"), (None, None));
    }

    #[test]
    fn the_agent_scope_is_never_offered() {
        assert!(issuable().all(|s| s != ApiKeyScope::Agent));
        assert_eq!(issuable().count(), ApiKeyScope::ALL.len() - 1);
    }
}
