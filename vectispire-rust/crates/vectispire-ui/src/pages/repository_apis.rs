//! A repository's API surface (`/repositories/:id/apis`) — the endpoints the scans discovered, the contracts
//! the repository declares, and the synthesized OpenAPI document shown as the server wrote it — and the
//! repositories filed more than once, for an administrator to merge by hand. The purge is a security lead's
//! ([`vectispire_contracts::role::Role::can_write_governance`]), after a confirmation saying what it does.

use super::admin::Confirm;
use super::failure_text;
use super::{Loaded, use_api};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::integrations::Words;
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::api_inventory::{EndpointView, ShadowStatus};
use vectispire_contracts::duplicates::DuplicateTarget;

fn status(lang: Lang, status: ShadowStatus) -> &'static str {
    match status {
        ShadowStatus::Documented => Words::StatusDocumented,
        ShadowStatus::ShadowApi => Words::StatusShadow,
        ShadowStatus::Undocumented => Words::StatusUndocumented,
    }
    .get(lang)
}

/// The endpoints, as the overview deduplicated them.
#[component]
pub fn EndpointTable(lang: Lang, rows: Vec<EndpointView>) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { {Words::ApisNone.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Words::ApisMethod.get(l)} }
                    th { {Words::ApisPath.get(l)} }
                    th { {Words::ApisAuth.get(l)} }
                    th { {Words::ApisVisibility.get(l)} }
                    th { {Words::ApisLocation.get(l)} }
                    th { {Words::ApisStatus.get(l)} }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { code { "{row.method}" } }
                            td { code { "{row.path}" } }
                            td { if row.auth_required { {Words::ApisAuthRequired.get(l)} } else { span { class: "badge warning", {Words::ApisAuthNone.get(l)} } } }
                            td { "{row.visibility}" }
                            td { small { {row.file_path.clone().unwrap_or_default()} {row.line_number.map(|n| format!(":{n}")).unwrap_or_default()} } }
                            td { span { class: if row.shadow_status == ShadowStatus::Documented { "badge" } else { "badge warning" }, {status(l, row.shadow_status)} } }
                        }
                    }
                }
            }
        }
    }
}

/// One repository's endpoints behind the attack surface's filters: a route is looked for by its path more often
/// than read down a table of hundreds.
#[component]
pub fn FilteredEndpoints(lang: Lang, rows: Vec<EndpointView>) -> Element {
    let mut filter = use_signal(super::EndpointFilter::default);
    let shown = super::filter_endpoints(&rows, &filter.read());
    rsx! {
        super::EndpointFilterBar { lang, filter: filter(), shown: shown.len(), total: rows.len(), on_change: move |f| filter.set(f) }
        if !shown.is_empty() || rows.is_empty() { EndpointTable { lang, rows: shown } }
    }
}

#[component]
pub fn RepositoryApisPage(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let may_purge = session()
        .map(|s| s.role())
        .is_some_and(vectispire_contracts::role::Role::can_write_governance);
    let mut overview =
        use_api(move |api, token| async move { api.repository_apis(&token, id).await });
    let mut document = use_signal(|| None::<String>);
    let mut purging = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let show = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            spawn(async move {
                match api.openapi_document(&token(), id).await {
                    Ok(text) => document.set(Some(text)),
                    Err(failure) => error.set(Some(failure_text(l, &failure))),
                }
            });
        }
    };
    let purge = {
        let api = api.clone();
        move |()| {
            purging.set(false);
            let api = api.clone();
            spawn(async move {
                match api.clear_repository_apis(&token(), id).await {
                    Ok(()) => overview.restart(),
                    Err(failure) => error.set(Some(failure_text(l, &failure))),
                }
            });
        }
    };
    rsx! {
        section {
            h1 { {Words::ApisTitle.get(l)} }
            p { {Words::ApisSubtitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if purging() {
                Confirm { lang: l,
                    question: Words::ApisPurgeQuestion.get(l).to_owned(),
                    consequence: Words::ApisPurgeConsequence.get(l).to_owned(),
                    action: Words::ApisPurge.get(l).to_owned(),
                    on_confirm: purge,
                    on_cancel: move |()| purging.set(false),
                }
            }
            {Loaded::of(l, overview).lead(Words::ApisErrorLoad.get(l)).show(|overview| rsx! {
                    p { {fill(Words::ApisSummary.get(l), &[
                        ("total", &overview.summary.total_endpoints.to_string()),
                        ("public", &overview.summary.public_endpoints.to_string()),
                        ("unauthenticated", &overview.summary.unauthenticated_endpoints.to_string()),
                        ("sensitive", &overview.summary.sensitive_unprotected_endpoints.to_string()),
                    ])} }
                    FilteredEndpoints { lang: l, rows: overview.endpoints.clone() }
                    h2 { {Words::ApisContracts.get(l)} }
                    if overview.contracts.is_empty() {
                        p { small { {Words::ApisNoContracts.get(l)} } }
                    } else {
                        ul { for contract in overview.contracts.iter() {
                            li { key: "{contract.id}", code { "{contract.contract_path}" } " " {contract.title.clone().unwrap_or_default()} " " {contract.version.clone().unwrap_or_default()} }
                        } }
                    }
                })}
            button { r#type: "button", onclick: show, {Words::ApisShowDocument.get(l)} }
            if may_purge { button { r#type: "button", class: "danger", onclick: move |_| purging.set(true), {Words::ApisPurge.get(l)} } }
            if let Some(text) = document() { pre { code { "{text}" } } }
        }
    }
}

/// The repositories filed more than once, each group oldest first.
#[component]
pub fn DuplicateGroups(lang: Lang, groups: Vec<DuplicateTarget>) -> Element {
    let l = lang;
    rsx! {
        section { class: "duplicates",
            h2 { {Words::DuplicatesTitle.get(l)} }
            p { small { {Words::DuplicatesSubtitle.get(l)} } }
            if groups.is_empty() {
                p { {Words::DuplicatesNone.get(l)} }
            }
            for group in groups.iter() {
                {
                    let place = if group.sub_path.is_empty() {
                        Words::DuplicatesRoot.get(l).to_owned()
                    } else {
                        fill(Words::DuplicatesUnder.get(l), &[("path", &group.sub_path)])
                    };
                    rsx! {
                        div { key: "{group.repository}/{group.branch}/{group.sub_path}",
                            h3 { {fill(Words::DuplicatesGroup.get(l), &[("repository", &group.repository), ("branch", &group.branch), ("where", &place)])} }
                            ul { for target in group.targets.iter() {
                                li { key: "{target.id}", "#{target.id} — {target.display_name} " small { "{target.url}" } }
                            } }
                        }
                    }
                }
            }
        }
    }
}

/// The duplicates, loaded for an administrator.
#[component]
pub fn Duplicates() -> Element {
    let l = use_lang()();
    let groups = use_api(move |api, token| async move { api.duplicate_repositories(&token).await });
    Loaded::of(l, groups)
        .pending(rsx! {})
        .show(|groups| rsx! { DuplicateGroups { lang: l, groups: groups.clone() } })
}
