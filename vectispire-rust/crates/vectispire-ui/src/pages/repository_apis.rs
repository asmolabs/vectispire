//! A repository's API surface (`/repositories/:id/apis`) — the endpoints the scans discovered, the contracts
//! the repository declares, and the synthesized OpenAPI document shown as the server wrote it — and the
//! repositories filed more than once, for an administrator to merge by hand. The purge is a security lead's
//! ([`vectispire_contracts::role::Role::can_write_governance`]), after a confirmation saying what it does.

use super::admin::Confirm;
use super::failure_text;
use super::{Loaded, LoadedValue, use_api};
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

fn short_status(lang: Lang, status: ShadowStatus) -> &'static str {
    match status {
        ShadowStatus::Documented => Words::StatusDocumented,
        ShadowStatus::ShadowApi => Words::StatusShadowShort,
        ShadowStatus::Undocumented => Words::StatusUndocumentedShort,
    }
    .get(lang)
}

/// A method's tint: what reads green, what writes amber, what deletes red.
pub(crate) fn method_tint(method: &str) -> &'static str {
    match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => "method-read",
        "DELETE" => "method-delete",
        _ => "method-write",
    }
}

/// The endpoints, as the overview deduplicated them: the method, the auth, the visibility and the contract as
/// tags, where in the code under the path.
#[component]
pub fn EndpointTable(lang: Lang, rows: Vec<EndpointView>) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { class: "empty", {Words::ApisNone.get(l)} }
        } else {
            div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Words::ApisTitle.get(l),
            table { class: "endpoints",
                thead { tr {
                    th { class: "method", {Words::ApisMethod.get(l)} }
                    th { {Words::ApisPath.get(l)} }
                    th { class: "auth", {Words::ApisAuth.get(l)} }
                    th { class: "visibility", {Words::ApisVisibility.get(l)} }
                    th { class: "status", {Words::ApisStatus.get(l)} }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { class: "method", span { class: "tag {method_tint(&row.method)}", "{row.method}" } }
                            td { class: "what",
                                code { "{row.path}" }
                                if let Some(file) = &row.file_path {
                                    small { class: "muted",
                                        span { class: "visually-hidden", {Words::ApisLocation.get(l)} " " }
                                        "{file}" {row.line_number.map(|n| format!(":{n}")).unwrap_or_default()} }
                                }
                            }
                            td { class: "auth",
                                if row.auth_required { span { class: "tag verdict-passing", {Words::ApisAuthRequired.get(l)} } }
                                else { span { class: "tag verdict-failing", {Words::ApisAuthNone.get(l)} } } }
                            td { class: "visibility", span { class: "tag", "{row.visibility}" } }
                            td { class: "status",
                                // The tag says it short, the full sentence a hover away and read by a screen reader.
                                span { class: if row.shadow_status == ShadowStatus::Documented { "tag verdict-passing" } else { "tag scan-pending" },
                                    title: status(l, row.shadow_status),
                                    {short_status(l, row.shadow_status)}
                                    span { class: "visually-hidden", " \u{2014} " {status(l, row.shadow_status)} } } }
                        }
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
    // The repository's name, from the list the reader sees: a list that fails leaves the title without it.
    let repositories = use_api(|api, token| async move { api.repositories(&token).await });
    let name = move || {
        repositories.loaded().and_then(|found| {
            found
                .into_iter()
                .find(|r| r.id == id)
                .map(|r| r.display_name)
        })
    };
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
        section { class: "api-surface",
            p { class: "back", super::RouteLink { to: crate::app::Route::Repositories {}, "\u{2190} " {crate::i18n::Text::MenuRepositories.get(l)} } }
            div { class: "page-head with-action",
                div {
                    h1 { {Words::ApisTitle.get(l)}
                        if let Some(name) = name() { " " span { class: "muted", "\u{2014} {name}" } } }
                    p { class: "subtitle", {Words::ApisSubtitle.get(l)} }
                }
                div { class: "head-actions",
                    button { r#type: "button", class: "secondary", onclick: show, {Words::ApisShowDocument.get(l)} }
                    if may_purge { button { r#type: "button", class: "danger", onclick: move |_| purging.set(true), {Words::ApisPurge.get(l)} } }
                }
            }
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
            {Loaded::of(l, overview).lead(Words::ApisErrorLoad.get(l)).show(|overview| {
                let summary = &overview.summary;
                rsx! {
                    p { class: "visually-hidden", {fill(Words::ApisSummary.get(l), &[
                        ("total", &summary.total_endpoints.to_string()),
                        ("public", &summary.public_endpoints.to_string()),
                        ("unauthenticated", &summary.unauthenticated_endpoints.to_string()),
                        ("sensitive", &summary.sensitive_unprotected_endpoints.to_string()),
                    ])} }
                    div { class: "kpis", "aria-hidden": "true",
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::ApisKpiTotal.get(l)} }
                            p { class: "kpi-value", "{summary.total_endpoints}" } }
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::ApisKpiPublic.get(l)} }
                            p { class: "kpi-value", "{summary.public_endpoints}" } }
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::ApisKpiUnauthenticated.get(l)} }
                            p { class: if summary.unauthenticated_endpoints > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{summary.unauthenticated_endpoints}" } }
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::ApisKpiSensitive.get(l)} }
                            p { class: if summary.sensitive_unprotected_endpoints > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{summary.sensitive_unprotected_endpoints}" } }
                        div { class: "card kpi",
                            p { class: "kpi-label", {Words::ApisKpiShadow.get(l)} }
                            p { class: if summary.shadow_endpoints > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{summary.shadow_endpoints}" }
                            p { class: "kpi-note", {Words::ApisKpiShadowNote.get(l)} } }
                    }
                    section { class: "card",
                        FilteredEndpoints { lang: l, rows: overview.endpoints.clone() }
                    }
                    section { class: "card contracts",
                        h2 { {Words::ApisContracts.get(l)} }
                        if overview.contracts.is_empty() {
                            p { class: "muted", {Words::ApisNoContracts.get(l)} }
                        } else {
                            ul { for contract in overview.contracts.iter() {
                                li { key: "{contract.id}", code { "{contract.contract_path}" } " "
                                    strong { {contract.title.clone().unwrap_or_default()} } " "
                                    if let Some(version) = &contract.version { span { class: "tag", "{version}" } } }
                            } }
                        }
                    }
                }
            })}
            if let Some(text) = document() { section { class: "card", pre { code { "{text}" } } } }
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
