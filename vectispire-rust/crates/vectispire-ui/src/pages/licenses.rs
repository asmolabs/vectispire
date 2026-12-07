//! The licences: the inventory of the targets the reader sees, the estate's figures for a reader who
//! sees all of it (the server refuses the others, and the page says why), the conflicts with a
//! proprietary release, the compatibility matrix, and the policy — a security lead's to change.

use super::failure_text;
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::configuration::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::license_inventory::{LicenseEntry, LicensePolicyRequest};
use vectispire_domain::license_policy::LicenseRiskCategory;
use vectispire_domain::role::Role;

/// Rows per page of the inventory.
const PAGE: usize = 50;

/// The inventory — a pure component.
#[component]
pub fn LicenseTable(lang: Lang, rows: Vec<LicenseEntry>) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { {Words::LicensesNone.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Words::LicensesColPackage.get(l)} }
                    th { {Words::LicensesColVersion.get(l)} }
                    th { {Words::LicensesColLicense.get(l)} }
                    th { {Words::LicensesColRisk.get(l)} }
                    th { {Words::LicensesColTarget.get(l)} }
                } }
                tbody {
                    for (index, entry) in rows.into_iter().enumerate() {
                        tr { key: "{index}", class: if entry.compliant { "" } else { "danger" },
                            td { {entry.package_name.clone().unwrap_or_default()} }
                            td { "{entry.package_version}" }
                            td { "{entry.license}" br {}
                                small { {if entry.compliant { Words::LicensesCompliant.get(l) } else { Words::LicensesRefused.get(l) }} } }
                            td { {entry.risk_category.wire_name()} }
                            td { "{entry.target_name}" }
                        }
                    }
                }
            }
        }
    }
}

/// A list typed by a person: comma-separated, each entry as typed (the server trims and upper-cases).
fn listed(text: &str) -> Option<Vec<Option<String>>> {
    Some(
        text.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Some(s.to_owned()))
            .collect(),
    )
}

#[component]
pub fn Licenses() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let writes = session()
        .and_then(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let mut inventory = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.license_inventory(&token).await }
        }
    });
    let mut summary = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.license_summary(&token).await }
        }
    });
    let conflicts = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.license_conflicts(&token).await.unwrap_or_default() }
        }
    });
    let matrix = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.license_matrix(&token).await.unwrap_or_default() }
        }
    });
    let policy = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.license_policy(&token).await.ok() }
        }
    });
    let mut page = use_signal(|| 0_usize);
    let mut categories = use_signal(Vec::<LicenseRiskCategory>::new);
    let mut allowed = use_signal(String::new);
    let mut disallowed = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let refused = move |what: Words, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };

    use_effect(move || {
        if let Some(Some(read)) = &*policy.read() {
            categories.set(read.disallowed_categories.clone());
            allowed.set(read.explicitly_allowed_licenses.join(", "));
            disallowed.set(read.explicitly_disallowed_licenses.join(", "));
        }
    });

    let save_policy = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let request = LicensePolicyRequest {
                disallowed_categories: Some(categories().into_iter().map(Some).collect()),
                explicitly_allowed_licenses: listed(&allowed()),
                explicitly_disallowed_licenses: listed(&disallowed()),
            };
            spawn(async move {
                match api.save_license_policy(&token(), &request).await {
                    Ok(_) => {
                        error.set(None);
                        notice.set(Some(Words::LicensesPolicySaved.get(l).to_owned()));
                        inventory.restart();
                        summary.restart();
                    }
                    Err(failure) => error.set(Some(refused(Words::LicensesErrorLoad, &failure))),
                }
            });
        }
    };

    rsx! {
        section {
            h1 { {Words::LicensesTitle.get(l)} }
            p { class: "subtitle", {Words::LicensesSubtitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "ok", role: "status", "{message}" } }
            match &*summary.read() {
                Some(Ok(figures)) => rsx! { p { {fill(Words::LicensesTotal.get(l), &[
                    ("total", &figures.total_dependencies.to_string()),
                    ("unique", &figures.unique_licenses.to_string()),
                    ("refused", &figures.non_compliant_count.to_string()),
                ])} } },
                Some(Err(_)) => rsx! { p { class: "hint", {Words::LicensesSummaryWithheld.get(l)} } },
                None => rsx! {},
            }
            match &*inventory.read() {
                None => rsx! { p { {Words::CommonLoading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {refused(Words::LicensesErrorLoad, failure)} } },
                Some(Ok(rows)) => {
                    let pages = rows.len().div_ceil(PAGE).max(1);
                    let shown: Vec<LicenseEntry> = rows.iter().skip(page() * PAGE).take(PAGE).cloned().collect();
                    rsx! {
                        LicenseTable { lang: l, rows: shown }
                        nav {
                            button { r#type: "button", disabled: page() == 0, onclick: move |_| page -= 1, {Words::LicensesPrevious.get(l)} }
                            span { {fill(Words::LicensesPage.get(l), &[("page", &format!("{}/{pages}", page() + 1))])} }
                            button { r#type: "button", disabled: page() + 1 >= pages, onclick: move |_| page += 1, {Words::LicensesNext.get(l)} }
                        }
                    }
                }
            }
            h2 { {Words::LicensesConflicts.get(l)} }
            {
                let found = conflicts.read().clone().unwrap_or_default();
                rsx! {
                    if found.is_empty() { p { {Words::LicensesNoConflict.get(l)} } }
                    ul {
                        for (index, conflict) in found.into_iter().enumerate() {
                            li { key: "{index}",
                                strong { {conflict.package_name.clone().unwrap_or_default()} }
                                " {conflict.package_version} — {conflict.license_expression} — {conflict.target_name} ({conflict.verdict})" }
                        }
                    }
                }
            }
            h2 { {Words::LicensesMatrix.get(l)} }
            table {
                tbody {
                    for (index, cell) in matrix.read().clone().unwrap_or_default().into_iter().enumerate() {
                        tr { key: "{index}", td { "{cell.target_license_type}" } td { "{cell.dependency_license_category}" } td { "{cell.compatibility}" } }
                    }
                }
            }
            h2 { {Words::LicensesPolicy.get(l)} }
            form { onsubmit: save_policy,
                fieldset { disabled: !writes,
                    legend { {Words::LicensesPolicyCategories.get(l)} }
                    for category in LicenseRiskCategory::ALL.iter().copied() {
                        label { key: "{category}",
                            input { r#type: "checkbox", checked: categories().contains(&category),
                                onchange: move |e| {
                                    let mut next = categories();
                                    next.retain(|c| *c != category);
                                    if e.checked() { next.push(category); }
                                    categories.set(next);
                                } }
                            {category.wire_name()}
                        }
                    }
                    label { {Words::LicensesPolicyAllowed.get(l)}
                        input { value: "{allowed}", oninput: move |e| allowed.set(e.value()) } }
                    label { {Words::LicensesPolicyDisallowed.get(l)}
                        input { value: "{disallowed}", oninput: move |e| disallowed.set(e.value()) } }
                    button { r#type: "submit", {Words::SettingsSave.get(l)} }
                }
            }
        }
    }
}
