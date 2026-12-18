//! The declared sources of SARIF, coverage, test reports and build SBOMs. Governance readers see them;
//! **only the platform governor declares, suspends and removes one** — `Role::governs_platform`, the
//! method the server's `Caller<PlatformGovernor>` asks too, so the buttons and the route cannot disagree.
//!
//! A declaration binds one integration key, one scope — a project or a repository — and, for SARIF, the
//! tools it may deliver. The key is chosen among those that can upload what the chosen kinds need
//! (`SourceKind::scope`, the server's rule), unexpired and acting for an account.

use super::admin::{Confirm, Dialog};
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::day;
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::access::AccessWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_contracts::api_key_admin::ApiKeySummary;
use vectispire_contracts::imports::source::SourceKind;
use vectispire_contracts::sarif_sources::{DeclarationRequest, SarifSourceView};

const fn kind_label(lang: Lang, kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Sarif => Text::SarifSourcesKindSarif,
        SourceKind::Coverage => Text::SarifSourcesKindCoverage,
        SourceKind::TestReport => Text::SarifSourcesKindTestReport,
        SourceKind::Sbom => Text::SarifSourcesKindSbom,
    }
    .get(lang)
}

/// What a governor's button asks of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum SourceAction {
    SetEnabled(SarifSourceView, bool),
    Remove(SarifSourceView),
}

fn scope(lang: Lang, source: &SarifSourceView, repositories: &BTreeMap<i64, String>) -> String {
    match (source.repository_id, source.project_id) {
        (Some(id), _) => fill(
            Text::SarifSourcesScopeRepositoryNamed.get(lang),
            &[(
                "name",
                &repositories
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| format!("#{id}")),
            )],
        ),
        (None, Some(id)) => fill(
            Text::SarifSourcesScopeProjectNamed.get(lang),
            &[("name", &format!("#{id}"))],
        ),
        (None, None) => "—".to_owned(),
    }
}

/// The sources' table — a pure component. `governs` decides whether the actions are offered.
#[component]
pub fn SourceTable(
    lang: Lang,
    rows: Vec<SarifSourceView>,
    repositories: BTreeMap<i64, String>,
    governs: bool,
    on_action: EventHandler<SourceAction>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "scope" => SortKey::text(&scope(l, row, &repositories)),
        "key" => SortKey::text(row.api_key_name.as_deref().unwrap_or_default()),
        "state" => SortKey::text(if row.enabled {
            Text::SarifSourcesEnabled.get(l)
        } else {
            Text::SarifSourcesDisabled.get(l)
        }),
        "declared" => SortKey::instant(Some(row.created_at)),
        _ => SortKey::text(&row.slug),
    });
    rsx! {
        if rows.is_empty() {
            p { {Text::SarifSourcesNone.get(l)} }
        } else {
            div { class: "table-scroll card flush with-menus",
            table { class: "sarif-sources",
                thead { tr {
                    SortHeader { table, column: "slug", label: Text::SarifSourcesColSlug.get(l) }
                    th { {Text::SarifSourcesColKinds.get(l)} }
                    th { {Text::SarifSourcesColTools.get(l)} }
                    SortHeader { table, column: "scope", label: Text::SarifSourcesColScope.get(l) }
                    SortHeader { table, column: "key", label: Text::SarifSourcesColKey.get(l) }
                    SortHeader { table, column: "state", label: Text::SarifSourcesColState.get(l) }
                    SortHeader { table, column: "declared", label: Text::SarifSourcesColDeclared.get(l) }
                    if governs { th { class: "row-actions", span { class: "visually-hidden", {Text::CommonActions.get(l)} } } }
                } }
                tbody {
                    for source in rows {
                        {
                            let s = source.clone();
                            rsx! {
                                tr { key: "{source.id}",
                                    td { code { "{source.slug}" } br {} small { "{source.name}" } }
                                    td { class: "tags",
                                        for kind in source.kinds.iter() { span { class: "tag", {kind_label(l, *kind)} } " " }
                                    }
                                    td { class: "tags",
                                        if source.tools.is_empty() { span { class: "muted", "—" } }
                                        for tool in source.tools.iter() { code { key: "{tool}", "{tool}" } " " }
                                    }
                                    td { {scope(l, &source, &repositories)} }
                                    td {
                                        match &source.api_key_name {
                                            Some(key) => rsx! { "{key}" },
                                            None => rsx! { span { class: "tag severity-critical", {Text::SarifSourcesKeyRevoked.get(l)} } },
                                        }
                                    }
                                    td { span { class: if source.enabled { "tag verdict-passing" } else { "tag" },
                                        {if source.enabled { Text::SarifSourcesEnabled.get(l) } else { Text::SarifSourcesDisabled.get(l) }} } }
                                    td { {day(source.created_at)} br {} small { "{source.created_by}" } }
                                    if governs {
                                        td { class: "row-actions",
                                            details { class: "row-menu",
                                                summary { aria_label: fill(AccessWords::SourcesMenuAria.get(l), &[("name", &source.slug)]), "\u{22ef}" }
                                                div { class: "menu-list",
                                                    button { r#type: "button", class: "menu-item",
                                                        onclick: { let s = s.clone(); let on = !source.enabled; move |_| on_action.call(SourceAction::SetEnabled(s.clone(), on)) },
                                                        {if source.enabled { Text::SarifSourcesDisableBtn.get(l) } else { Text::SarifSourcesEnableBtn.get(l) }}
                                                    }
                                                    hr {}
                                                    button { r#type: "button", class: "menu-item danger",
                                                        aria_label: fill(Text::SarifSourcesAriaRemove.get(l), &[("slug", &source.slug)]),
                                                        onclick: { let s = s.clone(); move |_| on_action.call(SourceAction::Remove(s.clone())) },
                                                        {Text::CommonDelete.get(l)}
                                                    }
                                                }
                                            }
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

/// The keys a source delivering `kinds` may be declared with: each holds every scope the kinds need, is
/// unexpired and acts for an account — the server refuses the others.
#[must_use]
pub fn usable_keys(keys: &[ApiKeySummary], kinds: &[SourceKind]) -> Vec<ApiKeySummary> {
    keys.iter()
        .filter(|key| !key.expired && key.owner.is_some())
        .filter(|key| {
            kinds
                .iter()
                .all(|kind| key.scopes.iter().any(|s| s.is(kind.scope())))
        })
        .cloned()
        .collect()
}

/// Where the declaration delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Repository,
    Project,
}

/// The declaration form — the governor's. `keys` are every key; the usable ones are offered.
#[component]
pub fn DeclareSourceForm(
    lang: Lang,
    keys: Vec<ApiKeySummary>,
    repositories: BTreeMap<i64, String>,
    on_declare: EventHandler<DeclarationRequest>,
) -> Element {
    let l = lang;
    let mut slug = use_signal(String::new);
    let mut name = use_signal(String::new);
    let mut kinds = use_signal(|| vec![SourceKind::Sarif]);
    let mut tools = use_signal(String::new);
    let mut key = use_signal(String::new);
    let mut scope_kind = use_signal(|| ScopeKind::Repository);
    let mut scope_id = use_signal(String::new);
    let usable = usable_keys(&keys, &kinds());
    let sarif = kinds().contains(&SourceKind::Sarif);
    let submit = move |event: FormEvent| {
        event.prevent_default();
        let id = scope_id().trim().parse::<i64>().ok();
        let delivered = kinds();
        on_declare.call(DeclarationRequest {
            slug: Some(slug()),
            name: Some(name()),
            api_key_id: key().parse().ok(),
            project_id: id.filter(|_| scope_kind() == ScopeKind::Project),
            repository_id: id.filter(|_| scope_kind() == ScopeKind::Repository),
            // A source that delivers no SARIF declares no tools: the server refuses them otherwise.
            tools: delivered.contains(&SourceKind::Sarif).then(|| {
                tools()
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| Some(t.to_owned()))
                    .collect()
            }),
            kinds: Some(
                SourceKind::ALL
                    .iter()
                    .filter(|k| delivered.contains(k))
                    .map(|k| Some(k.wire_name().to_owned()))
                    .collect(),
            ),
        });
    };
    rsx! {
        p { class: "hint", {Text::SarifSourcesInternalOnly.get(l)} }
        form { onsubmit: submit,
            label { {Text::SarifSourcesColSlug.get(l)}
                input { value: "{slug}", required: true, placeholder: Text::SarifSourcesSlugPlaceholder.get(l), oninput: move |e| slug.set(e.value()) }
                small { {Text::SarifSourcesSlugHint.get(l)} } }
            label { {Text::SarifSourcesFieldName.get(l)}
                input { value: "{name}", required: true, oninput: move |e| name.set(e.value()) } }
            fieldset {
                legend { {Text::SarifSourcesColKinds.get(l)} }
                for kind in SourceKind::ALL.iter().copied() {
                    label { key: "{kind}",
                        input { r#type: "checkbox", checked: kinds().contains(&kind),
                            onchange: move |_| {
                                let mut next = kinds();
                                if let Some(at) = next.iter().position(|k| *k == kind) { next.remove(at); } else { next.push(kind); }
                                kinds.set(next);
                            } }
                        {kind_label(l, kind)}
                    }
                }
                small { {Text::SarifSourcesKindsHint.get(l)} }
                if kinds().is_empty() { p { class: "warning", {Text::SarifSourcesNoKind.get(l)} } }
            }
            if sarif {
                label { {Text::SarifSourcesColTools.get(l)}
                    input { value: "{tools}", placeholder: Text::SarifSourcesToolsPlaceholder.get(l), oninput: move |e| tools.set(e.value()) }
                    small { {Text::SarifSourcesToolsHint.get(l)} } }
            }
            label { {Text::SarifSourcesColKey.get(l)}
                select { value: "{key}", onchange: move |e| key.set(e.value()),
                    option { value: "", {Text::SarifSourcesKeyPlaceholder.get(l)} }
                    for k in usable.iter() {
                        option { value: "{k.id}", {format!("{} ({})", k.name, k.owner.clone().unwrap_or_default())} }
                    }
                }
                small { {Text::SarifSourcesKeyHint.get(l)} } }
            if usable.is_empty() && !kinds().is_empty() {
                p { class: "warning", {Text::SarifSourcesNoKey.get(l)} }
            }
            fieldset {
                legend { {Text::SarifSourcesColScope.get(l)} }
                select {
                    onchange: move |e| {
                        scope_kind.set(if e.value() == "project" { ScopeKind::Project } else { ScopeKind::Repository });
                        scope_id.set(String::new());
                    },
                    option { value: "repository", selected: scope_kind() == ScopeKind::Repository, {Text::SarifSourcesScopeRepository.get(l)} }
                    option { value: "project", selected: scope_kind() == ScopeKind::Project, {Text::SarifSourcesScopeProject.get(l)} }
                }
                match scope_kind() {
                    ScopeKind::Repository => rsx! {
                        select { value: "{scope_id}", onchange: move |e| scope_id.set(e.value()),
                            option { value: "", {Text::SarifSourcesScopePlaceholder.get(l)} }
                            for (id, label) in repositories.iter() {
                                option { value: "{id}", "{label}" }
                            }
                        }
                    },
                    // No list of projects here yet: a project is named by its id.
                    ScopeKind::Project => rsx! {
                        label { {Text::AdminProjectId.get(l)}
                            input { r#type: "number", min: "1", value: "{scope_id}", oninput: move |e| scope_id.set(e.value()) } }
                    },
                }
                small { {Text::SarifSourcesScopeHint.get(l)} }
            }
            button { r#type: "submit", disabled: kinds().is_empty(), {Text::SarifSourcesDeclareBtn.get(l)} }
            p { class: "hint", {Text::SarifSourcesUploadHint.get(l)} }
        }
    }
}

#[component]
pub fn SarifSources() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let governs = session().is_some_and(|s| s.governs_platform());
    let mut sources = use_api(move |api, token| async move { api.sarif_sources(&token).await });
    // Names for the scope column; a reader who cannot list them sees ids.
    let repositories = use_api(move |api, token| async move {
        api.repositories(&token).await.map(|rows| {
            rows.into_iter()
                .map(|r| (r.id, r.display_name))
                .collect::<BTreeMap<_, _>>()
        })
    });
    // Only the governor declares, so only the governor's page reads the keys.
    let keys = use_api(move |api, token| async move {
        if governs {
            api.api_keys(&token).await
        } else {
            Ok(Vec::new())
        }
    });
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let mut removing = use_signal(|| None::<SarifSourceView>);
    let mut declaring = use_signal(|| false);
    let refused = move |what: Text, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };
    // The table shows an id where a name could not be read; the declaration waits for them (below).
    let names = repositories.loaded().unwrap_or_default();

    let declare = {
        let api = api.clone();
        move |request: DeclarationRequest| {
            let api = api.clone();
            spawn(async move {
                match api.declare_source(&token(), &request).await {
                    Ok(source) => {
                        error.set(None);
                        declaring.set(false);
                        notice.set(Some(fill(
                            Text::SarifSourcesDeclaredNotice.get(l),
                            &[("slug", &source.slug)],
                        )));
                        sources.restart();
                    }
                    Err(failure) => {
                        notice.set(None);
                        error.set(Some(refused(Text::SarifSourcesErrorDeclare, &failure)));
                    }
                }
            });
        }
    };

    let act = {
        let api = api.clone();
        move |action: SourceAction| match action {
            SourceAction::Remove(source) => removing.set(Some(source)),
            SourceAction::SetEnabled(source, on) => {
                let api = api.clone();
                spawn(async move {
                    match api.set_source_enabled(&token(), source.id, on).await {
                        Ok(_) => error.set(None),
                        Err(failure) => {
                            error.set(Some(refused(Text::SarifSourcesErrorChange, &failure)));
                        }
                    }
                    sources.restart();
                });
            }
        }
    };

    let confirm = {
        let api = api.clone();
        move |()| {
            let Some(source) = removing() else { return };
            removing.set(None);
            let api = api.clone();
            spawn(async move {
                match api.remove_source(&token(), source.id).await {
                    Ok(()) => {
                        error.set(None);
                        notice.set(Some(fill(
                            Text::SarifSourcesRemovedNotice.get(l),
                            &[("slug", &source.slug)],
                        )));
                    }
                    Err(failure) => {
                        error.set(Some(refused(Text::SarifSourcesErrorChange, &failure)))
                    }
                }
                sources.restart();
            });
        }
    };

    rsx! {
        section { class: "sarif-sources-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Text::SarifSourcesTitle.get(l)} }
                    p { class: "subtitle", {Text::SarifSourcesSubtitle.get(l)} }
                }
                if governs {
                    div { class: "head-actions",
                        button { r#type: "button", onclick: move |_| declaring.set(true), {Text::SarifSourcesHeaderDeclare.get(l)} }
                    }
                }
            }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            if let Some(message) = notice() {
                p { class: "ok", role: "status", "{message}" }
            }
            if let Some(source) = removing() {
                Confirm { lang: l, question: Text::SarifSourcesHeaderRemove.get(l).to_owned(),
                    consequence: fill(Text::SarifSourcesRemoveConsequence.get(l), &[("slug", &source.slug)]),
                    action: Text::CommonDelete.get(l).to_owned(),
                    on_confirm: confirm.clone(), on_cancel: move |()| removing.set(None) }
            }
            {Loaded::of(l, sources).worded(|failure| refused(Text::SarifSourcesErrorLoad, failure)).show(|rows| rsx! { SourceTable { lang: l, rows: rows.clone(), repositories: names.clone(), governs, on_action: act.clone() } })}
            if governs && declaring() {
                Dialog { label: Text::SarifSourcesHeaderDeclare.get(l).to_owned(), class: "form-dialog", on_cancel: move |()| declaring.set(false),
                h2 { {Text::SarifSourcesHeaderDeclare.get(l)} }
                // Shown here too: the page's own line sits behind the dialog.
                if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
                {Loaded::of(l, keys).worded(|failure| refused(Text::ApiKeysErrorLoad, failure)).show(|all| {
                    Loaded::of(l, repositories).show(|named| rsx! { DeclareSourceForm { lang: l, keys: all.clone(), repositories: named.clone(), on_declare: declare.clone() } })
                })}
                button { r#type: "button", class: "secondary", onclick: move |_| declaring.set(false), {Text::CommonCancel.get(l)} }
                }
            }
        }
    }
}
