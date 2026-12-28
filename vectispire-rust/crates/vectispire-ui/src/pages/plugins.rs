//! The plugins: the scanner plugins every account may read, and the report plugins governance reads.
//! **The platform governor registers, updates, enables and waives** (`Role::governs_platform`, the
//! method the server's `Caller<PlatformGovernor>` asks); a governance writer approves a report plugin's
//! pending manifest — the server refuses its registrant. A manifest is written as the document it is
//! (JSON, the manifest's own spelling), which is what the agent fetches and the digest covers.

use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::day;
use super::{DownloadHref, save_href};
use super::{Loaded, LoadedValue, use_api, use_api_when};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::configuration::Words;
use crate::i18n::governance::Words as Gov;
use crate::i18n::{Lang, Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::plugins::{PluginView, SignatureForm};
use vectispire_contracts::report_plugins::{EXPORT_MAJOR, ManifestStatus, ReportPluginView};
use vectispire_contracts::role::Role;

/// Who must have signed a plugin's image, in the reader's language.
#[must_use]
pub(super) fn signer(lang: Lang, plugin: &PluginView) -> String {
    match plugin.manifest.as_ref().and_then(|m| m.signature()) {
        None => Words::PluginsUnsigned.get(lang).to_owned(),
        Some(signature) => match signature.form() {
            SignatureForm::Keyless => format!(
                "{} — {}",
                Words::PluginsKeyless.get(lang),
                signature.identity().unwrap_or_default()
            ),
            SignatureForm::Key => Words::PluginsKey.get(lang).to_owned(),
        },
    }
}

/// What a governor's button asks of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum PluginAction {
    SetEnabled(String, bool),
    Waive(String),
    RevokeWaiver(String),
    Projects(String),
}

/// The scanner plugins — a pure component. `governs` decides whether the gestures are offered.
#[component]
pub fn PluginTable(
    lang: Lang,
    rows: Vec<PluginView>,
    governs: bool,
    reads_projects: bool,
    on_action: EventHandler<PluginAction>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "image" => SortKey::text(
            row.manifest
                .as_ref()
                .and_then(|m| m.image())
                .unwrap_or_default(),
        ),
        "signer" => SortKey::text(&signer(l, row)),
        "state" => SortKey::text(if row.enabled {
            Words::PluginsEnabled.get(l)
        } else {
            Words::PluginsDisabled.get(l)
        }),
        _ => SortKey::text(&row.id),
    });
    rsx! {
        if rows.is_empty() {
            p { {Words::PluginsNone.get(l)} }
        } else {
            table { class: "plugin-list",
                thead { tr {
                    SortHeader { table, column: "id", label: Words::PluginsColId.get(l) }
                    SortHeader { table, column: "image", label: Words::PluginsColImage.get(l) }
                    th { {Words::PluginsColLanguages.get(l)} }
                    SortHeader { table, column: "signer", label: Words::PluginsColSigner.get(l) }
                    SortHeader { table, column: "state", label: Words::PluginsColState.get(l) }
                    th {}
                } }
                tbody {
                    for plugin in rows {
                        {
                            let id = plugin.id.clone();
                            let languages = plugin.manifest.as_ref().map(|m| m.languages().iter().map(|x| x.wire_name()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                            rsx! {
                                tr { key: "{plugin.id}",
                                    td { code { "{plugin.id}" } br {} small { "{plugin.name}" } }
                                    {
                                        // `registry/name@sha256:…` cut to the name and the digest's first twelve: the
                                        // whole reference, sixty-four hex digits, pushed every other column off the screen.
                                        let image = plugin.manifest.as_ref().and_then(|m| m.image()).unwrap_or_default().to_owned();
                                        let short = match image.split_once("@sha256:") {
                                            Some((name, digest)) => format!("{}@{}", name.rsplit('/').next().unwrap_or(name), digest.chars().take(12).collect::<String>()),
                                            None => image.clone(),
                                        };
                                        rsx! { td { class: "image", title: "{image}", code { "{short}" } } }
                                    }
                                    td { "{languages}" }
                                    td { {signer(l, &plugin)} }
                                    td { span { class: if plugin.enabled { "tag verdict-passing" } else { "tag severity-medium" },
                                        {if plugin.enabled { Words::PluginsEnabled.get(l) } else { Words::PluginsDisabled.get(l) }} }
                                        br {} small { class: "muted", {day(plugin.updated_at)} } }
                                    td { class: "actions",
                                        if reads_projects {
                                            button { r#type: "button", onclick: { let id = id.clone(); move |_| on_action.call(PluginAction::Projects(id.clone())) }, {Words::PluginsProjects.get(l)} }
                                        }
                                        if governs {
                                            button { r#type: "button",
                                                onclick: { let id = id.clone(); let on = !plugin.enabled; move |_| on_action.call(PluginAction::SetEnabled(id.clone(), on)) },
                                                {if plugin.enabled { Words::PluginsDisable.get(l) } else { Words::PluginsEnable.get(l) }} }
                                            if plugin.unsigned_waiver.is_some() {
                                                button { r#type: "button", onclick: { let id = id.clone(); move |_| on_action.call(PluginAction::RevokeWaiver(id.clone())) }, {Words::PluginsRevokeWaiver.get(l)} }
                                            } else {
                                                button { r#type: "button", onclick: { let id = id.clone(); move |_| on_action.call(PluginAction::Waive(id.clone())) }, {Words::PluginsWaive.get(l)} }
                                            }
                                        }
                                    }
                                }
                                // The waiver's justification on a line of its own under the plugin: in the signer's
                                // column it cut a sentence into a narrow stack beside the identity.
                                if let Some(waiver) = &plugin.unsigned_waiver {
                                    tr { class: "row-note",
                                        td { colspan: "6", small { class: "warning", {fill(Words::PluginsWaived.get(l), &[("justification", &waiver.justification)])} } }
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

const fn status_word(status: ManifestStatus) -> Words {
    match status {
        ManifestStatus::PendingApproval => Words::ReportPluginsStatusPending,
        ManifestStatus::Approved => Words::ReportPluginsStatusApproved,
        ManifestStatus::Superseded => Words::ReportPluginsStatusSuperseded,
        ManifestStatus::Withdrawn => Words::ReportPluginsStatusWithdrawn,
    }
}

/// What a report plugin's buttons ask of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum ReportAction {
    Approve(String, String),
    Withdraw(String, String),
    SetEnabled(String, bool),
}

/// The report plugins with their manifests' history — a pure component.
#[component]
pub fn ReportPluginTable(
    lang: Lang,
    rows: Vec<ReportPluginView>,
    governs: bool,
    approves: bool,
    on_action: EventHandler<ReportAction>,
) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { {Words::ReportPluginsNone.get(l)} }
        }
        for plugin in rows {
            article { key: "{plugin.id}",
                h3 { code { "{plugin.id}" } " — {plugin.name}" }
                p {
                    {match &plugin.approved_digest {
                        Some(digest) => fill(Words::ReportPluginsServing.get(l), &[("digest", &digest.chars().take(12).collect::<String>())]),
                        None => Words::ReportPluginsNotServing.get(l).to_owned(),
                    }}
                    " · "
                    span { class: if plugin.enabled { "tag verdict-passing" } else { "tag" },
                        {if plugin.enabled { Words::PluginsEnabled.get(l) } else { Words::PluginsDisabled.get(l) }} }
                    if governs {
                        " "
                        button { r#type: "button", class: "secondary",
                            onclick: { let id = plugin.id.clone(); let on = !plugin.enabled; move |_| on_action.call(ReportAction::SetEnabled(id.clone(), on)) },
                            {if plugin.enabled { Words::PluginsDisable.get(l) } else { Words::PluginsEnable.get(l) }} }
                    }
                }
                table {
                    thead { tr {
                        th { {Words::ReportPluginsColDigest.get(l)} }
                        th { {Words::ReportPluginsColStatus.get(l)} }
                        th { {Words::ReportPluginsColRegistered.get(l)} }
                        th {}
                    } }
                    tbody {
                        for manifest in plugin.manifests.clone() {
                            tr { key: "{manifest.digest}",
                                td { code { {manifest.digest.chars().take(12).collect::<String>()} } }
                                td { span { class: match manifest.status {
                                        ManifestStatus::PendingApproval => "tag severity-medium",
                                        ManifestStatus::Withdrawn => "tag",
                                        _ => "tag verdict-passing",
                                    }, {status_word(manifest.status).get(l)} }
                                    if let Some(reason) = &manifest.withdrawal_justification { br {} small { "{reason}" } } }
                                td { {day(manifest.registered_at)} br {} small { "{manifest.registered_by}" } }
                                td { class: "actions",
                                    if approves && manifest.status == ManifestStatus::PendingApproval {
                                        button { r#type: "button",
                                            onclick: { let id = plugin.id.clone(); let d = manifest.digest.clone(); move |_| on_action.call(ReportAction::Approve(id.clone(), d.clone())) },
                                            {Words::ReportPluginsApprove.get(l)} }
                                    }
                                    if governs && manifest.status != ManifestStatus::Withdrawn {
                                        button { r#type: "button", class: "danger",
                                            onclick: { let id = plugin.id.clone(); let d = manifest.digest.clone(); move |_| on_action.call(ReportAction::Withdraw(id.clone(), d.clone())) },
                                            {Words::ReportPluginsWithdraw.get(l)} }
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

/// Which registry a manifest is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registry {
    Scanner,
    Report,
}

/// A justification asked for before a gesture that needs one.
#[derive(Debug, Clone, PartialEq)]
enum Asked {
    Waiver(String),
    Withdrawal(String, String),
}

#[component]
pub fn Plugins() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let role = session().map(|s| s.role());
    let governs = role.is_some_and(Role::governs_platform);
    let reads_governance = role.is_some_and(Role::can_read_governance);
    let approves = role.is_some_and(Role::can_write_governance);
    let mut plugins = use_api(move |api, token| async move { api.plugins(&token).await });
    let mut reports = use_api_when(move |api, token| {
        reads_governance.then_some(async move { api.report_plugins(&token).await })
    });
    let mut projects = use_signal(|| None::<(String, Vec<String>)>);
    let mut asked = use_signal(|| None::<Asked>);
    let mut justification = use_signal(String::new);
    let mut manifest = use_signal(String::new);
    let mut registry = use_signal(|| Registry::Scanner);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let refused = move |what: Words, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };
    let mut done = move |outcome: Result<(), ApiFailure>| match outcome {
        Ok(()) => {
            error.set(None);
            notice.set(Some(Words::PluginsSaved.get(l).to_owned()));
            plugins.restart();
            reports.restart();
        }
        Err(failure) => error.set(Some(refused(Words::PluginsErrorChange, &failure))),
    };

    let act = {
        let api = api.clone();
        move |action: PluginAction| {
            let api = api.clone();
            match action {
                PluginAction::Waive(id) => asked.set(Some(Asked::Waiver(id))),
                PluginAction::SetEnabled(id, on) => {
                    spawn(async move {
                        done(api.set_plugin_enabled(&token(), &id, on).await.map(|_| ()))
                    });
                }
                PluginAction::RevokeWaiver(id) => {
                    spawn(async move {
                        done(api.revoke_signature_waiver(&token(), &id).await.map(|_| ()))
                    });
                }
                PluginAction::Projects(id) => {
                    spawn(async move {
                        match api.plugin_projects(&token(), &id).await {
                            Ok(rows) => projects.set(Some((
                                id,
                                rows.into_iter()
                                    .map(|p| {
                                        p.project_name
                                            .unwrap_or_else(|| format!("#{}", p.project_id))
                                    })
                                    .collect(),
                            ))),
                            Err(failure) => {
                                error.set(Some(refused(Words::PluginsErrorLoad, &failure)))
                            }
                        }
                    });
                }
            }
        }
    };
    let report_act = {
        let api = api.clone();
        move |action: ReportAction| {
            let api = api.clone();
            match action {
                ReportAction::Withdraw(id, digest) => {
                    asked.set(Some(Asked::Withdrawal(id, digest)))
                }
                ReportAction::Approve(id, digest) => {
                    spawn(async move {
                        done(
                            api.approve_report_manifest(&token(), &id, &digest)
                                .await
                                .map(|_| ()),
                        )
                    });
                }
                ReportAction::SetEnabled(id, on) => {
                    spawn(async move {
                        done(
                            api.set_report_plugin_enabled(&token(), &id, on)
                                .await
                                .map(|_| ()),
                        )
                    });
                }
            }
        }
    };
    let answer = {
        let api = api.clone();
        move |_| {
            let Some(question) = asked() else { return };
            asked.set(None);
            let reason = justification();
            justification.set(String::new());
            let api = api.clone();
            spawn(async move {
                let outcome = match question {
                    Asked::Waiver(id) => api
                        .waive_signature(&token(), &id, &reason)
                        .await
                        .map(|_| ()),
                    Asked::Withdrawal(id, digest) => api
                        .withdraw_report_manifest(&token(), &id, &digest, &reason)
                        .await
                        .map(|_| ()),
                };
                done(outcome);
            });
        }
    };
    let save_manifest = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let Ok(document) = serde_json::from_str::<serde_json::Value>(&manifest()) else {
                error.set(Some(Words::PluginsManifestUnreadable.get(l).to_owned()));
                return;
            };
            let id = document["id"].as_str().map(str::to_owned);
            let which = registry();
            let known = match which {
                Registry::Scanner => plugins
                    .loaded()
                    .is_some_and(|rows| rows.iter().any(|p| Some(&p.id) == id.as_ref())),
                Registry::Report => reports
                    .loaded()
                    .is_some_and(|rows| rows.iter().any(|p| Some(&p.id) == id.as_ref())),
            };
            let existing = id.filter(|_| known);
            let api = api.clone();
            spawn(async move {
                let outcome = match which {
                    Registry::Scanner => api
                        .save_plugin(&token(), existing.as_deref(), &document)
                        .await
                        .map(|_| ()),
                    Registry::Report => api
                        .save_report_plugin(&token(), existing.as_deref(), &document)
                        .await
                        .map(|_| ()),
                };
                done(outcome);
            });
        }
    };

    rsx! {
        section {
            h1 { {Words::PluginsTitle.get(l)} }
            p { class: "subtitle", {Words::PluginsSubtitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "ok", role: "status", "{message}" } }
            if let Some(question) = asked() {
                super::Dialog { on_cancel: move |()| asked.set(None),
                    label {
                        {if matches!(question, Asked::Waiver(_)) { Words::PluginsJustification.get(l) } else { Words::ReportPluginsWithdrawalJustification.get(l) }}
                        textarea { value: "{justification}", oninput: move |e| justification.set(e.value()) }
                    }
                    div { class: "actions",
                        button { r#type: "button", class: "danger", onclick: answer, {if matches!(question, Asked::Waiver(_)) { Words::PluginsWaive.get(l) } else { Words::ReportPluginsWithdraw.get(l) }} }
                        button { r#type: "button", onclick: move |_| asked.set(None), {Words::CommonCancel.get(l)} }
                    }
                }
            }
            {Loaded::of(l, plugins).worded(|failure| refused(Words::PluginsErrorLoad, failure)).show(|rows| rsx! { PluginTable { lang: l, rows: rows.clone(), governs, reads_projects: reads_governance, on_action: act.clone() } })}
            if let Some((id, names)) = projects() {
                aside { class: "detail",
                    h3 { {Words::PluginsProjects.get(l)} " — " code { "{id}" } }
                    if names.is_empty() { p { {Words::PluginsNoProject.get(l)} } }
                    ul { for name in names { li { "{name}" } } }
                }
            }
            if reads_governance {
                h2 { {Words::ReportPluginsTitle.get(l)} }
                p { class: "subtitle", {Words::ReportPluginsSubtitle.get(l)} }
                {Loaded::asked(l, reports).worded(|failure| refused(Words::PluginsErrorLoad, failure)).show(|rows| rsx! { ReportPluginTable { lang: l, rows: rows.clone(), governs, approves, on_action: report_act.clone() } })}
            }
            ExportSchema {}
            if governs {
                h2 { {Words::PluginsRegisterTitle.get(l)} }
                p { class: "hint", {Words::PluginsManifestHint.get(l)} }
                form { onsubmit: save_manifest,
                    select {
                        aria_label: Gov::PluginsRegistry.get(l),
                        onchange: move |e| registry.set(if e.value() == "report" { Registry::Report } else { Registry::Scanner }),
                        option { value: "scanner", selected: registry() == Registry::Scanner, {Words::PluginsTitle.get(l)} }
                        option { value: "report", selected: registry() == Registry::Report, {Words::ReportPluginsTitle.get(l)} }
                    }
                    label { {Words::PluginsManifest.get(l)}
                        textarea { rows: "12", value: "{manifest}", oninput: move |e| manifest.set(e.value()) } }
                    button { r#type: "submit", {Words::PluginsRegister.get(l)} }
                }
            }
        }
    }
}

/// Where the export schema's download stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaSave {
    Idle,
    Preparing,
    /// Fetched: the link the browser saves it from.
    Ready {
        file: String,
        href: DownloadHref,
    },
    Failed(String),
}

/// The file the schema is saved under — Angular's name, so one schema saves under one name from either.
#[must_use]
pub fn schema_file(major: i32) -> String {
    format!("vectispire-project-export-v{major}.schema.json")
}

/// The project export's JSON Schema, for whoever writes a report plugin — a pure component: `save` is where its
/// download stands, `on_fetch` asks for it. Any account may read it (`GET /schemas/project-export/{major}`).
#[component]
pub fn SchemaDownload(
    lang: Lang,
    major: i32,
    save: SchemaSave,
    on_fetch: EventHandler<()>,
) -> Element {
    let l = lang;
    rsx! {
        h2 { {Gov::SchemaTitle.get(l)} }
        p { class: "hint", {fill(Gov::SchemaHint.get(l), &[("major", &major.to_string())])} }
        button { r#type: "button", disabled: save == SchemaSave::Preparing, onclick: move |_| on_fetch.call(()),
            {Gov::SchemaButton.get(l)} }
        match &save {
            SchemaSave::Idle => rsx! {},
            SchemaSave::Preparing => rsx! { p { role: "status", {Gov::SchemaPreparing.get(l)} } },
            SchemaSave::Ready { file, href } => rsx! {
                p { class: "download", a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", file)])} } }
            },
            SchemaSave::Failed(message) => rsx! { p { class: "error", role: "alert", {Gov::SchemaError.get(l)} " {message}" } },
        }
    }
}

#[component]
fn ExportSchema() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let mut save = use_signal(|| SchemaSave::Idle);
    let fetch = move |()| {
        save.set(SchemaSave::Preparing);
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api.export_schema(&token, EXPORT_MAJOR).await {
                Ok(bytes) => save.set(SchemaSave::Ready {
                    file: schema_file(EXPORT_MAJOR),
                    href: save_href(&bytes),
                }),
                Err(refused) => save.set(SchemaSave::Failed(failure_text(l, &refused.failure))),
            }
        });
    };
    rsx! { SchemaDownload { lang: l, major: EXPORT_MAJOR, save: save(), on_fetch: fetch } }
}
