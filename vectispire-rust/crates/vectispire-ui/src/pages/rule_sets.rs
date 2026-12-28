//! The rule sets: the coverage banner, the sets uploaded, an upload, and the activation — **the
//! destructive gesture**, offered only after its impact is shown, and sent with exactly the loss shown
//! (`acceptLosing`): a backlog that grew meanwhile is refused by the server and read again here.
//! Governance readers see; security leads upload, import the upstream catalogue and activate
//! (`Role::can_write_governance`). An upload and an import leave out the audit and low-confidence rules unless
//! asked to keep them, and the notice says how many were left out.

use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::day;
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::configuration::Words;
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use std::collections::BTreeSet;
use vectispire_contracts::role::Role;
use vectispire_contracts::rule_catalogue::{CataloguePreview, CatalogueRequest};
use vectispire_contracts::rule_set::{
    Coverage, CoverageState, RuleSetSummary, TriageImpact, UploadRequest, Uploaded, UploadedFile,
};

/// The banner: nothing to say when every ecosystem is covered — a warning shown when everything is fine
/// loses its meaning, and then the one that matters is invisible too.
#[must_use]
pub fn coverage_line(lang: Lang, coverage: &Coverage) -> Option<String> {
    match coverage.state {
        CoverageState::Unconfigured => {
            Some(Words::RuleSetsCoverageUnconfigured.get(lang).to_owned())
        }
        CoverageState::Partial => Some(fill(
            Words::RuleSetsCoveragePartial.get(lang),
            &[("ecosystems", &coverage.uncovered.join(", "))],
        )),
        CoverageState::Covered => None,
    }
}

/// What a change costs, in the reader's language.
#[must_use]
pub fn impact_line(lang: Lang, impact: &TriageImpact) -> String {
    fill(
        Words::RuleSetsImpact.get(lang),
        &[
            ("affected", &impact.affected_issues.to_string()),
            (
                "rules",
                &if impact.losing_issues.is_empty() {
                    "—".to_owned()
                } else {
                    impact.losing_issues.join(", ")
                },
            ),
            ("added", &impact.added_rules.to_string()),
            ("removed", &impact.removed_rules.to_string()),
        ],
    )
}

/// What an upload or an import stored, and what the filters left out of it.
#[must_use]
pub fn uploaded_line(lang: Lang, uploaded: &Uploaded) -> String {
    let rules = uploaded.rule_count.to_string();
    let files = uploaded.file_count.to_string();
    if uploaded.audit_rules_left_out == 0 && uploaded.low_confidence_rules_left_out == 0 {
        return fill(
            Words::RuleSetsUploaded.get(lang),
            &[("rules", &rules), ("files", &files)],
        );
    }
    fill(
        Words::RuleSetsUploadedLeftOut.get(lang),
        &[
            ("rules", &rules),
            ("files", &files),
            ("audit", &uploaded.audit_rules_left_out.to_string()),
            ("low", &uploaded.low_confidence_rules_left_out.to_string()),
        ],
    )
}

/// The sets — a pure component. `writes` decides whether the activation is offered.
#[component]
pub fn RuleSetTable(
    lang: Lang,
    rows: Vec<RuleSetSummary>,
    writes: bool,
    on_preview: EventHandler<RuleSetSummary>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "rules" => SortKey::number(Some(i64::from(row.rule_count))),
        "files" => SortKey::number(Some(i64::from(row.file_count))),
        "hash" => SortKey::text(&row.content_hash),
        "uploaded" => SortKey::instant(Some(row.uploaded_at)),
        "state" => SortKey::text(if row.active {
            Words::RuleSetsActive.get(l)
        } else {
            Words::RuleSetsInactive.get(l)
        }),
        _ => SortKey::text(&row.name),
    });
    rsx! {
        if rows.is_empty() {
            p { {Words::RuleSetsNone.get(l)} }
        } else {
            div { class: "table-scroll card flush",
            table { class: "rule-sets",
                thead { tr {
                    SortHeader { table, column: "name", label: Words::RuleSetsColName.get(l) }
                    SortHeader { table, column: "rules", label: Words::RuleSetsColRules.get(l) }
                    SortHeader { table, column: "files", label: Words::RuleSetsColFiles.get(l) }
                    SortHeader { table, column: "hash", label: Words::RuleSetsColHash.get(l) }
                    SortHeader { table, column: "uploaded", label: Words::RuleSetsColUploaded.get(l) }
                    SortHeader { table, column: "state", label: Words::RuleSetsColState.get(l) }
                    if writes { th {} }
                } }
                tbody {
                    for set in rows {
                        tr { key: "{set.id}",
                            td { strong { "{set.name}" } }
                            td { class: "num", "{set.rule_count}" }
                            td { class: "num", "{set.file_count}" }
                            td { code { title: "{set.content_hash}", {set.content_hash.chars().take(12).collect::<String>()} } }
                            td { {day(set.uploaded_at)} br {} small { class: "muted", {set.uploaded_by.clone().unwrap_or_default()} } }
                            td { span { class: if set.active { "tag verdict-passing" } else { "tag" },
                                {if set.active { Words::RuleSetsActive.get(l) } else { Words::RuleSetsInactive.get(l) }} } }
                            if writes {
                                td {
                                    if !set.active {
                                        button { r#type: "button", class: "secondary",
                                            onclick: { let s = set.clone(); move |_| on_preview.call(s.clone()) },
                                            {Words::RuleSetsPreview.get(l)} }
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

/// A change waiting for its confirmation: a set's activation, or the return to the bundled rules.
#[derive(Debug, Clone, PartialEq)]
enum Pending {
    Activate(RuleSetSummary, TriageImpact),
    Deactivate(TriageImpact),
}

#[component]
pub fn RuleSets() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let writes = session()
        .map(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let mut sets = use_api(move |api, token| async move { api.rule_sets(&token).await });
    let mut coverage = use_api(move |api, token| async move { api.rule_coverage(&token).await });
    let mut pending = use_signal(|| None::<Pending>);
    let mut note = use_signal(String::new);
    let mut name = use_signal(String::new);
    let mut files = use_signal(Vec::<UploadedFile>::new);
    let mut keep_all = use_signal(|| false);
    let mut catalogue = use_signal(|| None::<CataloguePreview>);
    let mut reading = use_signal(|| false);
    let mut chosen = use_signal(BTreeSet::<String>::new);
    let mut with_gitleaks = use_signal(|| false);
    let mut with_audit = use_signal(|| false);
    let mut with_low = use_signal(|| false);
    let mut accepted = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let refused = move |what: Words, failure: &ApiFailure| {
        format!("{} {}", what.get(l), failure_text(l, failure))
    };

    let preview = {
        let api = api.clone();
        move |set: RuleSetSummary| {
            let api = api.clone();
            spawn(async move {
                match api.activation_impact(&token(), set.id).await {
                    Ok(impact) => pending.set(Some(Pending::Activate(set, impact))),
                    Err(failure) => error.set(Some(refused(Words::RuleSetsErrorChange, &failure))),
                }
            });
        }
    };
    let preview_deactivation = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            spawn(async move {
                match api.deactivation_impact(&token()).await {
                    Ok(impact) => pending.set(Some(Pending::Deactivate(impact))),
                    Err(failure) => error.set(Some(refused(Words::RuleSetsErrorChange, &failure))),
                }
            });
        }
    };
    let confirm = {
        let api = api.clone();
        move |_| {
            let Some(change) = pending() else { return };
            pending.set(None);
            let api = api.clone();
            let shown = note();
            spawn(async move {
                let outcome = match &change {
                    Pending::Activate(set, impact) => api
                        .activate_rule_set(
                            &token(),
                            set.id,
                            Some(&shown)
                                .filter(|n| !n.trim().is_empty())
                                .map(String::as_str),
                            impact.affected_issues,
                        )
                        .await
                        .map(|_| Words::RuleSetsActivated),
                    Pending::Deactivate(impact) => api
                        .deactivate_rule_sets(&token(), impact.affected_issues)
                        .await
                        .map(|_| Words::RuleSetsDeactivated),
                };
                match outcome {
                    Ok(done) => {
                        error.set(None);
                        notice.set(Some(done.get(l).to_owned()));
                        note.set(String::new());
                    }
                    Err(failure) => error.set(Some(refused(Words::RuleSetsErrorChange, &failure))),
                }
                sets.restart();
                coverage.restart();
            });
        }
    };
    let read_files = move |event: FormEvent| {
        let picked = event.files();
        spawn(async move {
            let mut read = Vec::new();
            for file in picked {
                if let Ok(content) = file.read_string().await {
                    read.push(UploadedFile {
                        name: Some(file.name()),
                        content: Some(content),
                    });
                }
            }
            files.set(read);
        });
    };
    let upload = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let api = api.clone();
            let request = UploadRequest {
                name: Some(name()),
                files: Some(files()),
                include_audit_rules: Some(keep_all()),
                include_low_confidence_rules: Some(keep_all()),
            };
            spawn(async move {
                match api.upload_rule_set(&token(), &request).await {
                    Ok(uploaded) => {
                        error.set(None);
                        notice.set(Some(uploaded_line(l, &uploaded)));
                        files.set(Vec::new());
                        name.set(String::new());
                        sets.restart();
                    }
                    Err(failure) => error.set(Some(refused(Words::RuleSetsErrorChange, &failure))),
                }
            });
        }
    };

    let read_catalogue = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            reading.set(true);
            spawn(async move {
                match api.rule_catalogue(&token()).await {
                    Ok(preview) => {
                        error.set(None);
                        chosen.set(BTreeSet::new());
                        accepted.set(false);
                        catalogue.set(Some(preview));
                    }
                    Err(failure) => error.set(Some(refused(Words::RuleSetsErrorChange, &failure))),
                }
                reading.set(false);
            });
        }
    };
    let import = {
        let api = api.clone();
        move |event: FormEvent| {
            event.prevent_default();
            let Some(preview) = catalogue() else { return };
            let api = api.clone();
            // The digest of the licence shown, carried back: the server refuses it if the text changed.
            let request = CatalogueRequest {
                commit: Some(preview.commit.clone()),
                languages: Some(chosen().into_iter().collect()),
                licence_sha256: Some(preview.licence_sha256.clone()),
                include_gitleaks_duplicates: Some(with_gitleaks()),
                include_audit_rules: Some(with_audit()),
                include_low_confidence_rules: Some(with_low()),
            };
            reading.set(true);
            spawn(async move {
                match api.import_rule_catalogue(&token(), &request).await {
                    Ok(uploaded) => {
                        error.set(None);
                        notice.set(Some(uploaded_line(l, &uploaded)));
                        catalogue.set(None);
                        sets.restart();
                    }
                    Err(failure) => error.set(Some(refused(Words::RuleSetsErrorChange, &failure))),
                }
                reading.set(false);
            });
        }
    };

    let any_active = sets
        .loaded()
        .is_some_and(|rows| rows.iter().any(|s| s.active));
    rsx! {
        section { class: "rule-sets-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::RuleSetsTitle.get(l)} }
                    p { class: "subtitle", {Words::RuleSetsSubtitle.get(l)} }
                }
                // Going back to the bundled rules is a page-wide gesture: it sat alone under the table.
                if writes && any_active {
                    div { class: "head-actions",
                        button { r#type: "button", class: "secondary", onclick: preview_deactivation, {Words::RuleSetsDeactivate.get(l)} }
                    }
                }
            }
            // The coverage warns when rules are missing: a failure to read it must not read as "nothing to warn".
            {Loaded::of(l, coverage).pending(rsx! {}).show(|read| rsx! {
                if let Some(line) = coverage_line(l, read) { p { class: "warning", role: "status", "{line}" } }
            })}
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "ok", role: "status", "{message}" } }
            if let Some(change) = pending() {
                super::Dialog { on_cancel: move |()| pending.set(None),
                    p { {impact_line(l, match &change { Pending::Activate(_, i) | Pending::Deactivate(i) => i })} }
                    if matches!(change, Pending::Activate(..)) {
                        label { {Words::RuleSetsNote.get(l)}
                            textarea { value: "{note}", oninput: move |e| note.set(e.value()) } }
                    }
                    div { class: "actions",
                        button { r#type: "button", class: "danger", onclick: confirm.clone(),
                            {if matches!(change, Pending::Activate(..)) { Words::RuleSetsConfirmActivate.get(l) } else { Words::RuleSetsConfirmDeactivate.get(l) }} }
                        button { r#type: "button", onclick: move |_| pending.set(None), {Words::CommonCancel.get(l)} }
                    }
                }
            }
            {Loaded::of(l, sets).worded(|failure| refused(Words::RuleSetsErrorLoad, failure)).show(|rows| rsx! { RuleSetTable { lang: l, rows: rows.clone(), writes, on_preview: preview.clone() } })}
            // The two ways in, side by side as cards: one under the other they read as one long form.
            if writes {
                div { class: "rule-set-sources",
                section { class: "card",
                h2 { {Words::RuleSetsUploadTitle.get(l)} }
                p { class: "hint", {Words::RuleSetsUploadHint.get(l)} }
                form { onsubmit: upload,
                    label { {Words::RuleSetsColName.get(l)}
                        input { value: "{name}", required: true, oninput: move |e| name.set(e.value()) } }
                    label { {Words::RuleSetsFiles.get(l)}
                        input { r#type: "file", multiple: true, accept: ".yaml,.yml", onchange: read_files } }
                    label {
                        input { r#type: "checkbox", checked: keep_all(), onchange: move |e| keep_all.set(e.checked()) }
                        {Words::RuleSetsKeepAll.get(l)}
                    }
                    small { {Words::RuleSetsKeepAllHint.get(l)} }
                    if !files().is_empty() {
                        small { {fill(Words::RuleSetsFilesRead.get(l), &[("count", &files().len().to_string())])} }
                    }
                    button { r#type: "submit", disabled: files().is_empty(), {Words::RuleSetsUpload.get(l)} }
                }
                }
                section { class: "card",
                h2 { {Words::RuleSetsCatalogueTitle.get(l)} }
                p { class: "hint", {Words::RuleSetsCatalogueHint.get(l)} }
                button { r#type: "button", class: "secondary", disabled: reading(), onclick: read_catalogue, {Words::RuleSetsCatalogueRead.get(l)} }
                if let Some(preview) = catalogue() {
                    form { onsubmit: import,
                        p { {fill(Words::RuleSetsCatalogueCommit.get(l), &[("commit", &preview.commit.chars().take(12).collect::<String>()), ("licence", &preview.licence_name)])} }
                        details {
                            summary { {Words::RuleSetsCatalogueLicence.get(l)} }
                            pre { "{preview.licence}" }
                        }
                        fieldset {
                            for (language, count) in preview.languages.clone() {
                                label { key: "{language}",
                                    input { r#type: "checkbox", checked: chosen().contains(&language),
                                        onchange: { let language = language.clone(); move |e: FormEvent| {
                                            let mut now = chosen();
                                            if e.checked() { now.insert(language.clone()); } else { now.remove(&language); }
                                            chosen.set(now);
                                        } } }
                                    {fill(Words::RuleSetsCatalogueLanguage.get(l), &[
                                        ("language", &language),
                                        ("files", &count.to_string()),
                                        ("audit", &preview.audit_rules.get(&language).copied().unwrap_or(0).to_string()),
                                        ("low", &preview.low_confidence_rules.get(&language).copied().unwrap_or(0).to_string()),
                                    ])}
                                }
                            }
                        }
                        label { input { r#type: "checkbox", checked: with_gitleaks(), onchange: move |e| with_gitleaks.set(e.checked()) }
                            {fill(Words::RuleSetsCatalogueGitleaks.get(l), &[("count", &preview.gitleaks_duplicates.to_string())])} }
                        label { input { r#type: "checkbox", checked: with_audit(), onchange: move |e| with_audit.set(e.checked()) }
                            {Words::RuleSetsCatalogueAudit.get(l)} }
                        label { input { r#type: "checkbox", checked: with_low(), onchange: move |e| with_low.set(e.checked()) }
                            {Words::RuleSetsCatalogueLow.get(l)} }
                        label { input { r#type: "checkbox", required: true, checked: accepted(), onchange: move |e| accepted.set(e.checked()) }
                            {Words::RuleSetsCatalogueAccept.get(l)} }
                        button { r#type: "submit", disabled: reading() || chosen().is_empty() || !accepted(), {Words::RuleSetsCatalogueImport.get(l)} }
                    }
                }
                }
                }
            }
        }
    }
}
