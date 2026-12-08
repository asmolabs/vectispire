//! The rule sets: the coverage banner, the sets uploaded, an upload, and the activation — **the
//! destructive gesture**, offered only after its impact is shown, and sent with exactly the loss shown
//! (`acceptLosing`): a backlog that grew meanwhile is refused by the server and read again here.
//! Governance readers see; security leads upload and activate (`Role::can_write_governance`).

use super::failure_text;
use super::words::day;
use crate::api::{Api, ApiFailure};
use crate::app::use_lang;
use crate::i18n::configuration::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::role::Role;
use vectispire_domain::rule_set::{
    Coverage, CoverageState, RuleSetSummary, TriageImpact, UploadRequest, UploadedFile,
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

/// The sets — a pure component. `writes` decides whether the activation is offered.
#[component]
pub fn RuleSetTable(
    lang: Lang,
    rows: Vec<RuleSetSummary>,
    writes: bool,
    on_preview: EventHandler<RuleSetSummary>,
) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { {Words::RuleSetsNone.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Words::RuleSetsColName.get(l)} }
                    th { {Words::RuleSetsColRules.get(l)} }
                    th { {Words::RuleSetsColFiles.get(l)} }
                    th { {Words::RuleSetsColHash.get(l)} }
                    th { {Words::RuleSetsColUploaded.get(l)} }
                    th { {Words::RuleSetsColState.get(l)} }
                    if writes { th {} }
                } }
                tbody {
                    for set in rows {
                        tr { key: "{set.id}",
                            td { "{set.name}" }
                            td { "{set.rule_count}" }
                            td { "{set.file_count}" }
                            td { code { {set.content_hash.chars().take(12).collect::<String>()} } }
                            td { {day(set.uploaded_at)} br {} small { {set.uploaded_by.clone().unwrap_or_default()} } }
                            td { {if set.active { Words::RuleSetsActive.get(l) } else { Words::RuleSetsInactive.get(l) }} }
                            if writes {
                                td {
                                    if !set.active {
                                        button { r#type: "button",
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
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let writes = session()
        .and_then(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let mut sets = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.rule_sets(&token).await }
        }
    });
    let mut coverage = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.rule_coverage(&token).await.ok() }
        }
    });
    let mut pending = use_signal(|| None::<Pending>);
    let mut note = use_signal(String::new);
    let mut name = use_signal(String::new);
    let mut files = use_signal(Vec::<UploadedFile>::new);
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
            };
            spawn(async move {
                match api.upload_rule_set(&token(), &request).await {
                    Ok(uploaded) => {
                        error.set(None);
                        notice.set(Some(fill(
                            Words::RuleSetsUploaded.get(l),
                            &[
                                ("rules", &uploaded.rule_count.to_string()),
                                ("files", &uploaded.file_count.to_string()),
                            ],
                        )));
                        files.set(Vec::new());
                        name.set(String::new());
                        sets.restart();
                    }
                    Err(failure) => error.set(Some(refused(Words::RuleSetsErrorChange, &failure))),
                }
            });
        }
    };

    let any_active = matches!(&*sets.read(), Some(Ok(rows)) if rows.iter().any(|s| s.active));
    rsx! {
        section {
            h1 { {Words::RuleSetsTitle.get(l)} }
            p { class: "subtitle", {Words::RuleSetsSubtitle.get(l)} }
            if let Some(Some(read)) = &*coverage.read() {
                if let Some(line) = coverage_line(l, read) { p { class: "warning", role: "status", "{line}" } }
            }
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
            match &*sets.read() {
                None => rsx! { p { {Words::CommonLoading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", {refused(Words::RuleSetsErrorLoad, failure)} } },
                Some(Ok(rows)) => rsx! { RuleSetTable { lang: l, rows: rows.clone(), writes, on_preview: preview.clone() } },
            }
            if writes && any_active {
                button { r#type: "button", onclick: preview_deactivation, {Words::RuleSetsDeactivate.get(l)} }
            }
            if writes {
                h2 { {Words::RuleSetsUploadTitle.get(l)} }
                p { class: "hint", {Words::RuleSetsUploadHint.get(l)} }
                form { onsubmit: upload,
                    label { {Words::RuleSetsColName.get(l)}
                        input { value: "{name}", required: true, oninput: move |e| name.set(e.value()) } }
                    label { {Words::RuleSetsFiles.get(l)}
                        input { r#type: "file", multiple: true, accept: ".yaml,.yml", onchange: read_files } }
                    if !files().is_empty() {
                        small { {fill(Words::RuleSetsFilesRead.get(l), &[("count", &files().len().to_string())])} }
                    }
                    button { r#type: "submit", disabled: files().is_empty(), {Words::RuleSetsUpload.get(l)} }
                }
                p { class: "hint", {Words::RuleSetsCatalogueUnavailable.get(l)} }
            }
        }
    }
}
