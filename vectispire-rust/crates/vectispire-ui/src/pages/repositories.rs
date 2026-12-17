//! The repositories the caller sees — the server narrows the list. An administrator files one, changes
//! it, has it scanned (or every one at once) and deletes it, after a confirmation saying what goes with it.
//! A reader opens from its row a repository's latest SBOM, the reports its CI deposited (coverage, tests,
//! SARIF), the pipeline snippets that gate on it, and its public badge — published or revoked by whoever
//! triages. Each tool opens in a panel above the table, one at a time, rather than a dialog over it.

use super::Confirm;
use super::failure_text;
use super::targets::{
    ProjectFiling, RepositoryDraft, RepositoryForm, RepositoryTable, TargetAction, deletion_body,
};
use super::{Loaded, LoadedValue, ScanAll, use_api};
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Text, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::target::ScanTarget;
use vectispire_contracts::target_admin::CredentialChoices;
use vectispire_kernel::ids::RepositoryId;

/// The form open on the page: a new repository, or one being changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Editing {
    New,
    Existing(i64),
}

#[component]
pub fn Repositories() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let administers = session().is_some_and(|s| s.can_administer());
    let token = move || Bearer::of(&session());
    let mut list = use_api(move |api, token| async move { api.repositories(&token).await });
    // Asked only of an administrator, who alone may attach one; never a secret in it.
    let choices = use_api(move |api, token| async move {
        if administers {
            api.credential_choices(&token).await
        } else {
            Ok(CredentialChoices::default())
        }
    });
    let mut editing = use_signal(|| None::<Editing>);
    let mut draft = use_signal(RepositoryDraft::default);
    let mut confirming = use_signal(|| None::<i64>);
    // The projects a target may be filed into, asked only of an administrator.
    let projects = use_api(move |api, token| async move {
        if administers {
            api.projects(&token).await
        } else {
            Ok(Vec::new())
        }
    });
    let mut filing = use_signal(|| None::<i64>);
    let mut exporting = use_signal(|| None::<i64>);
    let mut sbom = use_signal(|| None::<i64>);
    // One tool panel at a time, under the table's title: imports, CI/CD or badge.
    let mut tool = use_signal(|| None::<TargetAction>);
    let mut scan_all = use_signal(|| None::<ScanAll>);
    let mut scanning_all = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let rows = list
        .read()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .cloned()
        .unwrap_or_default();
    // The table names a credential by its id until the names are read; the form waits for them, or says why
    // they could not be — an empty list would read as "no credential to attach".
    let choices_now = choices.loaded().unwrap_or_default();

    let submit = {
        let api = api.clone();
        move |()| {
            let Some(mode) = editing() else { return };
            let request = match draft().request(matches!(mode, Editing::Existing(_))) {
                Ok(request) => request,
                Err(text) => {
                    error.set(Some(text.get(l).to_owned()));
                    return;
                }
            };
            let api = api.clone();
            spawn(async move {
                let outcome = match mode {
                    Editing::New => api.create_repository(&token(), &request).await,
                    Editing::Existing(id) => api.change_repository(&token(), id, &request).await,
                };
                match outcome {
                    Ok(_) => {
                        error.set(None);
                        editing.set(None);
                        list.restart();
                    }
                    Err(failure) => {
                        let what = match mode {
                            Editing::New => Text::RepositoriesErrorAdd,
                            Editing::Existing(_) => Text::RepositoriesErrorSave,
                        };
                        error.set(Some(format!(
                            "{} {}",
                            what.get(l),
                            failure_text(l, &failure)
                        )));
                    }
                }
            });
        }
    };

    let act = {
        let api = api.clone();
        let rows = rows.clone();
        move |action: TargetAction| {
            notice.set(None);
            match action {
                TargetAction::Edit(id) => {
                    if let Some(row) = rows.iter().find(|r| r.id == id) {
                        draft.set(RepositoryDraft::from(row));
                        editing.set(Some(Editing::Existing(id)));
                    }
                }
                TargetAction::Delete(id) => confirming.set(Some(id)),
                TargetAction::File(id) => filing.set(Some(id)),
                TargetAction::Export(id) => exporting.set(Some(id)),
                TargetAction::Sbom(id) => sbom.set(Some(id)),
                TargetAction::Imports(_) | TargetAction::Cicd(_) | TargetAction::Badge(_) => {
                    tool.set(Some(action));
                }
                TargetAction::Apis(id) => {
                    navigator().push(Route::RepositoryApisPage { id });
                }
                TargetAction::Owasp(id) => {
                    navigator().push(Route::OwaspReport { id });
                }
                TargetAction::Scan(id) => {
                    let name = rows
                        .iter()
                        .find(|r| r.id == id)
                        .map(|r| r.display_name.clone())
                        .unwrap_or_default();
                    let api = api.clone();
                    spawn(async move {
                        match api.scan_repository(&token(), id).await {
                            Ok(_) => {
                                error.set(None);
                                notice.set(Some(fill(
                                    Text::RepositoriesScanQueued.get(l),
                                    &[("name", &name)],
                                )));
                                list.restart();
                            }
                            Err(failure) => error.set(Some(format!(
                                "{} {}",
                                Text::RepositoriesErrorScan.get(l),
                                failure_text(l, &failure)
                            ))),
                        }
                    });
                }
            }
        }
    };

    // Into a project (`Some`), or out of the one it is in (`None` after the project left).
    let refile = {
        let api = api.clone();
        move |(id, project, into, name): (i64, i64, bool, String)| {
            filing.set(None);
            let api = api.clone();
            let project_name = projects
                .loaded()
                .and_then(|all| all.into_iter().find(|p| p.id == project).map(|p| p.name))
                .unwrap_or_default();
            spawn(async move {
                let target = ScanTarget::Repository(RepositoryId(id));
                let outcome = if into {
                    api.file_into_project(&token(), project, target).await
                } else {
                    api.remove_from_project(&token(), project, target).await
                };
                match outcome {
                    Ok(()) => {
                        error.set(None);
                        notice.set(Some(if into {
                            fill(
                                Text::FilingDone.get(l),
                                &[("name", &name), ("project", &project_name)],
                            )
                        } else {
                            fill(Text::FilingRemoved.get(l), &[("name", &name)])
                        }));
                        list.restart();
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        Text::FilingError.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };

    let delete = {
        let api = api.clone();
        move |id: i64| {
            confirming.set(None);
            let api = api.clone();
            spawn(async move {
                match api.delete_repository(&token(), id).await {
                    Ok(()) => {
                        error.set(None);
                        list.restart();
                    }
                    Err(failure) => error.set(Some(format!(
                        "{} {}",
                        Text::RepositoriesErrorDelete.get(l),
                        failure_text(l, &failure)
                    ))),
                }
            });
        }
    };

    // Every repository the reader sees, one request each and one after the other, as Angular did: the server has
    // no "scan everything" route, and a refusal of one (already queued, no agent for its tier) is said by name
    // rather than stopping the rest.
    let scan_everything = {
        let api = api.clone();
        let rows = rows.clone();
        move |_| {
            let api = api.clone();
            let rows = rows.clone();
            scanning_all.set(true);
            scan_all.set(None);
            notice.set(None);
            spawn(async move {
                let mut outcome = ScanAll::default();
                for row in &rows {
                    match api.scan_repository(&token(), row.id).await {
                        Ok(_) => outcome.queued.push(row.display_name.clone()),
                        Err(failure) => outcome
                            .refused
                            .push((row.display_name.clone(), failure_text(l, &failure))),
                    }
                }
                if outcome.queued.is_empty() && !outcome.refused.is_empty() {
                    error.set(Some(ProjectWords::ScanAllError.get(l).to_owned()));
                } else {
                    error.set(None);
                }
                scan_all.set(Some(outcome));
                scanning_all.set(false);
                list.restart();
            });
        }
    };
    let tool_row = tool().and_then(|action| {
        let id = match action {
            TargetAction::Imports(id) | TargetAction::Cicd(id) | TargetAction::Badge(id) => id,
            _ => return None,
        };
        rows.iter()
            .find(|r| r.id == id)
            .map(|r| (action, id, r.display_name.clone()))
    });

    rsx! {
        section { class: "repositories-page",
            // The page's two gestures in its head, as on every other list: they sat under the title, left-aligned.
            div { class: "page-head with-action",
                div { h1 { {Text::RepositoriesTitle.get(l)} } }
                if administers {
                    div { class: "head-actions",
                        if !rows.is_empty() {
                            button { r#type: "button", class: "secondary", disabled: scanning_all(), onclick: scan_everything,
                                {if scanning_all() { ProjectWords::ScanAllRunning } else { ProjectWords::ScanAllBtn }.get(l)}
                            }
                        }
                        button { r#type: "button",
                            onclick: move |_| { draft.set(RepositoryDraft::default()); editing.set(Some(Editing::New)); },
                            {Text::RepositoriesAddBtn.get(l)}
                        }
                    }
                }
            }
            if let Some(outcome) = scan_all() {
                if !outcome.queued.is_empty() || !outcome.refused.is_empty() {
                    div { role: "status",
                        p { class: if outcome.refused.is_empty() { "notice" } else { "warning" }, {outcome.summary(l)} }
                        if !outcome.refused.is_empty() {
                            ul { for (name, why) in outcome.refused.iter() { li { key: "{name}", strong { "{name}" } " — {why}" } } }
                        }
                    }
                }
            }
            if let Some((action, id, name)) = tool_row {
                match action {
                    TargetAction::Imports(_) => rsx! { super::ImportsPanel { key: "i{id}", lang: l, repository: id, name, on_close: move |()| tool.set(None) } },
                    TargetAction::Cicd(_) => rsx! { super::CicdPanel { key: "c{id}", lang: l, repository: id, name, on_close: move |()| tool.set(None) } },
                    _ => rsx! { super::BadgePanel { key: "b{id}", lang: l, repository: id, name, on_close: move |()| tool.set(None) } },
                }
            }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            if let Some(message) = notice() { p { class: "notice", role: "status", "{message}" } }
            if let Some(mode) = editing() {
                super::Dialog { label: Text::RepositoriesAddBtn.get(l).to_owned(), class: "form-dialog",
                    on_cancel: move |()| { editing.set(None); error.set(None); },
                    // Shown here too: the page's own line sits behind the dialog.
                    if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
                    {Loaded::of(l, choices).show(|read| rsx! {
                    RepositoryForm { lang: l, draft: draft(), choices: read.clone(),
                        editing: matches!(mode, Editing::Existing(_)),
                        on_change: move |next| draft.set(next),
                        on_submit: submit.clone(),
                        on_cancel: move |()| { editing.set(None); error.set(None); },
                    }
                    })}
                }
            }
            if let Some(id) = exporting() {
                if let Some(row) = rows.iter().find(|r| r.id == id) {
                    super::TargetExports { key: "{id}", lang: l,
                        target: ScanTarget::Repository(RepositoryId(id)),
                        name: row.display_name.clone(),
                        on_close: move |()| exporting.set(None) }
                }
            }
            if let Some(id) = sbom() {
                if let Some(row) = rows.iter().find(|r| r.id == id) {
                    super::LatestSbomPanel { key: "{id}", lang: l, repository: id,
                        name: row.display_name.clone(),
                        on_close: move |()| sbom.set(None) }
                }
            }
            if let Some(id) = filing() {
                if let Some(row) = rows.iter().find(|r| r.id == id) {
                    {Loaded::of(l, projects).show(|all| rsx! {
                    ProjectFiling { lang: l, name: row.display_name.clone(), current: row.project_id,
                        current_name: row.project_name.clone(),
                        projects: all.clone(),
                        on_file: { let mut refile = refile.clone(); let name = row.display_name.clone(); move |project| refile((id, project, true, name.clone())) },
                        on_remove: { let mut refile = refile.clone(); let name = row.display_name.clone(); move |project| refile((id, project, false, name.clone())) },
                        on_cancel: move |()| filing.set(None),
                    }
                    })}
                }
            }
            if let Some(id) = confirming() {
                if let Some(row) = rows.iter().find(|r| r.id == id) {
                    Confirm { lang: l,
                        question: Text::RepositoriesDeleteConfirm.get(l).to_owned(),
                        consequence: deletion_body(l, &row.display_name, row.open_issues),
                        action: Text::CommonDelete.get(l).to_owned(),
                        on_confirm: { let mut delete = delete.clone(); move |()| delete(id) },
                        on_cancel: move |()| confirming.set(None),
                    }
                }
            }
            {Loaded::of(l, list).lead(Text::RepositoriesErrorLoad.get(l)).show(|rows| rsx! {
                    RepositoryTable { lang: l, rows: rows.clone(), choices: choices_now.clone(), administers, on_action: act.clone() }
                })}
            if administers { super::Duplicates {} }
        }
    }
}
