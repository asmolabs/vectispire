//! The backlog list, side preview, bulk selection and main [`Issues`] screen.

use super::super::words::{day, finding_type, severity, triage_status};
use super::super::{LoadFailed, Loaded, LoadedValue, load_failure, restart_if_failed, use_api};
use super::filters::{Filters, View, scope_choices, target_choices};
use super::{
    Deciding, IssueAction, PAGE, TriageDraft, TriageForm, deadline_cell, refused, triage_cell,
};
use crate::api::{Api, BacklogFilter};
use crate::app::{Route, use_lang};
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::issue_view::BacklogEntry;
use vectispire_contracts::target::TargetKind;
use vectispire_contracts::triage::{BulkTriageRequest, TriageRequest};
use vectispire_kernel::lenient::Lenient;

/// One row of the page beside the table, from what the page read — what it is, where, its deadline and its
/// triage — with the way to the whole issue and, for whoever decides, the decision. A pure component.
#[component]
pub fn IssuePreview(
    lang: Lang,
    entry: BacklogEntry,
    can_triage: bool,
    can_approve: bool,
    on_close: EventHandler<()>,
    on_triage: EventHandler<i64>,
    /// The whole issue, as the table's identifier opens it.
    on_open: EventHandler<i64>,
) -> Element {
    let l = lang;
    let issue = &entry.issue;
    let id = issue.id;
    let name = issue
        .identifier
        .clone()
        .unwrap_or_else(|| finding_type(l, issue.kind.as_str()));
    let level = issue
        .severity
        .as_ref()
        .map(Lenient::as_str)
        .unwrap_or_default();
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    rsx! {
        aside { id: "issue-preview", class: "preview", tabindex: "-1",
            aria_label: Text::IssuesPreviewLabel.get(l),
            onkeydown: move |event: KeyboardEvent| {
                if event.key() == Key::Escape {
                    on_close.call(());
                }
            },
            div { class: "preview-head",
                h2 { "{name}" }
                button { r#type: "button", class: "secondary icon-only", aria_label: Text::IssuesPreviewClose.get(l),
                    onclick: move |_| on_close.call(()), "\u{00D7}" }
            }
            p { class: "preview-tags",
                span { class: "tag severity-{level}", {severity(l, issue.severity.as_ref().map(Lenient::as_str))} }
                if issue.is_kev { " " span { class: "tag kev", "KEV" } }
                " " span { class: "tag triage-{issue.triage_status}", {triage_status(l, issue.triage_status.as_str())} }
            }
            if let Some(description) = &issue.description {
                p { class: "preview-description", "{description}" }
            }
            dl { class: "facts",
                dt { {Text::IssuesColTarget.get(l)} }
                dd { "{entry.target_name}" }
                dt { {Text::IssuesComponent.get(l)} }
                dd {
                    {issue.package_name.clone().unwrap_or_else(|| "—".to_owned())}
                    if let Some(version) = &issue.package_version { span { class: "muted", " {version}" } }
                }
                dt { "Fix" }
                dd { {issue.fix_versions.clone().unwrap_or_else(|| Text::IssuesFixNonePublished.get(l).to_owned())} }
                if let Some(score) = issue.cvss_score {
                    dt { {Text::IssuesCvss.get(l)} } dd { "{score}" }
                }
                if let Some(score) = issue.epss_score {
                    dt { {Text::IssuesEpss.get(l)} } dd { "{score}" }
                }
                dt { {Text::IssuesColDeadline.get(l)} }
                dd { class: "deadline-cell",
                    if entry.sla_state.is_none() { "—" }
                    {deadline_cell(l, &entry)}
                }
                dt { {Text::IssuesFirstSeen.get(l)} }
                dd { {day(issue.first_seen_at)} }
            }
            div { class: "preview-actions",
                a { href: "/issues/{id}", class: "button",
                    onclick: move |event: MouseEvent| { event.prevent_default(); on_open.call(id); },
                    {Text::IssuesOpenIssue.get(l)} }
                if can_triage {
                    button { r#type: "button", class: "secondary", onclick: move |_| on_triage.call(id), {action.get(l)} }
                }
            }
        }
    }
}

/// The backlog's table — a pure component, rendered in the tests without a server.
#[component]
pub fn IssueTable(
    lang: Lang,
    rows: Vec<BacklogEntry>,
    selected: Vec<i64>,
    can_triage: bool,
    can_approve: bool,
    on_action: EventHandler<IssueAction>,
    /// The row shown in the side preview, marked in the table.
    #[props(default)]
    previewed: Option<i64>,
) -> Element {
    let l = lang;
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    let all_ticked = !rows.is_empty() && rows.iter().all(|r| selected.contains(&r.issue.id));
    rsx! {
        div { class: "table-scroll",
            table {
                thead { tr {
                    if can_triage {
                        th { input { r#type: "checkbox", checked: all_ticked,
                            aria_label: Text::IssuesAriaSelectPage.get(l),
                            onchange: move |_| on_action.call(IssueAction::TogglePage) } }
                    }
                    th { {Text::IssuesColIssue.get(l)} }
                    th { {Text::IssuesColType.get(l)} }
                    th { {Text::IssuesColTool.get(l)} }
                    th { {Text::IssuesColTarget.get(l)} }
                    th { {Text::IssuesFilterSeverity.get(l)} }
                    th { {Text::IssuesComponent.get(l)} }
                    th { {Text::IssuesColHistory.get(l)} }
                    th { {Text::IssuesColDeadline.get(l)} }
                    th { {Text::IssuesColTriage.get(l)} }
                    th {}
                } }
                tbody {
                    if rows.is_empty() {
                        tr { td { colspan: "11", class: "empty", {Text::IssuesEmptyFiltered.get(l)} } }
                    }
                    for entry in rows.iter().cloned() {
                        tr { key: "{entry.issue.id}", class: if previewed == Some(entry.issue.id) { "previewed" } else { "" },
                            {
                                let issue = entry.issue.clone();
                                let id = issue.id;
                                let name = issue.identifier.clone().unwrap_or_else(|| Text::IssuesThisIssue.get(l).to_owned());
                                rsx! {
                                    if can_triage {
                                        td { input { r#type: "checkbox", checked: selected.contains(&id),
                                            aria_label: fill(Text::IssuesAriaSelect.get(l), &[("name", &name)]),
                                            onchange: move |_| on_action.call(IssueAction::Toggle(id)) } }
                                    }
                                    td {
                                        a { href: "/issues/{id}",
                                            onclick: move |event: MouseEvent| { event.prevent_default(); on_action.call(IssueAction::Open(id)); },
                                            {issue.identifier.clone().unwrap_or_else(|| "—".to_owned())} }
                                        if issue.is_kev { " " span { class: "tag kev", "KEV" } }
                                        div { class: "muted path", {issue.file_path.clone().unwrap_or_else(|| "—".to_owned())} }
                                    }
                                    td { {finding_type(l, issue.kind.as_str())} }
                                    td { {issue.detected_by().unwrap_or("—").to_owned()} }
                                    td {
                                        div { "{entry.target_name}" }
                                        small { class: "muted",
                                            {if entry.target_kind == TargetKind::Container { Text::IssuesKindImage.get(l) } else { Text::IssuesKindRepository.get(l) }} }
                                    }
                                    td { span { class: "tag severity-{issue.severity.as_ref().map(Lenient::as_str).unwrap_or_default()}", {severity(l, issue.severity.as_ref().map(Lenient::as_str))} } }
                                    td {
                                        {issue.package_name.clone().unwrap_or_else(|| "—".to_owned())}
                                        if let Some(version) = &issue.package_version { span { class: "muted", " {version}" } }
                                    }
                                    td { class: "muted", {fill(Text::IssuesSeenTimes.get(l), &[("count", &issue.times_seen.to_string())])} }
                                    td { class: "deadline-cell", {deadline_cell(l, &entry)} }
                                    td { {triage_cell(l, &issue)} }
                                    td { class: "row-actions",
                                        button { r#type: "button", class: "secondary", "data-preview": "{id}",
                                            aria_label: fill(Text::IssuesPreviewOf.get(l), &[("name", &name)]),
                                            aria_pressed: if previewed == Some(id) { "true" } else { "false" },
                                            onclick: move |_| on_action.call(IssueAction::Preview(id)),
                                            {Text::IssuesPreview.get(l)} }
                                        if can_triage {
                                            button { r#type: "button", onclick: move |_| on_action.call(IssueAction::Triage(id)), {action.get(l)} }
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

/// The backlog. **Its filter is its address** (`backlog_url`): read from the route, and every control rewrites the
/// route rather than the filter — so a link, a copied address and the back button all land on the list they name.
#[component]
pub fn Issues(query: BacklogFilter) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let navigator = use_navigator();
    let token = move || Bearer::of(&session());
    let can_triage = session().is_some_and(|s| s.can_triage());
    let can_approve = session().is_some_and(|s| s.can_approve_triage());
    let query = query.normalized();
    let mut filter = use_signal(|| query.clone());
    let mut offset = use_signal(|| 0_u32);
    let mut selected = use_signal(Vec::<i64>::new);
    let mut deciding = use_signal(|| None::<Deciding>);
    let mut previewing = use_signal(|| None::<i64>);
    let mut error = use_signal(|| None::<String>);
    use_effect(use_reactive!(|query| {
        if *filter.peek() != query {
            selected.set(Vec::new());
            previewing.set(None);
            offset.set(0);
            filter.set(query);
        }
    }));
    let mut page = use_api(move |api, token| {
        let (filter, offset) = (filter(), offset());
        async move { api.issues(&token, &filter, PAGE, offset).await }
    });
    let tools = use_api(move |api, token| async move { api.issue_tools(&token).await });
    let repositories = use_api(move |api, token| async move { api.repositories(&token).await });
    let containers = use_api(move |api, token| async move { api.containers(&token).await });
    let tree = use_api(move |api, token| async move { api.solution_tree(&token).await });
    let (rows, total) = page
        .loaded()
        .map_or_else(|| (Vec::new(), 0), |found| (found.items, found.total));

    let act = {
        let rows = rows.clone();
        move |action: IssueAction| match action {
            IssueAction::Open(id) => {
                navigator.push(Route::IssueDetail { id });
            }
            IssueAction::Toggle(id) => {
                let mut ticked = selected();
                if let Some(at) = ticked.iter().position(|t| *t == id) {
                    ticked.remove(at);
                } else {
                    ticked.push(id);
                }
                selected.set(ticked);
            }
            IssueAction::TogglePage => {
                let page: Vec<i64> = rows.iter().map(|r| r.issue.id).collect();
                let all = page.iter().all(|id| selected().contains(id));
                selected.set(if all { Vec::new() } else { page });
            }
            IssueAction::Triage(id) => {
                error.set(None);
                deciding.set(
                    rows.iter()
                        .find(|r| r.issue.id == id)
                        .map(|r| Deciding::One(Box::new(r.issue.clone()))),
                );
            }
            IssueAction::Preview(id) => {
                let open = previewing() != Some(id);
                previewing.set(open.then_some(id));
            }
        }
    };
    use_effect(move || {
        if previewing().is_some() {
            crate::page::focus_selector("#issue-preview");
        }
    });
    let preview = previewing().and_then(|id| rows.iter().find(|r| r.issue.id == id).cloned());
    let close_preview = move |()| {
        if let Some(id) = previewing() {
            previewing.set(None);
            crate::page::focus_selector(&format!("button[data-preview=\"{id}\"]"));
        }
    };

    let submit = {
        let api = api.clone();
        move |request: TriageRequest| {
            let api = api.clone();
            let target = deciding();
            let ticked = selected();
            spawn(async move {
                let outcome = match &target {
                    Some(Deciding::One(issue)) => api
                        .triage(&token(), issue.id, &request)
                        .await
                        .map(drop)
                        .map_err(|f| refused(l, &f, None)),
                    Some(Deciding::Selection) => api
                        .triage_many(
                            &token(),
                            &BulkTriageRequest {
                                ids: ticked.clone(),
                                decision: request,
                            },
                        )
                        .await
                        .map(drop)
                        .map_err(|f| refused(l, &f, Some(ticked.len()))),
                    None => Ok(()),
                };
                match outcome {
                    Ok(()) => {
                        deciding.set(None);
                        selected.set(Vec::new());
                        error.set(None);
                        page.restart();
                    }
                    Err(message) => error.set(Some(message)),
                }
            });
        }
    };

    let heading = match deciding() {
        Some(Deciding::Selection) => {
            let count = selected().len();
            let template = if count == 1 {
                Text::IssuesTriageHeaderBulkOne
            } else {
                Text::IssuesTriageHeaderBulkOther
            };
            fill(template.get(l), &[("count", &count.to_string())])
        }
        _ => Text::IssuesTriageHeaderSingle.get(l).to_owned(),
    };
    let draft = match deciding() {
        Some(Deciding::One(issue)) => TriageDraft::of(&issue),
        _ => TriageDraft::fresh(),
    };
    let form_key = match deciding() {
        Some(Deciding::One(issue)) => format!("one-{}", issue.id),
        _ => "selection".to_owned(),
    };
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    let first = if total == 0 {
        0
    } else {
        i64::from(offset()) + 1
    };
    let last = (i64::from(offset()) + i64::try_from(rows.len()).unwrap_or(0)).min(total);

    let view = View::of(&filter());
    let mut change = move |next: BacklogFilter| {
        let next = next.normalized();
        selected.set(Vec::new());
        previewing.set(None);
        offset.set(0);
        filter.set(next.clone());
        navigator.replace(NavigationTarget::Internal(super::super::backlog_address(
            &next,
        )));
    };
    let scope = filter().scope();

    let tools_error = load_failure(l, FilterWords::ToolsLoadFailed.get(l), tools);
    let targets_error = load_failure(l, FilterWords::TargetsLoadFailed.get(l), repositories)
        .or_else(|| load_failure(l, FilterWords::TargetsLoadFailed.get(l), containers));
    let scopes_error = load_failure(l, FilterWords::ScopesLoadFailed.get(l), tree);
    let offered_targets = if targets_error.is_some() {
        Vec::new()
    } else {
        target_choices(l, repositories.loaded(), containers.loaded())
    };
    let offered_scopes = if scopes_error.is_some() {
        Vec::new()
    } else {
        scope_choices(l, tree.loaded())
    };

    rsx! {
        section { class: "issues",
            h1 { {Text::IssuesTitle.get(l)} }
            p { class: "subtitle", {Text::IssuesSubtitle.get(l)} }
            div { class: "views", role: "group", aria_label: Text::IssuesViews.get(l),
                for choice in View::ALL {
                    button { key: "{choice:?}", r#type: "button",
                        aria_pressed: if view == Some(choice) { "true" } else { "false" },
                        onclick: { let scope = scope.clone(); move |_| change(choice.within(&scope)) },
                        {choice.word().get(l)} }
                }
            }
            Filters { lang: l, filter, tools: tools.loaded().unwrap_or_default(),
                targets: offered_targets,
                scopes: offered_scopes,
                on_change: change }
            if let Some(message) = tools_error {
                LoadFailed { lang: l, message, on_retry: move |()| restart_if_failed(tools) }
            }
            if let Some(message) = targets_error {
                LoadFailed {
                    lang: l,
                    message,
                    on_retry: move |()| {
                        restart_if_failed(repositories);
                        restart_if_failed(containers);
                    },
                }
            }
            if let Some(message) = scopes_error {
                LoadFailed { lang: l, message, on_retry: move |()| restart_if_failed(tree) }
            }
            if deciding().is_some() && can_triage {
                TriageForm { key: "{form_key}", lang: l, heading, draft, can_approve, error: error(),
                    on_submit: submit, on_cancel: move |()| { deciding.set(None); error.set(None); } }
            }
            div { class: if preview.is_some() { "issues-layout with-preview" } else { "issues-layout" },
                div { class: "issues-main",
                    {Loaded::of(l, page).show(|_| rsx! {
                        IssueTable { lang: l, rows: rows.clone(), selected: selected(), can_triage, can_approve,
                            on_action: act.clone(), previewed: previewing() }
                        div { class: "pager",
                            span { {fill(Text::CommonPageRange.get(l), &[("from", &first.to_string()), ("to", &last.to_string()), ("total", &total.to_string())])} }
                            button { r#type: "button", disabled: offset() == 0,
                                onclick: move |_| { selected.set(Vec::new()); previewing.set(None); offset.set(offset().saturating_sub(PAGE)); },
                                {Text::CommonPrevious.get(l)} }
                            button { r#type: "button", disabled: i64::from(offset() + PAGE) >= total,
                                onclick: move |_| { selected.set(Vec::new()); previewing.set(None); offset.set(offset() + PAGE); },
                                {Text::CommonNext.get(l)} }
                        }
                    })}
                }
                if let Some(entry) = preview.clone() {
                    IssuePreview { key: "{entry.issue.id}", lang: l, entry, can_triage, can_approve,
                        on_close: close_preview,
                        on_triage: { let mut act = act.clone(); move |id| act(IssueAction::Triage(id)) },
                        on_open: { let mut act = act.clone(); move |id| act(IssueAction::Open(id)) } }
                }
            }
            if !selected().is_empty() {
                div { class: "bulk", role: "region", aria_label: fill(Text::IssuesSelectedCount.get(l), &[("count", &selected().len().to_string())]),
                    strong { {fill(Text::IssuesSelectedCount.get(l), &[("count", &selected().len().to_string())])} }
                    if can_triage {
                        span { class: "muted",
                            {if can_approve { Text::IssuesBulkHintDecide.get(l) } else { Text::IssuesBulkHintRequest.get(l) }} }
                        span { class: "bulk-actions",
                            button { r#type: "button", class: "secondary", onclick: move |_| selected.set(Vec::new()),
                                {Text::IssuesClearSelection.get(l)} }
                            button { r#type: "button",
                                onclick: move |_| { error.set(None); deciding.set(Some(Deciding::Selection)); },
                                "{action.get(l)} ({selected().len()})" }
                        }
                    } else {
                        span { class: "muted", {Text::IssuesReadsOnly.get(l)} }
                    }
                }
            }
        }
    }
}
