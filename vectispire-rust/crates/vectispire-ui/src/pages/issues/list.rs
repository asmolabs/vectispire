//! The backlog list, side preview, bulk selection and main [`Issues`] screen.

use super::super::table::{Direction, ServerSortHeader};
use super::super::words::{day, finding_type, severity, triage_status};
use super::super::{
    Dialog, LoadFailed, Loaded, LoadedValue, load_failure, restart_if_failed, use_api,
};
use super::filters::{Filters, View, scope_choices, target_choices};
use super::{
    Deciding, IssueAction, PAGE, TriageDraft, TriageForm, deadline_cell, refused, triage_cell,
};
use crate::api::{Api, BacklogFilter};
use crate::app::{Route, use_lang};
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::{Lang, Text, fill};
use crate::icons::{Glyph, Icon};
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
                dd { "{entry.target_name}" " " span { class: "muted",
                    {if entry.target_kind == TargetKind::Container { Text::IssuesKindImage.get(l) } else { Text::IssuesKindRepository.get(l) }} } }
                dt { {Text::IssuesComponent.get(l)} }
                dd {
                    {issue.package_name.clone().unwrap_or_else(|| "—".to_owned())}
                    if let Some(version) = &issue.package_version { span { class: "muted", " {version}" } }
                }
                if let Some(path) = &issue.file_path {
                    dt { {Text::IssuesLocation.get(l)} }
                    dd { class: "path", "{path}" }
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
                dt { {Text::IssuesColTool.get(l)} }
                dd { {issue.detected_by().unwrap_or("—").to_owned()} }
                dt { {Text::IssuesFirstSeen.get(l)} }
                dd { {day(issue.first_seen_at)} " " span { class: "muted", {fill(Text::IssuesSeenTimes.get(l), &[("count", &issue.times_seen.to_string())])} } }
                dt { {Text::IssuesColTriage.get(l)} }
                dd { class: "triage-facts", {triage_cell(l, issue)} }
            }
            div { class: "preview-actions",
                if can_triage {
                    button { r#type: "button", onclick: move |_| on_triage.call(id), {action.get(l)} }
                }
                a { href: "/issues/{id}", class: "button secondary",
                    onclick: move |event: MouseEvent| { event.prevent_default(); on_open.call(id); },
                    {Text::IssuesOpenIssue.get(l)} }
            }
        }
    }
}

/// A tool as the table marks it: two letters in a square, its whole name beside for a screen reader and in
/// the title for a pointer. The known scanners keep the letters people know them by; any other takes its own.
#[must_use]
pub fn tool_mark(name: &str) -> String {
    const KNOWN: [(&str, &str); 16] = [
        ("grype", "Gr"),
        ("trivy", "Tv"),
        ("semgrep", "Sg"),
        ("gitleaks", "GL"),
        ("trufflehog", "TH"),
        ("syft", "Sy"),
        ("checkov", "Ck"),
        ("kics", "Ki"),
        ("hadolint", "Hd"),
        ("osv-scanner", "OS"),
        ("endoflife.date", "EL"),
        ("dependency-check", "DC"),
        ("bandit", "Bd"),
        ("clamav", "Cv"),
        ("zap", "ZP"),
        ("sonarqube", "SQ"),
    ];
    let lower = name.to_ascii_lowercase();
    if let Some((_, mark)) = KNOWN.iter().find(|(known, _)| *known == lower) {
        return (*mark).to_owned();
    }
    let mut letters = name.chars().filter(char::is_ascii_alphanumeric);
    match (letters.next(), letters.next()) {
        (Some(first), Some(second)) => format!(
            "{}{}",
            first.to_ascii_uppercase(),
            second.to_ascii_lowercase()
        ),
        (Some(first), None) => first.to_ascii_uppercase().to_string(),
        _ => "?".to_owned(),
    }
}

/// The tool's square — or a dash when no tool is named.
pub(crate) fn tool_badge(name: Option<&str>) -> Element {
    match name {
        Some(name) => rsx! {
            span { class: "tool-badge", title: "{name}", "aria-hidden": "true", {tool_mark(name)} }
            span { class: "visually-hidden", "{name}" }
        },
        None => rsx! { span { class: "muted", "—" } },
    }
}

/// What the row says under its identifier: the kind, then the component and the version that fixes it — or the
/// file, for an issue in code.
fn issue_line(l: Lang, issue: &vectispire_contracts::issue_view::IssueView) -> String {
    let kind = finding_type(l, issue.kind.as_str());
    let what = match (&issue.package_name, &issue.file_path) {
        (Some(package), _) => {
            let version = issue
                .package_version
                .as_deref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default();
            let fix = issue
                .fix_versions
                .as_deref()
                .filter(|f| !f.is_empty())
                .map(|f| format!(" \u{2192} {f}"))
                .unwrap_or_default();
            format!("{package}{version}{fix}")
        }
        (None, Some(path)) => path.clone(),
        (None, None) => String::new(),
    };
    if what.is_empty() {
        kind
    } else {
        format!("{kind} \u{b7} {what}")
    }
}

/// The backlog's table — a pure component, rendered in the tests without a server. One line a row: the severity,
/// the issue and what it is in, the tool, the target, the deadline and the triage as one tag. A row opens its
/// preview beside the table, where the rest is; the triage opens a dialog.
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
    /// The order the server read the page in, as the filter carries it.
    #[props(default)]
    sort: Option<String>,
) -> Element {
    let l = lang;
    let on_sort = move |next: Option<String>| on_action.call(IssueAction::Sort(next));
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    let all_ticked = !rows.is_empty() && rows.iter().all(|r| selected.contains(&r.issue.id));
    let columns = if can_triage { "8" } else { "6" };
    rsx! {
        div { class: "table-scroll",
            table { class: "backlog",
                thead { tr {
                    if can_triage {
                        th { class: "tick", input { r#type: "checkbox", checked: all_ticked,
                            aria_label: Text::IssuesAriaSelectPage.get(l),
                            onchange: move |_| on_action.call(IssueAction::TogglePage) } }
                    }
                    ServerSortHeader { class: "severity", label: Text::IssuesFilterSeverity.get(l), column: "severity",
                        default: Direction::Ascending, current: sort.clone(), on_sort }
                    ServerSortHeader { label: Text::IssuesColIssue.get(l), column: "identifier", current: sort.clone(), on_sort }
                    ServerSortHeader { class: "tool", label: Text::IssuesColTool.get(l), column: "tool", current: sort.clone(), on_sort }
                    th { class: "target", {Text::IssuesColTarget.get(l)} }
                    th { class: "deadline", {Text::IssuesColDeadline.get(l)} }
                    th { class: "triage", {Text::IssuesColTriage.get(l)} }
                    if can_triage { th { class: "actions" } }
                } }
                tbody {
                    if rows.is_empty() {
                        tr { td { colspan: columns, class: "empty", {Text::IssuesEmptyFiltered.get(l)} } }
                    }
                    for entry in rows.iter().cloned() {
                        tr { key: "{entry.issue.id}", class: if previewed == Some(entry.issue.id) { "previewed" } else { "" },
                            onclick: { let id = entry.issue.id; move |_| on_action.call(IssueAction::Preview(id)) },
                            {
                                let issue = entry.issue.clone();
                                let id = issue.id;
                                let name = issue.identifier.clone().unwrap_or_else(|| finding_type(l, issue.kind.as_str()));
                                let level = issue.severity.as_ref().map(Lenient::as_str).unwrap_or_default();
                                let line = issue_line(l, &issue);
                                let decided = super::triage_summary(l, &issue);
                                rsx! {
                                    if can_triage {
                                        td { class: "tick", onclick: move |event: MouseEvent| event.stop_propagation(),
                                            input { r#type: "checkbox", checked: selected.contains(&id),
                                            aria_label: fill(Text::IssuesAriaSelect.get(l), &[("name", &name)]),
                                            onchange: move |_| on_action.call(IssueAction::Toggle(id)) } }
                                    }
                                    td { class: "severity", span { class: "tag severity-{level}", {severity(l, issue.severity.as_ref().map(Lenient::as_str))} } }
                                    td { class: "issue",
                                        div { class: "issue-name",
                                            // A link still: a modified click opens the whole issue where the browser would; a
                                            // plain one opens the preview, which takes the focus.
                                            a { href: "/issues/{id}", "data-preview": "{id}",
                                                aria_current: if previewed == Some(id) { "true" } else { "false" },
                                                onclick: move |event: MouseEvent| {
                                                    event.stop_propagation();
                                                    let modifiers = event.modifiers();
                                                    if !(modifiers.ctrl() || modifiers.meta() || modifiers.shift()) {
                                                        event.prevent_default();
                                                        on_action.call(IssueAction::Preview(id));
                                                    }
                                                },
                                                "{name}" }
                                            if issue.is_kev { span { class: "tag kev", "KEV" } }
                                        }
                                        small { class: "muted", title: "{line}", "{line}" }
                                    }
                                    td { class: "tool", {tool_badge(issue.detected_by())} }
                                    td { class: "target",
                                        div { class: "cell-line", title: "{entry.target_name}", "{entry.target_name}" }
                                        small { class: "muted",
                                            {if entry.target_kind == TargetKind::Container { Text::IssuesKindImage.get(l) } else { Text::IssuesKindRepository.get(l) }} }
                                    }
                                    td { class: "deadline deadline-cell", {deadline_cell(l, &entry)} }
                                    td { class: "triage",
                                        span { class: "tag triage-{issue.triage_status}", title: "{decided}",
                                            {triage_status(l, issue.triage_status.as_str())} }
                                        if let Some(reference) = &issue.ticket_ref {
                                            {
                                            let ticket_title = fill(Text::IssuesTicketNamed.get(l), &[("reference", reference)]);
                                            match super::super::words::safe_href(issue.ticket_url.as_deref()) {
                                                // The icon alone: the list needs to show that a ticket exists and open it in one click.
                                                // Its reference, under the triage, read as the issue's own id; the detail spells it out.
                                                Some(href) => rsx! { a { class: "ticket", href: "{href}", target: "_blank", rel: "noopener noreferrer",
                                                    title: "{ticket_title}", aria_label: "{ticket_title}", onclick: move |event: MouseEvent| event.stop_propagation(),
                                                    Icon { glyph: Glyph::Ticket } } },
                                                None => rsx! { span { class: "ticket muted", title: "{ticket_title}", role: "img", aria_label: "{ticket_title}",
                                                    Icon { glyph: Glyph::Ticket } } },
                                            }
                                            }
                                        }
                                    }
                                    if can_triage {
                                        td { class: "actions",
                                            button { r#type: "button", class: "secondary",
                                                onclick: move |event: MouseEvent| { event.stop_propagation(); on_action.call(IssueAction::Triage(id)); },
                                                {action.get(l)} }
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
    // Each counted tab's size within the scope, read again only when the scope changes or a decision lands: four
    // one-row pages, the total being all they are asked for. Resolved and All are left uncounted — a history,
    // not a queue.
    let scoped = use_memo(move || filter().scope());
    let mut counts = use_api(move |api, token| {
        let scope = scoped();
        async move {
            let mut counted = Vec::new();
            for view in [View::Open, View::Exploited, View::Overdue, View::Unsettled] {
                let found = api.issues(&token, &view.within(&scope), 1, 0).await?;
                counted.push((view, found.total));
            }
            Ok::<_, crate::api::ApiFailure>(counted)
        }
    });
    let counted = counts.loaded().unwrap_or_default();
    let tools = use_api(move |api, token| async move { api.issue_tools(&token).await });
    let repositories = use_api(move |api, token| async move { api.repositories(&token).await });
    let containers = use_api(move |api, token| async move { api.containers(&token).await });
    let tree = use_api(move |api, token| async move { api.solution_tree(&token).await });
    let (rows, total) = page
        .loaded()
        .map_or_else(|| (Vec::new(), 0), |found| (found.items, found.total));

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
            IssueAction::Sort(next) => {
                change(BacklogFilter {
                    sort: next,
                    ..filter()
                });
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
            crate::page::focus_selector(&format!("a[data-preview=\"{id}\"]"));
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
                        counts.restart();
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
                        // The order the reader chose stays as the tab changes.
                        onclick: { let scope = scope.clone(); move |_| change(BacklogFilter { sort: filter().sort, ..choice.within(&scope) }) },
                        {choice.word().get(l)}
                        if let Some(count) = counted.iter().find(|(v, _)| *v == choice).map(|(_, n)| *n) {
                            " " span { class: "count", "{count}" }
                        }
                    }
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
                Dialog { label: heading.clone(), class: "form-dialog",
                    on_cancel: move |()| { deciding.set(None); error.set(None); },
                    TriageForm { key: "{form_key}", lang: l, heading, draft, can_approve, error: error(),
                        on_submit: submit, on_cancel: move |()| { deciding.set(None); error.set(None); } }
                }
            }
            div { class: if preview.is_some() { "issues-layout with-preview" } else { "issues-layout" },
                div { class: "issues-main",
                    {Loaded::of(l, page).show(|_| rsx! {
                        IssueTable { lang: l, rows: rows.clone(), selected: selected(), can_triage, can_approve,
                            on_action: act.clone(), previewed: previewing(), sort: filter().sort }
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
