//! The scans the caller may see, newest first, and one scan's detail — **what that scan observed**, not
//! the target's backlog: an issue seen three scans ago and still open belongs to the backlog; a scan
//! reports what it saw that day, what it examined, and what each plugin did.

use super::BacklogLink;
use super::table::{
    Direction, ServerPager, ServerSortHeader, SortHeader, SortKey, TablePager, use_table,
};
use super::words::{finding_type, minute, scan_status, severity};
use super::{Downloads, Loaded, LoadedValue, Offer, ScanEvidence, ScanMade, use_api};
use crate::api::ScanExport;
use crate::api::{BacklogFilter, ScanFilter};
use crate::app::{Route, use_lang};
use crate::i18n::evidence::Words;
use crate::i18n::{Lang, Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::scan::ScanStatus;
use vectispire_contracts::scan_view::{
    FindingView, PluginOutcome, ScanDetail as ScanDetailView, ScanSummary,
};
use vectispire_kernel::lenient::Lenient;

/// The history's page: the CI/CD route's default.
const PAGE: u32 = 50;

/// How long a scan ran, in seconds or minutes; a dash where it did not say.
fn duration(ms: Option<i64>) -> String {
    match ms.filter(|ms| *ms > 0) {
        Some(ms) if ms >= 60_000 => format!(
            "{} min {:02} s",
            ms / 60_000,
            (ms % 60_000 + 500) / 1000 % 60
        ),
        Some(ms) => format!("{} s", (ms + 500) / 1000),
        None => "\u{2014}".to_owned(),
    }
}

/// The backlog of the scan's target, where it has one still.
fn target_filter(scan: &ScanSummary) -> Option<BacklogFilter> {
    let id = scan.target_id?;
    Some(match scan.target_kind.as_str() {
        "container" => BacklogFilter {
            container_id: Some(id),
            ..BacklogFilter::default()
        },
        _ => BacklogFilter {
            repository_id: Some(id),
            ..BacklogFilter::default()
        },
    })
}

/// The history's page — a pure component. `on_open` asks the page to show one scan. One line a scan: its
/// number, its target with the branch under it, when, its state as a tag with why it failed under it, how
/// long it ran, then what it found, what was new and what it resolved.
#[component]
pub fn ScanTable(
    lang: Lang,
    rows: Vec<ScanSummary>,
    on_open: EventHandler<i64>,
    /// The order the server read the page in; `None` its own, the newest first.
    #[props(default)]
    sort: Option<String>,
    #[props(default)] on_sort: EventHandler<Option<String>>,
) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { class: "empty", {Text::DashboardNoScansRun.get(l)} }
        } else {
            div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Text::HistoryScans.get(l),
            table { class: "scans",
                thead { tr {
                    th { class: "id", {Text::ScansScanTitle.get(l)} }
                    th { {Text::IssuesColTarget.get(l)} }
                    ServerSortHeader { label: Text::IssuesColWhen.get(l), column: "created", default: Direction::Descending, current: sort.clone(), on_sort, class: "when" }
                    ServerSortHeader { label: Text::ScansState.get(l), column: "status", current: sort.clone(), on_sort, class: "state" }
                    ServerSortHeader { label: Text::ScansDuration.get(l), column: "duration", current: sort.clone(), on_sort, class: "num" }
                    ServerSortHeader { label: Text::ScansIssues.get(l), column: "findings", current: sort.clone(), on_sort, class: "num" }
                    ServerSortHeader { label: Text::ScansNewShort.get(l), column: "new_issues", current: sort.clone(), on_sort, class: "num" }
                    th { class: "num", title: Text::ScansResolvedIssues.get(l), {Text::ScansResolvedShort.get(l)} }
                } }
                tbody {
                    for scan in rows.iter().cloned() {
                        tr { key: "{scan.id}",
                            td { class: "id", a { href: "/scans/{scan.id}",
                                onclick: move |event: MouseEvent| { event.prevent_default(); on_open.call(scan.id); },
                                "#{scan.id}" } }
                            td { class: "what",
                                strong { title: "{scan.target_name}", {super::targets::short_image(&scan.target_name)} }
                                if !scan.branch.is_empty() { small { class: "muted", code { "{scan.branch}" } } } }
                            td { class: "when", {minute(scan.created_at)} }
                            td { class: "state",
                                span { class: "tag scan-{scan.status}", {scan_status(l, scan.status.as_str())} }
                                if let Some(error) = scan.error.as_deref().map(|e| super::words::scan_error(l, e)) { small { class: "muted cell-line", title: "{error}", "{error}" } }
                                // A queued scan held back after a failed attempt: "Queued" alone read as stuck.
                                if let (Some(at), true) = (scan.not_before, scan.status.is(ScanStatus::Pending)) {
                                    small { class: "muted cell-line", {fill(Text::ScansRetryAt.get(l), &[("time", &minute(at))])} }
                                }
                            }
                            td { class: "num", {duration(scan.duration_ms)} }
                            // A scan that did not finish counted nothing: its zeros read as "clean" (E-2).
                            if counted(&scan) {
                                td { class: "num", "{scan.findings_count}" }
                                td { class: if scan.new_issues_count > 0 { "num danger-ink" } else { "num" },
                                    if scan.new_issues_count > 0 { "+" } "{scan.new_issues_count}" }
                                td { class: if scan.resolved_issues_count > 0 { "num ok-ink" } else { "num" }, "{scan.resolved_issues_count}" }
                            } else {
                                for which in ["found", "new", "resolved"] { td { key: "{which}", class: "num muted", "\u{2014}" } }
                            }
                        }
                    }
                }
            }
            }
        }
    }
}

/// Whether a scan's figures were counted: only a completed scan counted anything.
fn counted(scan: &ScanSummary) -> bool {
    scan.status.is(ScanStatus::Completed)
}

/// A state tab: the label and the status it asks, `None` for every status.
const TABS: [(Text, Option<&str>); 4] = [
    (Text::ScansTabAll, None),
    (Text::ScansTabInFlight, Some("in_flight")),
    (Text::ScansTabCompleted, Some("completed")),
    (Text::ScansTabFailed, Some("failed")),
];

/// A target the filter offers: its value in the select (`r:7`, `c:3`) and the name it reads as.
fn target_choices(
    repositories: &[vectispire_contracts::target_view::RepositorySummary],
    containers: &[vectispire_contracts::target_view::ContainerSummary],
) -> Vec<(String, String)> {
    let mut choices: Vec<(String, String)> = repositories
        .iter()
        .map(|r| (format!("r:{}", r.id), r.display_name.clone()))
        .chain(containers.iter().map(|c| {
            (
                format!("c:{}", c.id),
                super::targets::short_image(&c.display_name),
            )
        }))
        .collect();
    choices.sort_by_key(|(_, name)| name.to_lowercase());
    choices
}

/// The filter with the target chosen in the select: `r:7`, `c:3`, or nothing for every target.
fn with_target(mut filter: ScanFilter, value: &str) -> ScanFilter {
    filter.repository_id = value.strip_prefix("r:").and_then(|id| id.parse().ok());
    filter.container_id = value.strip_prefix("c:").and_then(|id| id.parse().ok());
    filter
}

/// The filters in force but the state, each as a pill that takes it away: what narrows the list stays in sight
/// once the fields are scrolled past, and one is removed without retyping the others.
fn chips(l: Lang, filter: &ScanFilter, target_name: Option<String>) -> Vec<(String, ScanFilter)> {
    let mut chips = Vec::new();
    if filter.repository_id.is_some() || filter.container_id.is_some() {
        let name = target_name.unwrap_or_else(|| Text::ScansFilterTarget.get(l).to_owned());
        chips.push((
            name,
            ScanFilter {
                repository_id: None,
                container_id: None,
                ..filter.clone()
            },
        ));
    }
    if let Some(branch) = &filter.branch {
        chips.push((
            fill(Text::ScansChipBranch.get(l), &[("branch", branch)]),
            ScanFilter {
                branch: None,
                ..filter.clone()
            },
        ));
    }
    if let Some(day) = &filter.from {
        chips.push((
            fill(Text::ScansChipFrom.get(l), &[("day", day)]),
            ScanFilter {
                from: None,
                ..filter.clone()
            },
        ));
    }
    if let Some(day) = &filter.to {
        chips.push((
            fill(Text::ScansChipTo.get(l), &[("day", day)]),
            ScanFilter {
                to: None,
                ..filter.clone()
            },
        ));
    }
    if filter.new_issues {
        chips.push((
            Text::ScansChipNewIssues.get(l).to_owned(),
            ScanFilter {
                new_issues: false,
                ..filter.clone()
            },
        ));
    }
    chips
}

/// The history's filters — a pure component. Every change is the new filter handed to `on_change`, which the page
/// writes into its address: the state as tabs, then the target, the branch and the period on one line, the switch
/// under them, and the filters in force as pills.
#[component]
pub fn ScanFilters(
    lang: Lang,
    filter: ScanFilter,
    /// The targets to choose from, `None` while unread or when they could not be read.
    targets: Option<Vec<(String, String)>>,
    /// The targets could not be read: said under the fields, the rest of the filters still working.
    #[props(default)]
    unread: bool,
    on_change: EventHandler<ScanFilter>,
) -> Element {
    let l = lang;
    let current_target = filter
        .repository_id
        .map(|id| format!("r:{id}"))
        .or_else(|| filter.container_id.map(|id| format!("c:{id}")))
        .unwrap_or_default();
    let target_name = targets.as_ref().and_then(|t| {
        t.iter()
            .find(|(value, _)| *value == current_target)
            .map(|(_, name)| name.clone())
    });
    let mut disordered = use_signal(|| false);
    let pills = chips(l, &filter, target_name);
    // The state has its tabs: "clear" takes away what the fields hold, and is offered only when they hold something.
    let narrows = ScanFilter {
        status: None,
        ..filter.clone()
    }
    .narrows();
    let (f1, f2, f3, f4, f5, f6) = (
        filter.clone(),
        filter.clone(),
        filter.clone(),
        filter.clone(),
        filter.clone(),
        filter.clone(),
    );
    rsx! {
        div { class: "views", role: "group", aria_label: Text::ScansState.get(l),
            for (word, status) in TABS {
                {
                    let chosen = ScanFilter { status: status.map(str::to_owned), ..filter.clone() };
                    rsx! {
                        button { key: "{word:?}", r#type: "button",
                            aria_pressed: if filter.status.as_deref() == status { "true" } else { "false" },
                            onclick: move |_| on_change.call(chosen.clone()),
                            {word.get(l)} }
                    }
                }
            }
        }
        form { class: "scan-filters", role: "search", aria_label: Text::ScansFilters.get(l),
            onsubmit: move |event: FormEvent| event.prevent_default(),
            div { class: "filters",
                label { class: "field",
                    span { {Text::ScansFilterTarget.get(l)} }
                    select { value: "{current_target}", disabled: targets.is_none(),
                        onchange: move |e| on_change.call(with_target(f1.clone(), &e.value())),
                        option { value: "", {Text::ScansFilterAllTargets.get(l)} }
                        for (value, name) in targets.clone().unwrap_or_default() {
                            option { key: "{value}", value: "{value}", selected: value == current_target, "{name}" }
                        }
                    }
                }
                label { class: "field",
                    span { {Text::ScansFilterBranch.get(l)} }
                    input { r#type: "search", value: filter.branch.clone().unwrap_or_default(), autocomplete: "off",
                        placeholder: Text::ScansFilterBranchPlaceholder.get(l), maxlength: "255",
                        // Applied once typed — Enter or leaving the field —, not at each key: a request a letter.
                        onchange: move |e| {
                            let branch = e.value().trim().to_owned();
                            on_change.call(ScanFilter { branch: (!branch.is_empty()).then_some(branch), ..f2.clone() });
                        } }
                }
                label { class: "field",
                    span { {Text::ScansFilterFrom.get(l)} }
                    input { r#type: "date", value: filter.from.clone().unwrap_or_default(),
                        onchange: move |e| {
                            let day = super::backlog_url::iso_day(e.value().trim());
                            let next = ScanFilter { from: day, ..f3.clone() };
                            let wrong = matches!((next.from.as_deref(), next.to.as_deref()), (Some(a), Some(b)) if b < a);
                            disordered.set(wrong);
                            if !wrong { on_change.call(next); }
                        } }
                }
                label { class: "field",
                    span { {Text::ScansFilterTo.get(l)} }
                    input { r#type: "date", value: filter.to.clone().unwrap_or_default(),
                        onchange: move |e| {
                            let day = super::backlog_url::iso_day(e.value().trim());
                            let next = ScanFilter { to: day, ..f4.clone() };
                            let wrong = matches!((next.from.as_deref(), next.to.as_deref()), (Some(a), Some(b)) if b < a);
                            disordered.set(wrong);
                            if !wrong { on_change.call(next); }
                        } }
                }
                if narrows {
                    button { r#type: "button", class: "secondary",
                        onclick: move |_| {
                            disordered.set(false);
                            on_change.call(ScanFilter { status: f5.status.clone(), sort: f5.sort.clone(), ..ScanFilter::default() });
                        },
                        {Text::ScansFilterClear.get(l)} }
                }
            }
            div { class: "scan-filters-line",
                label { class: "check",
                    input { r#type: "checkbox", checked: filter.new_issues,
                        onchange: move |e| on_change.call(ScanFilter { new_issues: e.checked(), ..f6.clone() }) }
                    " " {Text::ScansFilterNewIssues.get(l)}
                }
                if !pills.is_empty() {
                    ul { class: "chips scan-chips",
                        for (i, (what, without)) in pills.into_iter().enumerate() {
                            li { key: "{i}",
                                button { r#type: "button", class: "chip",
                                    aria_label: fill(Text::ScansFilterRemove.get(l), &[("what", &what)]),
                                    onclick: move |_| on_change.call(without.clone()),
                                    "{what}" span { aria_hidden: "true", " \u{00d7}" } }
                            }
                        }
                    }
                }
            }
        }
        if disordered() { p { class: "error", role: "alert", {Text::ScansPeriodDisordered.get(l)} } }
        if unread { p { class: "hint", {Text::ScansTargetsUnread.get(l)} } }
    }
}

#[component]
pub fn Scans(query: ScanFilter) -> Element {
    let l = use_lang()();
    let navigator = use_navigator();
    let mut filter = use_signal(|| query.clone());
    let mut offset = use_signal(|| 0_u32);
    let mut size = use_signal(|| super::table::remembered_server_size(PAGE));
    // The address changed — a filter chosen, a link followed, the way back: the list starts again at its first
    // page, under the filter the address now says.
    use_effect(use_reactive!(|query| {
        if *filter.peek() != query {
            offset.set(0);
            filter.set(query);
        }
    }));
    let history = use_api(move |api, token| {
        let (filter, offset, size) = (filter(), offset(), size());
        async move { api.scans(&token, &filter, size, offset).await }
    });
    // The targets only fill the select: while they are read, or when they cannot be, the history is still shown
    // and still narrowed by the other fields.
    let targets = use_api(|api, token| async move {
        let repositories = api.repositories(&token).await?;
        let containers = api.containers(&token).await?;
        Ok::<_, crate::api::ApiFailure>(target_choices(&repositories, &containers))
    });
    let choices = targets.loaded();
    let unread = targets.read().as_ref().is_some_and(Result::is_err);
    let go = move |next: ScanFilter| {
        navigator.replace(Route::scans(next));
    };
    let current = filter();
    rsx! {
        section { class: "scans-page",
            div { class: "page-head",
                div {
                    h1 { {Text::HistoryScans.get(l)} }
                    p { class: "subtitle", {Text::ScansSubtitle.get(l)} }
                }
            }
            ScanFilters { lang: l, filter: current.clone(), targets: choices, unread, on_change: go }
            {Loaded::of(l, history).show(|rows| {
                let narrows = current.narrows();
                let sorted = current.clone();
                rsx! {
                    ServerPager { lang: l, offset: offset(), size: size(), shown: rows.len(),
                        on_offset: move |at| offset.set(at),
                        on_size: move |n| { size.set(n); offset.set(0); } }
                    if rows.is_empty() && narrows {
                        p { class: "empty", {Text::ScansNoMatch.get(l)} }
                    } else {
                        ScanTable { lang: l, rows: rows.clone(), sort: current.sort.clone(),
                            on_open: move |id| { navigator.push(Route::ScanDetail { id }); },
                            on_sort: move |next| go(ScanFilter { sort: next, ..sorted.clone() }) }
                    }
                    ServerPager { lang: l, offset: offset(), size: size(), shown: rows.len(),
                        on_offset: move |at| offset.set(at),
                        on_size: move |n| { size.set(n); offset.set(0); } }
                }
            })}
        }
    }
}

fn plugin_line(l: Lang, plugin: &PluginOutcome) -> String {
    let name = plugin.plugin_id.clone().unwrap_or_else(|| "—".to_owned());
    let detail = match plugin.state.as_deref() {
        Some("produced") => {
            let count = plugin.findings.unwrap_or(0);
            let template = if count == 1 {
                Text::ScansPluginFindingsOne
            } else {
                Text::ScansPluginFindingsOther
            };
            format!(
                "{} — {}",
                Text::ScansPluginStateProduced.get(l),
                fill(template.get(l), &[("count", &count.to_string())])
            )
        }
        Some("not_applicable") => format!(
            "{} — {}",
            Text::ScansPluginStateNotApplicable.get(l),
            fill(
                Text::ScansPluginNotApplicableDetail.get(l),
                &[(
                    "languages",
                    &plugin.languages.clone().unwrap_or_default().join(", ")
                )]
            )
        ),
        Some("absent") => format!(
            "{} — {}",
            Text::ScansPluginStateAbsent.get(l),
            plugin
                .reason
                .clone()
                .unwrap_or_else(|| Text::ScansPluginAbsentNoReason.get(l).to_owned())
        ),
        Some("refused") => format!(
            "{} — {}",
            Text::ScansPluginStateRefused.get(l),
            plugin
                .refusal
                .clone()
                .or_else(|| plugin.reason.clone())
                .unwrap_or_else(|| Text::ScansPluginRefusedNoReason.get(l).to_owned())
        ),
        other => other.unwrap_or("—").to_owned(),
    };
    format!("{name}: {detail}")
}

/// A finding's severity, the most severe first.
fn rank(finding: &FindingView) -> i64 {
    match finding.severity.as_ref().map(Lenient::as_str) {
        Some("critical") => 0,
        Some("high") => 1,
        Some("medium") => 2,
        Some("low") => 3,
        Some("negligible") => 4,
        _ => 5,
    }
}

/// A scan's findings, most severe first, sortable and paged — a pure component.
#[component]
pub fn FindingTable(lang: Lang, rows: Vec<FindingView>) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let shown = table.arrange(&rows, |finding, column| match column {
        "identifier" => SortKey::text(finding.identifier.as_deref().unwrap_or_default()),
        "location" => SortKey::text(finding.file_path.as_deref().unwrap_or_default()),
        _ => SortKey::number(Some(rank(finding))),
    });
    rsx! {
        if rows.is_empty() {
            p { class: "empty", {Text::QualityNoFinding.get(l)} }
        } else {
            div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Text::ScansFindingsTitle.get(l),
            // Three columns (RC 1 review, E-4): the type, the component and the tool go under the identifier, which
            // gives the location the width a path needs. Five columns made the table scroll both ways in its card.
            table { class: "findings",
                thead { tr {
                    SortHeader { table, column: "severity", label: Text::IssuesFilterSeverity.get(l), class: "severity" }
                    SortHeader { table, column: "identifier", label: Text::ScansColIdentifier.get(l) }
                    SortHeader { table, column: "location", label: Text::IssuesLocation.get(l), class: "location" }
                } }
                tbody {
                    for finding in shown.iter() {
                        tr { key: "{finding.id}",
                            td { class: "severity",
                                span { class: "tag severity-{finding.severity.as_ref().map(Lenient::as_str).unwrap_or_default()}",
                                    {severity(l, finding.severity.as_ref().map(Lenient::as_str))} } }
                            td { class: "what",
                                strong { {finding.identifier.clone().unwrap_or_else(|| "\u{2014}".to_owned())} }
                                small { class: "muted",
                                    {finding_type(l, finding.kind.as_str())}
                                    if let Some(package) = &finding.package_name {
                                        " \u{b7} {package}"
                                        if let Some(version) = &finding.package_version { " " code { "{version}" } }
                                        " \u{b7} "
                                        {match &finding.fix_versions {
                                            Some(versions) => fill(Text::ScansFixedIn.get(l), &[("versions", versions)]),
                                            None => Text::IssuesFixNonePublished.get(l).to_owned(),
                                        }}
                                    }
                                    if let Some(tool) = &finding.tool_name {
                                        " \u{b7} " {fill(Text::ScansReportedBy.get(l), &[("tool", tool)])}
                                    }
                                }
                            }
                            td { class: "location",
                                match &finding.file_path {
                                    Some(path) => rsx! { code { "{path}" if let Some(line) = finding.line { ":{line}" } } },
                                    None => rsx! { span { class: "muted", "\u{2014}" } },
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

/// A plugin's state as a tag's tint.
fn plugin_tint(plugin: &PluginOutcome) -> &'static str {
    match plugin.state.as_deref() {
        Some("produced") => "verdict-passing",
        Some("refused") => "verdict-failing",
        Some("absent") => "scan-pending",
        _ => "compliance-NO_DATA",
    }
}

/// One scan — a pure component. Its number and state, its target, branch and version, when and how long; its
/// three counts as figures; then what it found, and under it a row of cards: what it examined, what each plugin
/// did, `side`. `before` goes between the figures and the findings, `after` last.
#[component]
pub fn ScanSheet(
    lang: Lang,
    detail: ScanDetailView,
    #[props(default)] side: Option<Element>,
    #[props(default)] before: Option<Element>,
    #[props(default)] after: Option<Element>,
) -> Element {
    let l = lang;
    let scan = &detail.scan;
    rsx! {
        div { class: "page-head scan-head",
            div {
                h1 { {Text::ScansScanTitle.get(l)} " #{scan.id} "
                    span { class: "visually-hidden", {Text::ScansState.get(l)} " " }
                    span { class: "tag scan-{scan.status.as_str()}", {scan_status(l, scan.status.as_str())} } }
                p { class: "subtitle",
                    match target_filter(scan) {
                        Some(filter) => rsx! { span { title: "{scan.target_name}", BacklogLink { filter, {super::targets::short_image(&scan.target_name)} } } },
                        None => rsx! { strong { title: "{scan.target_name}", {super::targets::short_image(&scan.target_name)} } },
                    }
                    if !scan.branch.is_empty() { " \u{b7} " code { "{scan.branch}" } }
                    if let Some(version) = &detail.project_version { " \u{b7} " span { class: "version", "{version}" } }
                    " \u{b7} " {minute(scan.created_at)}
                    if let Some(kind) = detail.project_type.as_deref().filter(|k| !k.is_empty()) { " \u{b7} " "{kind}" }
                }
            }
        }
        if let Some(error) = scan.error.as_deref().map(|e| super::words::scan_error(l, e)) { p { class: "error", "{error}" } }
        if let (Some(at), true) = (scan.not_before, scan.status.is(ScanStatus::Pending)) {
            p { class: "warning", {fill(Text::ScansRetryAt.get(l), &[("time", &minute(at))])} }
        }
        div { class: "kpis",
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansIssues.get(l)} }
                p { class: "kpi-value", "{scan.findings_count}" }
                details { class: "kpi-note explain", summary { {Text::ScansLearnMore.get(l)} } p { {Text::ScansFindingsSubtitle.get(l)} } } }
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansNewIssues.get(l)} }
                p { class: if scan.new_issues_count > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{scan.new_issues_count}" } }
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansResolvedIssues.get(l)} }
                p { class: if scan.resolved_issues_count > 0 { "kpi-value ok-ink" } else { "kpi-value" }, "{scan.resolved_issues_count}" } }
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansDuration.get(l)} }
                p { class: "kpi-value", {duration(scan.duration_ms)} } }
        }
        {before}
        // The whole width, one block under another: beside the occurrences, a shorter column of cards left half the
        // page empty under it.
        div { class: "issue-main scan-body",
            section { class: "card",
                div { class: "card-head", h2 { {Text::ScansFindingsTitle.get(l)} } }
                if detail.findings_truncated {
                    p { class: "notice", {fill(Text::ScansFindingsTruncated.get(l), &[("total", &detail.findings_total.to_string()), ("shown", &detail.findings.len().to_string())])} }
                }
                FindingTable { lang: l, rows: detail.findings.clone() }
            }
            div { class: "scan-cards",
                section { class: "card",
                    h2 { {Text::ScansExaminedTitle.get(l)} }
                    match &detail.examined_types {
                        None => rsx! { p { class: "muted", {Text::ScansExaminedUnrecorded.get(l)} } },
                        Some(types) if types.is_empty() => rsx! { p { {Text::ScansExaminedNone.get(l)} } },
                        Some(types) => rsx! {
                            details { class: "kpi-note explain", summary { {Text::ScansLearnMore.get(l)} } p { {Text::ScansExaminedExplain.get(l)} } }
                            p { class: "examined",
                                span { class: "visually-hidden", {Text::ScansExaminedSteps.get(l)} " : " }
                                for t in types.iter() { span { key: "{t}", class: "tag", {finding_type(l, t)} } } }
                        },
                    }
                }
                if !detail.plugins.is_empty() {
                    section { class: "card",
                        h2 { {Text::ScansPluginsTitle.get(l)} }
                        details { class: "kpi-note explain", summary { {Text::ScansLearnMore.get(l)} } p { {Text::ScansPluginsExplain.get(l)} } }
                        ul { class: "plugins",
                            for (i, plugin) in detail.plugins.iter().enumerate() {
                                li { key: "{i}", class: "{plugin_tint(plugin)}", {plugin_line(l, plugin)} }
                            }
                        }
                    }
                }
                {side}
            }
            {after}
        }
    }
}

/// A scan's documents (Angular's row under the figures): the SBOM where the scan carries one, the in-toto
/// attestation, the CSAF advisory and the CycloneDX VEX. Keyed by the scan, so a file prepared for one scan is
/// never offered on the next one's page.
#[component]
pub fn ScanDocuments(lang: Lang, scan: i64, has_sbom: bool) -> Element {
    let l = lang;
    let offers: Vec<Offer> = ScanExport::PAGE
        .into_iter()
        .filter(|export| has_sbom || *export != ScanExport::Sbom)
        .map(|export| {
            let label = match export {
                ScanExport::Sbom => Words::ScanSbom,
                ScanExport::Attestation => Words::ScanAttestation,
                ScanExport::Csaf => Words::ScanCsaf,
                ScanExport::CycloneDx | ScanExport::OpenVex => Words::ScanCycloneDx,
            };
            Offer::new(label.get(l), export.document(scan))
        })
        .collect();
    rsx! {
        section { class: "card", aria_labelledby: "scan-documents",
            h2 { id: "scan-documents", {Words::ScanDocsTitle.get(l)} }
            p { class: "muted", {Words::ScanDocsHint.get(l)} }
            // Said rather than a button that vanishes: a reader looking for the SBOM learns why there is none.
            if !has_sbom { p { class: "notice", {Words::ScanNoSbom.get(l)} } }
            Downloads { lang: l, offers }
        }
    }
}

#[component]
pub fn ScanDetail(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let scan = use_api(move |api, token| async move { api.scan(&token, id).await });
    rsx! {
        section { class: "scan-detail",
            p { class: "back", Link { to: NavigationTarget::<String>::Internal(super::address(&Route::scans(ScanFilter::default()))), "\u{2190} " {Text::HistoryScans.get(l)} } }
            // Absent or hidden — one answer, and asking again will not change it: no retry.
            {Loaded::of(l, scan)
                .lead(Text::ScansErrorLoad.get(l))
                .refusal(|failure| (failure.status == 404).then(|| rsx! { p { class: "error", role: "alert", {Text::ScansErrorNotFound.get(l)} } }))
                .show(|found| {
                    let documents = super::reads_documents(session().map(|s| s.role())).then(|| rsx! {
                        ScanDocuments { key: "{found.scan.id}", lang: l, scan: found.scan.id, has_sbom: found.has_sbom }
                    });
                    // Asked once the scan is known to be visible: a hidden scan's provenance answers the same
                    // 404, and a second refusal under the first would say nothing new. Keyed by the scan, so a zip
                    // prepared for one scan is never offered on the next one's page.
                    let evidence = rsx! { ScanEvidence { key: "{found.scan.id}", lang: l, scan: found.scan.id } };
                    let made = rsx! { ScanMade { key: "{found.scan.id}", lang: l, scan: found.scan.id } };
                    rsx! { ScanSheet { lang: l, detail: found.clone(), side: documents, before: evidence, after: made } }
                })}
        }
    }
}
