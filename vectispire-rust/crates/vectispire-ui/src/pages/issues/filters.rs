//! Backlog predefined views, filter bar, and target/scope choice builders.

use super::super::backlog_url::{iso_day, owasp_category};
use super::super::words::{finding_type, severity, triage_status};
use crate::api::BacklogFilter;
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::{Lang, Text, fill};
use dioxus::prelude::*;
use vectispire_contracts::issue::{FindingType, Severity, TriageStatus};
use vectispire_contracts::owasp::coverage::CATEGORIES;

/// The views offered as tabs over the backlog. **Predefined filters**, since the API keeps no saved view: each is
/// a whole filter, and the tab is pressed only while the filter is exactly the view's — a filter changed by hand
/// is no view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Open,
    Exploited,
    Overdue,
    Unsettled,
    Resolved,
    All,
}

impl View {
    pub const ALL: [Self; 6] = [
        Self::Open,
        Self::Exploited,
        Self::Overdue,
        Self::Unsettled,
        Self::Resolved,
        Self::All,
    ];

    /// The filter the view stands for.
    #[must_use]
    pub fn filter(self) -> BacklogFilter {
        let open = BacklogFilter {
            state: "open".to_owned(),
            ..BacklogFilter::default()
        };
        match self {
            Self::Open => open,
            Self::Exploited => BacklogFilter {
                only_kev: true,
                ..open
            },
            Self::Overdue => BacklogFilter {
                overdue: true,
                ..open
            },
            Self::Unsettled => BacklogFilter {
                unsettled: true,
                ..open
            },
            Self::Resolved => BacklogFilter {
                state: "resolved".to_owned(),
                ..BacklogFilter::default()
            },
            Self::All => BacklogFilter {
                state: "all".to_owned(),
                ..BacklogFilter::default()
            },
        }
    }

    /// The view within a scope — a target, a project, a solution kept: a project's "exploited" tab is that
    /// project's exploited issues, not the estate's.
    #[must_use]
    pub fn within(self, scope: &BacklogFilter) -> BacklogFilter {
        self.filter().with_scope(&scope.scope())
    }

    /// The view a filter is, if it is one.
    #[must_use]
    pub fn of(filter: &BacklogFilter) -> Option<Self> {
        // The order is how the list reads, not which issues are in it: a sorted tab is still the tab.
        let unsorted = BacklogFilter {
            sort: None,
            ..filter.clone()
        };
        Self::ALL
            .into_iter()
            .find(|v| v.within(&unsorted) == unsorted)
    }

    pub(super) const fn word(self) -> Text {
        match self {
            Self::Open => Text::IssuesViewOpen,
            Self::Exploited => Text::IssuesViewExploited,
            Self::Overdue => Text::IssuesViewOverdue,
            Self::Unsettled => Text::IssuesViewUnsettled,
            Self::Resolved => Text::IssuesViewResolved,
            Self::All => Text::IssuesViewAll,
        }
    }
}

/// The target control's value: `repository:12`, `container:3`, or empty.
fn target_value(filter: &BacklogFilter) -> String {
    match (filter.repository_id, filter.container_id) {
        (Some(id), _) => format!("repository:{id}"),
        (None, Some(id)) => format!("container:{id}"),
        (None, None) => String::new(),
    }
}

/// The target control's value read back: one of the two ids, never both.
fn target_of(value: &str) -> (Option<i64>, Option<i64>) {
    match value.split_once(':') {
        Some(("repository", id)) => (id.parse().ok().filter(|i| *i > 0), None),
        Some(("container", id)) => (None, id.parse().ok().filter(|i| *i > 0)),
        _ => (None, None),
    }
}

/// The scope control's value: the project when there is one — the narrower —, else the solution.
fn scope_value(filter: &BacklogFilter) -> String {
    match (filter.project_id, filter.solution_id) {
        (Some(id), _) => format!("project:{id}"),
        (None, Some(id)) => format!("solution:{id}"),
        (None, None) => String::new(),
    }
}

/// The scope control's value read back: a project or a solution — choosing one takes the other off.
fn scope_of(value: &str) -> (Option<i64>, Option<i64>) {
    match value.split_once(':') {
        Some(("project", id)) => (id.parse().ok().filter(|i| *i > 0), None),
        Some(("solution", id)) => (None, id.parse().ok().filter(|i| *i > 0)),
        _ => (None, None),
    }
}

/// The filters above the table: each change is handed to the page, which reads the first page again
/// and drops the selection.
#[component]
pub(super) fn Filters(
    lang: Lang,
    filter: Signal<BacklogFilter>,
    /// The tools that reported an issue the reader sees; none read, no choice offered.
    tools: Vec<String>,
    /// The repositories and images the reader sees, as `repository:12` or `container:3` and a name.
    #[props(default)]
    targets: Vec<(String, String)>,
    /// The solutions and projects of the tree the reader sees, as `solution:2` or `project:7` and a name.
    #[props(default)]
    scopes: Vec<(String, String)>,
    on_change: EventHandler<BacklogFilter>,
) -> Element {
    let l = lang;
    let current = filter();
    let target = target_value(&current);
    let scope = scope_value(&current);
    let numbered = |value: &str, listed: &[(String, String)]| {
        (!value.is_empty() && !listed.iter().any(|(v, _)| v == value)).then(|| {
            let id = value.split_once(':').map_or(value, |(_, id)| id);
            (
                value.to_owned(),
                fill(FilterWords::Numbered.get(l), &[("id", id)]),
            )
        })
    };
    let targets: Vec<(String, String)> = numbered(&target, &targets)
        .into_iter()
        .chain(targets)
        .collect();
    let scopes: Vec<(String, String)> = numbered(&scope, &scopes)
        .into_iter()
        .chain(scopes)
        .collect();
    let asks_dates = current.asks_dates();
    let date = |text: String| iso_day(&text);
    let edit = move |change: &dyn Fn(&mut BacklogFilter)| {
        let mut next = filter();
        change(&mut next);
        on_change.call(next);
    };
    let pick = |value: String| Some(value).filter(|v| !v.is_empty());
    // What the bar shows: the search and the three narrowings most asked for, then the severities as chips. The
    // rest folds under "More filters", which opens itself when one of them narrows a list no tab names — a link
    // that hides the settled triage shows the switch that does.
    // The state is the tabs' to show, and a list a tab names exactly counts nothing folded.
    let folded = [
        current.triage_status.is_some(),
        !scope.is_empty(),
        current.owasp_category.is_some(),
        current.identifier.is_some(),
        asks_dates,
        current.unsettled,
        current.only_direct,
    ]
    .into_iter()
    .filter(|on| *on)
    .count();
    let folded = if View::of(&current).is_some() {
        0
    } else {
        folded
    };
    let open_more = folded > 0;
    rsx! {
        div { class: "filters primary",
            input { r#type: "search", value: "{current.search}", maxlength: "200",
                placeholder: Text::IssuesSearchPlaceholder.get(l), aria_label: Text::IssuesSearchLabel.get(l),
                onchange: move |e| edit(&|f| f.search = e.value()) }
            select { aria_label: Text::IssuesColType.get(l),
                onchange: move |e| edit(&|f| f.kind = pick(e.value())),
                option { value: "", {Text::IssuesColType.get(l)} }
                for value in FindingType::ALL.iter().map(|t| t.wire_name()) {
                    option { value, selected: current.kind.as_deref() == Some(value), {finding_type(l, value)} }
                }
            }
            select { aria_label: FilterWords::Target.get(l),
                onchange: move |e| edit(&|f| {
                    let (repository, container) = target_of(&e.value());
                    f.repository_id = repository;
                    f.container_id = container;
                }),
                option { value: "", selected: target.is_empty(), {FilterWords::TargetAny.get(l)} }
                for (value, label) in targets.iter() {
                    option { key: "{value}", value: "{value}", selected: *value == target, "{label}" }
                }
            }
            if !tools.is_empty() {
                select { aria_label: Text::IssuesColTool.get(l),
                    onchange: move |e| edit(&|f| f.tool = pick(e.value())),
                    option { value: "", {Text::IssuesFilterToolAny.get(l)} }
                    for value in tools.iter() {
                        option { key: "{value}", value: "{value}", selected: current.tool.as_deref() == Some(value.as_str()), "{value}" }
                    }
                }
            }
        }
        div { class: "chip-rows",
            div { class: "chips", role: "group", aria_label: Text::IssuesFilterSeverity.get(l),
                button { r#type: "button", class: "chip",
                    aria_pressed: if current.severity.is_none() { "true" } else { "false" },
                    onclick: move |_| edit(&|f| f.severity = None),
                    {Text::IssuesSeverityAny.get(l)} }
                for value in Severity::ALL.iter().map(|s| s.wire_name()) {
                    button { key: "{value}", r#type: "button", class: "chip severity-{value}",
                        aria_pressed: if current.severity.as_deref() == Some(value) { "true" } else { "false" },
                        onclick: move |_| edit(&|f| {
                            f.severity = if f.severity.as_deref() == Some(value) { None } else { Some(value.to_owned()) };
                        }),
                        {severity(l, Some(value))} }
                }
            }
            div { class: "chips",
                button { r#type: "button", class: "chip kev",
                    aria_pressed: if current.only_kev { "true" } else { "false" },
                    onclick: move |_| edit(&|f| f.only_kev = !f.only_kev),
                    {Text::IssuesFilterKevLabel.get(l)} }
                button { r#type: "button", class: "chip",
                    aria_pressed: if current.overdue { "true" } else { "false" },
                    onclick: move |_| edit(&|f| f.overdue = !f.overdue),
                    {Text::IssuesFilterOverdue.get(l)} }
            }
        }
        details { class: "more-filters", open: open_more,
            summary { {Text::IssuesMoreFilters.get(l)}
                if folded > 0 { " " span { class: "count", "{folded}" } }
            }
            div { class: "filters",
                select { aria_label: Text::IssuesFilterState.get(l),
                    onchange: move |e| edit(&|f| f.state = e.value()),
                    for (value, text) in [("open", Text::IssuesStatesOpen), ("resolved", Text::IssuesStatesResolved), ("all", Text::IssuesStatesAll)] {
                        option { value, selected: current.state == value, {text.get(l)} }
                    }
                }
                select { aria_label: Text::IssuesColTriage.get(l),
                    onchange: move |e| edit(&|f| f.triage_status = pick(e.value())),
                    option { value: "", {Text::IssuesColTriage.get(l)} }
                    for value in TriageStatus::ALL.iter().map(|t| t.wire_name()) {
                        option { value, selected: current.triage_status.as_deref() == Some(value), {triage_status(l, value)} }
                    }
                }
                select { aria_label: FilterWords::Scope.get(l),
                    onchange: move |e| edit(&|f| {
                        let (project, solution) = scope_of(&e.value());
                        f.project_id = project;
                        f.solution_id = solution;
                    }),
                    option { value: "", selected: scope.is_empty(), {FilterWords::ScopeAny.get(l)} }
                    for (value, label) in scopes.iter() {
                        option { key: "{value}", value: "{value}", selected: *value == scope, "{label}" }
                    }
                }
                select { aria_label: FilterWords::Owasp.get(l),
                    onchange: move |e| edit(&|f| f.owasp_category = owasp_category(&e.value())),
                    option { value: "", selected: current.owasp_category.is_none(), {FilterWords::OwaspNone.get(l)} }
                    option { value: "any", selected: current.owasp_category.as_deref() == Some("any"), {FilterWords::OwaspAny.get(l)} }
                    for (id, title) in CATEGORIES {
                        option { key: "{id}", value: "{id}", selected: current.owasp_category.as_deref() == Some(id), "{id} " {crate::i18n::owasp::category(l, id, title)} }
                    }
                }
                input { r#type: "text", value: current.identifier.clone().unwrap_or_default(), maxlength: "255",
                    aria_label: FilterWords::Identifier.get(l),
                    placeholder: FilterWords::IdentifierPlaceholder.get(l), title: FilterWords::IdentifierHint.get(l),
                    onchange: move |e| edit(&|f| f.identifier = Some(e.value().trim().to_owned()).filter(|v| !v.is_empty())) }
            }
            details { class: "filter-dates", open: asks_dates,
                summary { {FilterWords::Dates.get(l)} }
                p { class: "hint", {FilterWords::DatesHint.get(l)} }
                div { class: "filters",
                    label { {FilterWords::OpenAt.get(l)}
                        input { r#type: "date", value: current.open_at.clone().unwrap_or_default(),
                            onchange: move |e| edit(&|f| f.open_at = date(e.value())) } }
                    label { {FilterWords::FirstSeenFrom.get(l)}
                        input { r#type: "date", value: current.first_seen_from.clone().unwrap_or_default(),
                            max: current.first_seen_to.clone().unwrap_or_default(),
                            onchange: move |e| edit(&|f| f.first_seen_from = date(e.value())) } }
                    label { {FilterWords::FirstSeenTo.get(l)}
                        input { r#type: "date", value: current.first_seen_to.clone().unwrap_or_default(),
                            min: current.first_seen_from.clone().unwrap_or_default(),
                            onchange: move |e| edit(&|f| f.first_seen_to = date(e.value())) } }
                    label { {FilterWords::ResolvedFrom.get(l)}
                        input { r#type: "date", value: current.resolved_from.clone().unwrap_or_default(),
                            max: current.resolved_to.clone().unwrap_or_default(),
                            onchange: move |e| edit(&|f| f.resolved_from = date(e.value())) } }
                    label { {FilterWords::ResolvedTo.get(l)}
                        input { r#type: "date", value: current.resolved_to.clone().unwrap_or_default(),
                            min: current.resolved_from.clone().unwrap_or_default(),
                            onchange: move |e| edit(&|f| f.resolved_to = date(e.value())) } }
                    label { {FilterWords::ReopenedFrom.get(l)}
                        input { r#type: "date", value: current.reopened_from.clone().unwrap_or_default(),
                            max: current.reopened_to.clone().unwrap_or_default(),
                            onchange: move |e| edit(&|f| f.reopened_from = date(e.value())) } }
                    label { {FilterWords::ReopenedTo.get(l)}
                        input { r#type: "date", value: current.reopened_to.clone().unwrap_or_default(),
                            min: current.reopened_from.clone().unwrap_or_default(),
                            onchange: move |e| edit(&|f| f.reopened_to = date(e.value())) } }
                    if asks_dates {
                        button { r#type: "button", class: "secondary",
                            onclick: move |_| edit(&|f| {
                                f.open_at = None;
                                f.first_seen_from = None;
                                f.first_seen_to = None;
                                f.resolved_from = None;
                                f.resolved_to = None;
                                f.reopened_from = None;
                                f.reopened_to = None;
                            }),
                            {FilterWords::ClearDates.get(l)} }
                    }
                }
            }
            div { class: "switches",
                label { input { r#type: "checkbox", checked: current.unsettled,
                    onchange: move |e| edit(&|f| f.unsettled = e.checked()) }
                    {Text::IssuesFilterUnsettled.get(l)} " " small { {Text::IssuesFilterUnsettledHint.get(l)} } }
                label { input { r#type: "checkbox", checked: current.only_direct,
                    onchange: move |e| edit(&|f| f.only_direct = e.checked()) }
                    {Text::IssuesFilterDirect.get(l)} " " small { {Text::IssuesFilterDirectHint.get(l)} } }
            }
        }
    }
}

/// The repositories and images the reader sees, as the target control offers them.
pub(super) fn target_choices(
    l: Lang,
    repositories: Option<Vec<vectispire_contracts::target_view::RepositorySummary>>,
    containers: Option<Vec<vectispire_contracts::target_view::ContainerSummary>>,
) -> Vec<(String, String)> {
    let repositories = repositories.unwrap_or_default().into_iter().map(|r| {
        (
            format!("repository:{}", r.id),
            fill(
                FilterWords::TargetRepository.get(l),
                &[("name", &r.display_name)],
            ),
        )
    });
    let containers = containers.unwrap_or_default().into_iter().map(|c| {
        (
            format!("container:{}", c.id),
            fill(FilterWords::TargetImage.get(l), &[("name", &c.reference)]),
        )
    });
    repositories.chain(containers).collect()
}

/// The solutions and their projects the reader sees, as the scope control offers them.
pub(super) fn scope_choices(
    l: Lang,
    tree: Option<vectispire_contracts::solution_tree::SolutionTree>,
) -> Vec<(String, String)> {
    let mut choices = Vec::new();
    for solution in tree.map(|t| t.solutions).unwrap_or_default() {
        choices.push((
            format!("solution:{}", solution.id),
            fill(
                FilterWords::ScopeSolution.get(l),
                &[("name", &solution.name)],
            ),
        ));
        for project in &solution.projects {
            choices.push((
                format!("project:{}", project.id),
                fill(
                    FilterWords::ScopeProject.get(l),
                    &[("name", &format!("{} / {}", solution.name, project.name))],
                ),
            ));
        }
    }
    choices
}
