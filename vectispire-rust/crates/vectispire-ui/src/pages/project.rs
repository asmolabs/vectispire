//! One project, read on its own: its solution, its figures over what the reader sees, and its components
//! merged across its visible targets, each target with what was read of it. A project that does not exist
//! and one the reader sees nothing of are the same 404, and the page says so in one sentence. The
//! project's compliance is its module's section; its scan plugins, its reports and its export are sections of
//! their own below the components ([`super::project_plugins`], [`super::project_reports`]).

use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::minute;
use super::{BacklogLink, Loaded, LoadedValue, use_api};
use crate::api::BacklogFilter;
use crate::app::{Route, use_lang};
use crate::i18n::checklists::Words as ChecklistWords;
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::role::Role;
use vectispire_contracts::solution_tree::{
    InventoryWire, MergedComponentView, ProjectDetail, TargetInventoryView,
};
use vectispire_contracts::target::TargetKind;

/// What was read of a target's inventory, in words.
#[must_use]
pub fn inventory_words(lang: Lang, target: &TargetInventoryView) -> String {
    match target.inventory {
        InventoryWire::Listed => fill(
            if target.component_count == 1 {
                Text::ProjectInventoryListedOne
            } else {
                Text::ProjectInventoryListedOther
            }
            .get(lang),
            &[("count", &target.component_count.to_string())],
        ),
        InventoryWire::Empty => Text::ProjectInventoryEmpty.get(lang).to_owned(),
        InventoryWire::Absent => Text::ProjectInventoryAbsent.get(lang).to_owned(),
        InventoryWire::NeverScanned => Text::ProjectInventoryNeverScanned.get(lang).to_owned(),
    }
}

/// The components whose name holds `filter`, case aside — all of them for an empty filter.
#[must_use]
pub fn filtered(components: &[MergedComponentView], filter: &str) -> Vec<MergedComponentView> {
    let wanted = filter.trim().to_lowercase();
    components
        .iter()
        .filter(|c| wanted.is_empty() || c.name.to_lowercase().contains(&wanted))
        .cloned()
        .collect()
}

/// A target of the project's backlog, by its kind.
fn target_backlog(kind: TargetKind, id: i64) -> BacklogFilter {
    match kind {
        TargetKind::Container => BacklogFilter {
            container_id: Some(id),
            ..BacklogFilter::default()
        },
        TargetKind::Repository => BacklogFilter {
            repository_id: Some(id),
            ..BacklogFilter::default()
        },
    }
}

/// Each visible target and what was read of it — a pure component: one line a target, its kind as a tag, what
/// its inventory held, its issues and its last scan.
#[component]
pub fn TargetInventoryList(lang: Lang, targets: Vec<TargetInventoryView>) -> Element {
    let l = lang;
    rsx! {
        section { class: "card project-targets",
            div { class: "card-head", h2 { {Text::ProjectTargetsTitle.get(l)} } }
            if targets.is_empty() {
                p { class: "empty", {Text::SolutionsNoRepositories.get(l)} }
            } else {
                ul { class: "targets",
                    for target in targets {
                        li { key: "{target.kind}-{target.id}",
                            span { class: "tag", {if target.kind == TargetKind::Container { Text::ComplianceKindImage.get(l) } else { Text::ComplianceKindRepository.get(l) }} }
                            span { class: "target-name",
                                strong { title: "{target.name}", {super::targets::short_image(&target.name)} }
                                small { class: if matches!(target.inventory, InventoryWire::Listed) { "muted" } else { "warning-ink" },
                                    " \u{2014} " {inventory_words(l, &target)} } }
                            span { class: "target-links",
                                BacklogLink { filter: target_backlog(target.kind, target.id),
                                    label: fill(FilterWords::IssuesOfNamed.get(l), &[("name", &target.name)]),
                                    {FilterWords::IssuesOfTarget.get(l)} }
                                if let (Some(scan), Some(at)) = (target.scan_id, target.scanned_at) {
                                    " \u{b7} "
                                    super::RouteLink { to: Route::ScanDetail { id: scan },
                                        {fill(Text::ProjectScannedAt.get(l), &[("at", &minute(at))])} }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The merged components, sortable and paged — a pure component.
#[component]
pub fn ComponentTable(lang: Lang, components: Vec<MergedComponentView>) -> Element {
    let l = lang;
    let table = use_table();
    let total = components.len();
    let rows = table.arrange(&components, |component, column| match column {
        "version" => SortKey::text(component.version.as_deref().unwrap_or_default()),
        "type" => SortKey::text(component.kind.as_deref().unwrap_or_default()),
        "carriers" => SortKey::number(i64::try_from(component.targets.len()).ok()),
        _ => SortKey::text(&component.name),
    });
    rsx! {
        div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Text::ProjectComponentsTitle.get(l),
        table { class: "components",
            thead { tr {
                SortHeader { table, column: "name", label: Text::ProjectColName.get(l) }
                SortHeader { table, column: "version", label: Text::ProjectColVersion.get(l), class: "version" }
                SortHeader { table, column: "type", label: Text::ProjectColType.get(l), class: "kind" }
                SortHeader { table, column: "carriers", label: Text::ProjectColCarriers.get(l) }
            } }
            tbody {
                if components.is_empty() {
                    tr { td { colspan: "4", class: "empty", {Text::ProjectNoComponents.get(l)} } }
                }
                for (index, component) in rows.iter().enumerate() {
                    tr { key: "{component.name}-{index}",
                        td { class: "what",
                            strong { "{component.name}" }
                            if let Some(purl) = &component.purl { small { class: "muted", code { "{purl}" } } }
                        }
                        td { class: "version", {component.version.clone().map_or_else(|| rsx! { span { class: "muted", "\u{2014}" } }, |v| rsx! { code { "{v}" } })} }
                        td { class: "kind", {component.kind.clone().unwrap_or_else(|| "\u{2014}".to_owned())} }
                        td { class: "carriers",
                            for carrier in component.targets.iter() {
                                span { key: "{carrier.kind}-{carrier.id}", class: "tag", title: "{carrier.name}", {super::targets::short_image(&carrier.name)} }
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

/// The project's header: its solution, description and figures — a pure component.
#[component]
pub fn ProjectHeader(lang: Lang, project: ProjectDetail) -> Element {
    let l = lang;
    let solution = project
        .solution
        .name
        .clone()
        .unwrap_or_else(|| Text::ProjectSolutionUnreadable.get(l).to_owned());
    let count = |n: usize| n.to_string();
    rsx! {
        div { class: "page-head with-action",
            div {
                h1 { "{project.name}" }
                p { class: "subtitle", {fill(Text::ProjectInSolution.get(l), &[("solution", &solution)])} }
                if let Some(description) = &project.description {
                    p { class: "lead", "{description}" }
                }
            }
            div { class: "head-actions",
                super::RouteLink { to: Route::ProjectCompliance { id: project.id }, {Text::ProjectComplianceLink.get(l)} }
                // The checklist is shown only to those who see the whole project — the server's guard, the same flag.
                if project.checklists_visible {
                    span { class: "visually-hidden", {Text::SolutionsChecklistOpen.get(l)} " " }
                    super::RouteLink { to: Route::ProjectChecklist { id: project.id }, {ChecklistWords::ProjectLink.get(l)} }
                    super::RouteLink { to: Route::ProjectAsvs { id: project.id }, {crate::i18n::asvs::Words::ProjectLink.get(l)} }
                }
            }
        }
        if project.partial {
            p { class: "warning", {fill(Text::SolutionsPartial.get(l), &[("count", &count(project.repository_count)), ("images", &count(project.container_count))])} }
        }
        div { class: "kpis",
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ProjectKpiRepositories.get(l)} }
                p { class: "kpi-value", "{project.repository_count}" } }
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ProjectKpiImages.get(l)} }
                p { class: "kpi-value", "{project.container_count}" } }
            div { class: "card kpi project-open",
                p { class: "kpi-label", {Text::ProjectKpiOpen.get(l)} }
                p { class: if project.open_issues.critical > 0 { "kpi-value danger-ink" } else { "kpi-value" },
                    if project.open_issues.total > 0 {
                        BacklogLink { filter: BacklogFilter { project_id: Some(project.id), unsettled: true, ..BacklogFilter::default() },
                            label: FilterWords::IssuesOfProject.get(l).to_owned(),
                            "{project.open_issues.total}" }
                    } else { "0" } }
                p { class: "kpi-note",
                    super::solutions::OpenIssueLinks { lang: l, open: project.open_issues, name: project.name.clone(),
                        scope: BacklogFilter { project_id: Some(project.id), ..BacklogFilter::default() } } }
            }
        }
    }
}

/// The project page: "My project in one page" in the simplified view, the full page with its components in the
/// normal one — two components, so that neither's hooks depend on the switch.
#[component]
pub fn ProjectPage(id: i64) -> Element {
    let simplified = use_session()
        .read()
        .as_ref()
        .is_some_and(|s| s.user.view == vectispire_contracts::view::ViewMode::Simplified);
    if simplified {
        rsx! { super::ProjectGlance { id } }
    } else {
        rsx! { FullProjectPage { id } }
    }
}

#[component]
pub fn FullProjectPage(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let detail = use_api(move |api, token| async move { api.project(&token, id).await });
    crate::page::use_subject(Route::ProjectPage { id }, detail.loaded().map(|p| p.name));
    let inventory =
        use_api(move |api, token| async move { api.project_components(&token, id).await });
    let mut filter = use_signal(String::new);
    // The plugins' route is governance's: asked by anyone else it refuses, and the page showed that refusal
    // as an error where there was nothing wrong — the section is drawn only for those who may read it.
    let reads_plugins = session()
        .map(|s| s.role())
        .is_some_and(Role::can_read_governance);

    let header = Loaded::of(l, detail)
        .lead(Text::ProjectErrorLoad.get(l))
        // Absent and hidden are one answer by design: the page cannot tell them apart, and does not try.
        .refusal(|failure| {
            (failure.status == 404).then(|| {
                rsx! {
                    h1 { {Text::ProjectTitle.get(l)} }
                    p { class: "empty", {Text::ProjectNotFound.get(l)} }
                }
            })
        })
        .show(|project| rsx! { ProjectHeader { lang: l, project: project.clone() } });
    let found = detail.loaded().is_some();
    let components = if !found {
        rsx! {}
    } else {
        Loaded::of(l, inventory).lead(Text::ProjectErrorComponents.get(l)).show(|merged| {
            let unlisted = merged
                .targets
                .iter()
                .filter(|t| {
                    matches!(
                        t.inventory,
                        InventoryWire::Absent | InventoryWire::NeverScanned
                    )
                })
                .count();
            let shown = filtered(&merged.components, &filter());
            rsx! {
                TargetInventoryList { lang: l, targets: merged.targets.clone() }
                section { class: "card project-components",
                    div { class: "card-head",
                        h2 { {Text::ProjectComponentsTitle.get(l)} }
                        div { class: "head-filter",
                            label { class: "visually-hidden", r#for: "component-filter", {Text::ProjectFilterLabel.get(l)} }
                            input { id: "component-filter", r#type: "search", placeholder: Text::ProjectFilterLabel.get(l),
                                value: "{filter}", oninput: move |e| filter.set(e.value()) }
                            small { class: "muted", {fill(Text::ProjectComponentCount.get(l), &[("shown", &shown.len().to_string()), ("total", &merged.components.len().to_string())])} }
                        }
                    }
                    // A target that lists nothing is not a target without components: the list then speaks for
                    // part of the project only, and says so (decision 0007).
                    if !merged.complete {
                        p { class: "warning", role: "status",
                            {fill(if unlisted == 1 { Text::ProjectIncompleteOne } else { Text::ProjectIncompleteOther }.get(l), &[("count", &unlisted.to_string())])}
                        }
                    }
                    if merged.partial {
                        p { class: "notice", {Text::ProjectComponentsPartial.get(l)} }
                    }
                    ComponentTable { key: "{filter}", lang: l, components: shown }
                }
            }
    })
    };

    rsx! {
        section { class: "project-page",
            p { class: "back", Link { to: Route::Solutions {}, "\u{2190} " {Text::ProjectBack.get(l)} } }
            {header}
            {components}
            // Below the components, once the project is read: what runs on it and what leaves with it.
            if let Some(project) = detail.loaded() {
                if reads_plugins {
                    super::ProjectPlugins { lang: l, project: project.clone() }
                }
                super::ProjectReports { lang: l, project: id, partial: project.partial }
            }
        }
    }
}
