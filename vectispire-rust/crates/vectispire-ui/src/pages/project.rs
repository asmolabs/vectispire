//! One project, read on its own: its solution, its figures over what the reader sees, and its components
//! merged across its visible targets, each target with what was read of it. A project that does not exist
//! and one the reader sees nothing of are the same 404, and the page says so in one sentence. The
//! project's compliance, its reports and its export are their modules' sections.

use super::failure_text;
use super::solutions::open_issues_line;
use super::words::minute;
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::checklists::Words as ChecklistWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::solution_tree::{
    InventoryWire, MergedComponentView, ProjectDetail, TargetInventoryView,
};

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

/// Each visible target and what was read of it — a pure component.
#[component]
pub fn TargetInventoryList(lang: Lang, targets: Vec<TargetInventoryView>) -> Element {
    let l = lang;
    rsx! {
        h3 { {Text::ProjectTargetsTitle.get(l)} }
        if targets.is_empty() {
            p { class: "muted", {Text::SolutionsNoRepositories.get(l)} }
        }
        ul { class: "targets",
            for target in targets {
                li { key: "{target.kind}-{target.id}",
                    span { aria_hidden: "true", {if target.kind == "container" { "▣ " } else { "⎇ " }} }
                    strong { "{target.name}" }
                    " — " {inventory_words(l, &target)}
                    if let (Some(scan), Some(at)) = (target.scan_id, target.scanned_at) {
                        " · "
                        Link { to: Route::ScanDetail { id: scan },
                            {fill(Text::ProjectScannedAt.get(l), &[("at", &minute(at))])} }
                    }
                }
            }
        }
    }
}

/// The merged components — a pure component.
#[component]
pub fn ComponentTable(lang: Lang, components: Vec<MergedComponentView>) -> Element {
    let l = lang;
    rsx! {
        table {
            thead { tr {
                th { {Text::ProjectColName.get(l)} }
                th { {Text::ProjectColVersion.get(l)} }
                th { {Text::ProjectColType.get(l)} }
                th { {Text::ProjectColCarriers.get(l)} }
            } }
            tbody {
                if components.is_empty() {
                    tr { td { colspan: "4", {Text::ProjectNoComponents.get(l)} } }
                }
                for (index, component) in components.into_iter().enumerate() {
                    tr { key: "{index}",
                        td {
                            strong { "{component.name}" }
                            if let Some(purl) = &component.purl { br {} small { "{purl}" } }
                        }
                        td { {component.version.clone().unwrap_or_else(|| "—".to_owned())} }
                        td { {component.kind.clone().unwrap_or_else(|| "—".to_owned())} }
                        td {
                            {component.targets.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", ")}
                        }
                    }
                }
            }
        }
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
        h1 { "{project.name}" }
        p { class: "muted", {fill(Text::ProjectInSolution.get(l), &[("solution", &solution)])} }
        if let Some(description) = &project.description {
            p { "{description}" }
        }
        p { class: "facts",
            {fill(Text::SolutionsRepositoryCount.get(l), &[("count", &count(project.repository_count))])}
            " · "
            {fill(Text::SolutionsContainerCount.get(l), &[("count", &count(project.container_count))])}
            if project.partial {
                " · "
                {fill(Text::SolutionsPartial.get(l), &[("count", &count(project.repository_count)), ("images", &count(project.container_count))])}
            }
        }
        p { class: "issues",
            {fill(Text::ProjectOpenIssues.get(l), &[("count", &project.open_issues.total.to_string())])}
            " — " {open_issues_line(l, &project.open_issues)}
        }
        // The checklist is shown only to those who see the whole project — the server's guard, the same flag.
        if project.checklists_visible {
            p { {Text::SolutionsChecklistOpen.get(l)} " "
                Link { to: Route::ProjectChecklist { id: project.id }, {ChecklistWords::ProjectLink.get(l)} } }
        }
    }
}

#[component]
pub fn ProjectPage(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || session().map(|s| s.token).unwrap_or_default();
    let detail = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.project(&token, id).await }
        }
    });
    let inventory = use_resource({
        let api = api.clone();
        move || {
            let api = api.clone();
            let token = token();
            async move { api.project_components(&token, id).await }
        }
    });
    let mut filter = use_signal(String::new);

    let header = match &*detail.read() {
        None => rsx! { p { {Text::CommonLoading.get(l)} } },
        // Absent and hidden are one answer by design: the page cannot tell them apart, and does not try.
        Some(Err(failure)) if failure.status == 404 => rsx! {
            h1 { {Text::ProjectTitle.get(l)} }
            p { class: "empty", {Text::ProjectNotFound.get(l)} }
        },
        Some(Err(failure)) => rsx! {
            p { class: "error", role: "alert", {Text::ProjectErrorLoad.get(l)} " " "{failure_text(l, failure)}" }
        },
        Some(Ok(project)) => rsx! { ProjectHeader { lang: l, project: project.clone() } },
    };
    let found = matches!(&*detail.read(), Some(Ok(_)));
    let components = match &*inventory.read() {
        _ if !found => rsx! {},
        None => rsx! { p { {Text::CommonLoading.get(l)} } },
        Some(Err(failure)) => rsx! {
            p { class: "error", role: "alert", {Text::ProjectErrorComponents.get(l)} " " "{failure_text(l, failure)}" }
        },
        Some(Ok(merged)) => {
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
                // A target that lists nothing is not a target without components: the list then speaks for
                // part of the project only, and says so (decision 0007).
                if !merged.complete {
                    p { class: "warning", role: "status",
                        {fill(if unlisted == 1 { Text::ProjectIncompleteOne } else { Text::ProjectIncompleteOther }.get(l), &[("count", &unlisted.to_string())])}
                    }
                }
                if merged.partial {
                    p { class: "muted", {Text::ProjectComponentsPartial.get(l)} }
                }
                TargetInventoryList { lang: l, targets: merged.targets.clone() }
                label { {Text::ProjectFilterLabel.get(l)}
                    input { r#type: "search", value: "{filter}", oninput: move |e| filter.set(e.value()) } }
                small { {fill(Text::ProjectComponentCount.get(l), &[("shown", &shown.len().to_string()), ("total", &merged.components.len().to_string())])} }
                ComponentTable { lang: l, components: shown }
            }
        }
    };

    rsx! {
        section {
            Link { to: Route::Solutions {}, "← " {Text::ProjectBack.get(l)} }
            {header}
            if found {
                h2 { {Text::ProjectComponentsTitle.get(l)} }
            }
            {components}
        }
    }
}
