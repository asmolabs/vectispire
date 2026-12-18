//! The solutions tree — every account reads it, and reads only what it may see: the server builds it over
//! the reader's visibility, and a project seen through one of its repositories is marked partial, in words,
//! beside its figures. What the Angular screen let an administrator do: create, rename and describe a
//! solution or a project, move a project to another solution, delete either after a confirmation saying
//! what that takes away, and file a repository or an image into a project, move it, or take it out — each
//! filing said to be the access change it is. The plugins of a project are the plugins screen's.

use super::failure_text;
use super::{BacklogLink, Loaded, severity_filter, target_filter, use_api};
use crate::api::{Api, ApiFailure, BacklogFilter};
use crate::app::{Route, use_lang};
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::{Lang, Text, fill};
use crate::icons::{Glyph, Icon};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::solution_tree::{
    OpenIssues, ProjectNode, SolutionNode, SolutionTree, TargetRef,
};
use vectispire_contracts::solutions::{NodeRequest, ProjectChangeRequest};
use vectispire_contracts::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// A repository or an image the tree lists, with its kind: the two are numbered apart, and filing one
/// through the other's route would move the wrong thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub target: ScanTarget,
    pub name: String,
}

impl Listed {
    fn repository(reference: &TargetRef) -> Self {
        Self {
            target: ScanTarget::Repository(RepositoryId(reference.id)),
            name: reference.name.clone(),
        }
    }

    fn image(reference: &TargetRef) -> Self {
        Self {
            target: ScanTarget::Container(ContainerId(reference.id)),
            name: reference.name.clone(),
        }
    }
}

/// What a button of the tree asks of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum TreeAction {
    /// The project's own page.
    Open(i64),
    NewSolution,
    EditSolution(SolutionNode),
    DeleteSolution(SolutionNode),
    NewProject(SolutionNode),
    EditProject(ProjectNode),
    MoveProject(ProjectNode),
    DeleteProject(ProjectNode),
    /// File into a project — from no project (`from: None`) or out of another.
    File {
        listed: Listed,
        from: Option<ProjectNode>,
    },
    Unfile {
        listed: Listed,
        project: ProjectNode,
    },
}

/// The open issues by severity, worst first, the empty ones left out — or "no open issues".
#[must_use]
pub fn open_issues_line(lang: Lang, open: &OpenIssues) -> String {
    if open.total == 0 {
        return Text::SolutionsNoOpenIssues.get(lang).to_owned();
    }
    [
        (open.critical, Text::SeveritiesCritical),
        (open.high, Text::SeveritiesHigh),
        (open.medium, Text::SeveritiesMedium),
        (open.low, Text::SeveritiesLow),
        (open.negligible, Text::SeveritiesNegligible),
        (open.unknown, Text::SeveritiesUnknown),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, severity)| format!("{} {count}", severity.get(lang)))
    .collect::<Vec<_>>()
    .join(" · ")
}

/// The open issues by severity as [`open_issues_line`] writes them, each figure a link to the list it counts —
/// this scope's issues of that severity, open, settled triage left out, as the figure counts them.
#[component]
pub fn OpenIssueLinks(lang: Lang, open: OpenIssues, scope: BacklogFilter, name: String) -> Element {
    let l = lang;
    if open.total == 0 {
        return rsx! { {Text::SolutionsNoOpenIssues.get(l)} };
    }
    let figures: Vec<(i64, Text, &str)> = [
        (open.critical, Text::SeveritiesCritical, "critical"),
        (open.high, Text::SeveritiesHigh, "high"),
        (open.medium, Text::SeveritiesMedium, "medium"),
        (open.low, Text::SeveritiesLow, "low"),
        (open.negligible, Text::SeveritiesNegligible, "negligible"),
        (open.unknown, Text::SeveritiesUnknown, "unknown"),
    ]
    .into_iter()
    .filter(|(count, _, _)| *count > 0)
    .collect();
    rsx! {
        span { class: "issue-tags",
            for (count, word, wire) in figures {
                BacklogLink { key: "{wire}", filter: severity_filter(wire).with_scope(&scope), class: "tag severity-{wire}",
                    label: fill(FilterWords::OpenIssuesOf.get(l), &[("name", &name)]),
                    "{word.get(l)} {count}" }
                " "
            }
        }
    }
}

/// A project's figures in words: its counts, whether it is partial, its languages and what is unknown.
fn project_facts(lang: Lang, project: &ProjectNode) -> Vec<String> {
    let count = |n: usize| n.to_string();
    let mut facts = vec![
        fill(
            Text::SolutionsRepositoryCount.get(lang),
            &[("count", &count(project.repository_count))],
        ),
        fill(
            Text::SolutionsContainerCount.get(lang),
            &[("count", &count(project.container_count))],
        ),
    ];
    if project.partial {
        facts.push(fill(
            Text::SolutionsPartial.get(lang),
            &[
                ("count", &count(project.repository_count)),
                ("images", &count(project.container_count)),
            ],
        ));
    }
    if !project.detected_languages.is_empty() {
        let languages: Vec<&str> = project
            .detected_languages
            .iter()
            .map(|language| language.wire_name())
            .collect();
        facts.push(fill(
            Text::SolutionsLanguages.get(lang),
            &[("languages", &languages.join(", "))],
        ));
    }
    if !project.languages_unknown_for.is_empty() {
        let unknown = project.languages_unknown_for.len();
        facts.push(fill(
            if unknown == 1 {
                Text::SolutionsLanguagesUnknownOne.get(lang)
            } else {
                Text::SolutionsLanguagesUnknown.get(lang)
            },
            &[("count", &count(unknown))],
        ));
    }
    facts
}

/// The targets of a project or of "no project", each with its administrator's buttons.
#[component]
fn TargetList(
    lang: Lang,
    listed: Vec<Listed>,
    project: Option<ProjectNode>,
    administers: bool,
    on_action: EventHandler<TreeAction>,
) -> Element {
    let l = lang;
    rsx! {
        ul { class: "targets",
            for item in listed {
                {
                    // Drawn glyphs of one width: the two characters had two, and the names after them did not line up.
                    let glyph = match item.target { ScanTarget::Repository(_) => Glyph::Branch, ScanTarget::Container(_) => Glyph::Container };
                    let file = TreeAction::File { listed: item.clone(), from: project.clone() };
                    let unfile = project.clone().map(|project| TreeAction::Unfile { listed: item.clone(), project });
                    rsx! {
                        li { key: "{item.target}",
                            span { class: "target-icon", aria_hidden: "true", Icon { glyph } }
                            // The target's own backlog, as the tree has always offered it.
                            // An image's digest cut as on the images' screen: the whole reference wrapped across the card.
                            span { title: "{item.name}",
                                BacklogLink { filter: target_filter(item.target),
                                    {match item.target { ScanTarget::Container(_) => super::targets::short_image(&item.name), ScanTarget::Repository(_) => item.name.clone() }} } }
                            // A target's gestures behind its menu: a button and a ✕ after every name made the
                            // cards a column of controls.
                            if administers {
                                details { class: "row-menu",
                                    summary { aria_label: fill(Text::TargetsMenuAria.get(l), &[("name", &item.name)]), "\u{22ef}" }
                                    div { class: "menu-list",
                                        button { r#type: "button", class: "menu-item",
                                            aria_label: fill(Text::SolutionsAriaFile.get(l), &[("name", &item.name)]),
                                            onclick: move |_| on_action.call(file.clone()),
                                            {Text::SolutionsFile.get(l)}
                                        }
                                        if let Some(unfile) = unfile {
                                            button { r#type: "button", class: "menu-item danger",
                                                aria_label: fill(Text::SolutionsAriaUnfile.get(l), &[("name", &item.name)]),
                                                onclick: move |_| on_action.call(unfile.clone()),
                                                {crate::i18n::access::AccessWords::SolutionsMenuUnfile.get(l)}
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
}

/// One project's card.
#[component]
fn ProjectCard(
    lang: Lang,
    project: ProjectNode,
    administers: bool,
    movable: bool,
    on_action: EventHandler<TreeAction>,
) -> Element {
    let l = lang;
    let listed: Vec<Listed> = project
        .repositories
        .iter()
        .map(Listed::repository)
        .chain(project.containers.iter().map(Listed::image))
        .collect();
    let id = project.id;
    let (edit, moving, delete) = (
        TreeAction::EditProject(project.clone()),
        TreeAction::MoveProject(project.clone()),
        TreeAction::DeleteProject(project.clone()),
    );
    rsx! {
        article { class: "project", id: "project-{project.id}",
            // Four rows each card shares with its neighbours (a subgrid): the open issues, the links and the targets
            // start at one height across the row however long the description above them.
            div { class: "project-head",
            h3 {
                // The router's navigation, not the browser's: a page load would forget the session, which
                // lives in memory only.
                a { href: "/projects/{id}",
                    onclick: move |event: MouseEvent| {
                        event.prevent_default();
                        on_action.call(TreeAction::Open(id));
                    },
                    "{project.name}"
                }
            }
            if let Some(description) = &project.description {
                p { class: "muted", "{description}" }
            }
            p { class: "facts",
                {project_facts(l, &project).join(" · ")}
            }
            }
            // The issues and the links are rows of their own: in one block, a backlog whose tags wrapped to a
            // second line pushed the links below their neighbour's.
            p { class: "issues",
                OpenIssueLinks { lang: l, open: project.open_issues, name: project.name.clone(),
                    scope: BacklogFilter { project_id: Some(project.id), ..BacklogFilter::default() } } }
            // The checklist was only said in the facts' sentence, with nothing to follow: a link now, shown to
            // whoever sees the whole project — the server's guard, the same flag.
            if project.checklists_visible {
                p { class: "project-links",
                    span { class: "visually-hidden", {Text::SolutionsChecklistOpen.get(l)} " " }
                    super::RouteLink { to: Route::ProjectChecklist { id: project.id },
                        "\u{2611} " {crate::i18n::checklists::Words::ProjectLink.get(l)} " \u{2192}" }
                    // ASVS asks the same thing of the project — the whole of it visible — so it sits beside.
                    " "
                    super::RouteLink { to: Route::ProjectAsvs { id: project.id },
                        {crate::i18n::asvs::Words::ProjectLink.get(l)} " \u{2192}" }
                }
            } else {
                // Its row kept, empty, so the targets below still start where the neighbours' do.
                p { class: "project-links", aria_hidden: "true" }
            }
            if administers {
                details { class: "row-menu head-menu card-menu",
                    summary { aria_label: fill(Text::TargetsMenuAria.get(l), &[("name", &project.name)]), "\u{22ef}" }
                    div { class: "menu-list",
                        button { r#type: "button", class: "menu-item", disabled: !movable,
                            aria_label: fill(Text::SolutionsAriaMoveProject.get(l), &[("name", &project.name)]),
                            onclick: move |_| on_action.call(moving.clone()),
                            {Text::SolutionsMoveProjectBtn.get(l)}
                        }
                        button { r#type: "button", class: "menu-item",
                            aria_label: fill(Text::SolutionsAriaEdit.get(l), &[("name", &project.name)]),
                            onclick: move |_| on_action.call(edit.clone()),
                            {Text::TargetsMenuEdit.get(l)}
                        }
                        hr {}
                        button { r#type: "button", class: "menu-item danger",
                            aria_label: fill(Text::SolutionsAriaDelete.get(l), &[("name", &project.name)]),
                            onclick: move |_| on_action.call(delete.clone()),
                            {Text::CommonDelete.get(l)}
                        }
                    }
                }
            }
            if listed.is_empty() {
                p { class: "muted", {Text::SolutionsNoRepositories.get(l)} }
            } else {
                TargetList { lang: l, listed, project: Some(project.clone()), administers, on_action }
            }
        }
    }
}

/// The whole tree — a pure component.
#[component]
pub fn SolutionTreeView(
    lang: Lang,
    tree: SolutionTree,
    administers: bool,
    on_action: EventHandler<TreeAction>,
) -> Element {
    let l = lang;
    // A move needs somewhere to go: disabled rather than hidden with a single solution.
    let movable = tree.solutions.len() > 1;
    let unfiled: Vec<Listed> = tree
        .unfiled
        .repositories
        .iter()
        .map(Listed::repository)
        .chain(tree.unfiled.containers.iter().map(Listed::image))
        .collect();
    rsx! {
        if tree.solutions.is_empty() {
            p { class: "empty",
                {if administers { Text::SolutionsEmptyAdmin.get(l) } else { Text::SolutionsEmpty.get(l) }}
            }
        }
        for solution in tree.solutions.iter().cloned() {
            {
                let (edit, delete, add) = (
                    TreeAction::EditSolution(solution.clone()),
                    TreeAction::DeleteSolution(solution.clone()),
                    TreeAction::NewProject(solution.clone()),
                );
                rsx! {
                    section { class: "card solution", key: "{solution.id}",
                        div { class: "solution-head",
                            div {
                                h2 { "{solution.name}" }
                                if let Some(description) = &solution.description {
                                    p { class: "muted", "{description}" }
                                }
                            }
                            super::RouteLink { to: Route::SolutionCompliance { id: solution.id },
                                {Text::SolutionsComplianceLink.get(l)} " \u{2192}" }
                        }
                        p { class: "facts",
                            {fill(Text::SolutionsRepositoryCount.get(l), &[("count", &solution.repository_count.to_string())])}
                            " · "
                            {fill(Text::SolutionsContainerCount.get(l), &[("count", &solution.container_count.to_string())])}
                            if solution.partial {
                                " · "
                                {fill(Text::SolutionsPartial.get(l), &[("count", &solution.repository_count.to_string()), ("images", &solution.container_count.to_string())])}
                            }
                        }
                        p { class: "issues",
                            OpenIssueLinks { lang: l, open: solution.open_issues, name: solution.name.clone(),
                                scope: BacklogFilter { solution_id: Some(solution.id), ..BacklogFilter::default() } } }
                        if administers {
                            div { class: "actions",
                                button { r#type: "button", class: "secondary", onclick: move |_| on_action.call(add.clone()),
                                    {Text::SolutionsNewProject.get(l)} }
                                details { class: "row-menu",
                                    summary { aria_label: fill(Text::TargetsMenuAria.get(l), &[("name", &solution.name)]), "\u{22ef}" }
                                    div { class: "menu-list",
                                        button { r#type: "button", class: "menu-item",
                                            aria_label: fill(Text::SolutionsAriaEdit.get(l), &[("name", &solution.name)]),
                                            onclick: move |_| on_action.call(edit.clone()), {Text::TargetsMenuEdit.get(l)} }
                                        hr {}
                                        button { r#type: "button", class: "menu-item danger",
                                            aria_label: fill(Text::SolutionsAriaDelete.get(l), &[("name", &solution.name)]),
                                            onclick: move |_| on_action.call(delete.clone()), {Text::CommonDelete.get(l)} }
                                    }
                                }
                            }
                        }
                        if solution.projects.is_empty() {
                            p { class: "muted", {Text::SolutionsNoProjects.get(l)} }
                        }
                        div { class: "project-grid",
                            for project in solution.projects.iter().cloned() {
                                ProjectCard { key: "{project.id}", lang: l, project, administers, movable, on_action }
                            }
                        }
                    }
                }
            }
        }
        section { class: "card solution unfiled",
            h2 { {Text::SolutionsUnfiled.get(l)} }
            p { class: "hint", {Text::SolutionsUnfiledHint.get(l)} }
            p { class: "issues", {open_issues_line(l, &tree.unfiled.open_issues)} }
            if unfiled.is_empty() {
                p { class: "muted", {Text::SolutionsUnfiledEmpty.get(l)} }
            } else {
                TargetList { lang: l, listed: unfiled, project: None, administers, on_action }
            }
        }
    }
}

/// What the side panel is open on.
#[derive(Debug, Clone, PartialEq)]
enum Panel {
    /// A name and a description: a new solution, a solution changed, a new project in a solution, a
    /// project changed.
    Node(TreeAction),
    Move(ProjectNode),
    File {
        listed: Listed,
        from: Option<ProjectNode>,
    },
    Confirm(TreeAction),
}

/// Every project of the tree as `Solution / Project`, the one a target is in left out.
fn project_choices(tree: &SolutionTree, except: Option<i64>) -> Vec<(i64, String)> {
    tree.solutions
        .iter()
        .flat_map(|solution| {
            solution
                .projects
                .iter()
                .filter(move |project| Some(project.id) != except)
                .map(move |project| (project.id, format!("{} / {}", solution.name, project.name)))
        })
        .collect()
}

#[component]
fn NodeForm(
    lang: Lang,
    title: String,
    name: String,
    description: String,
    on_save: EventHandler<NodeRequest>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut name = use_signal(|| name);
    let mut description = use_signal(|| description);
    rsx! {
        aside { class: "panel", aria_label: "{title}",
            h2 { "{title}" }
            form {
                onsubmit: move |event: FormEvent| {
                    event.prevent_default();
                    // An emptied description clears it: the server reads `""` so.
                    on_save.call(NodeRequest { name: Some(name()), description: Some(description()) });
                },
                label { {Text::CommonName.get(l)}
                    input { value: "{name}", required: true, maxlength: "100", oninput: move |e| name.set(e.value()) } }
                label { {Text::CommonDescription.get(l)}
                    input { value: "{description}", maxlength: "255", oninput: move |e| description.set(e.value()) } }
                button { r#type: "submit", {Text::CommonSave.get(l)} }
                button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
            }
        }
    }
}

#[component]
fn MoveForm(
    lang: Lang,
    project: ProjectNode,
    solutions: Vec<(i64, String)>,
    on_move: EventHandler<ProjectChangeRequest>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut chosen = use_signal(|| solutions.first().map(|(id, _)| *id));
    let mut renamed = use_signal(String::new);
    rsx! {
        aside { class: "panel",
            h2 { {fill(Text::SolutionsHeaderMoveProject.get(l), &[("name", &project.name)])} }
            p { {fill(Text::SolutionsMoveProjectConsequence.get(l), &[("project", &project.name)])} }
            label { {Text::SolutionsChooseSolution.get(l)}
                select { onchange: move |e| chosen.set(e.value().parse().ok()),
                    for (id, name) in solutions.iter() {
                        option { key: "{id}", value: "{id}", selected: chosen() == Some(*id), "{name}" }
                    }
                }
            }
            label { {Text::SolutionsMoveProjectNewName.get(l)}
                input { value: "{renamed}", maxlength: "100", oninput: move |e| renamed.set(e.value()) } }
            button { r#type: "button",
                onclick: move |_| if let Some(solution) = chosen() {
                    let name = renamed().trim().to_owned();
                    on_move.call(ProjectChangeRequest {
                        name: (!name.is_empty()).then_some(name),
                        description: None,
                        solution_id: Some(solution),
                    });
                },
                {Text::SolutionsMoveProjectBtn.get(l)}
            }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
        }
    }
}

#[component]
fn FileForm(
    lang: Lang,
    listed: Listed,
    projects: Vec<(i64, String)>,
    on_file: EventHandler<i64>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut chosen = use_signal(|| projects.first().map(|(id, _)| *id));
    let to = chosen()
        .and_then(|id| projects.iter().find(|(p, _)| *p == id))
        .map(|(_, name)| name.clone())
        .unwrap_or_default();
    rsx! {
        aside { class: "panel",
            h2 { {fill(Text::SolutionsAriaFile.get(l), &[("name", &listed.name)])} }
            label { {Text::SolutionsChooseProject.get(l)}
                select { onchange: move |e| chosen.set(e.value().parse().ok()),
                    for (id, name) in projects.iter() {
                        option { key: "{id}", value: "{id}", selected: chosen() == Some(*id), "{name}" }
                    }
                }
            }
            p { {fill(Text::SolutionsFileConsequence.get(l), &[("target", &listed.name), ("to", &to)])} }
            button { r#type: "button", onclick: move |_| if let Some(project) = chosen() { on_file.call(project) },
                {Text::SolutionsFile.get(l)} }
            button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
        }
    }
}

/// The confirmation's question and its consequence, in the Angular screen's words.
fn confirmation(lang: Lang, action: &TreeAction) -> Option<(String, String)> {
    let count = |n: usize| n.to_string();
    Some(match action {
        TreeAction::DeleteSolution(solution) => (
            Text::SolutionsHeaderDeleteSolution.get(lang).to_owned(),
            fill(
                Text::SolutionsDeleteSolutionConsequence.get(lang),
                &[("name", &solution.name)],
            ),
        ),
        TreeAction::DeleteProject(project) => (
            Text::SolutionsHeaderDeleteProject.get(lang).to_owned(),
            fill(
                Text::SolutionsDeleteProjectConsequence.get(lang),
                &[
                    ("name", &project.name),
                    ("count", &count(project.repository_count)),
                    ("images", &count(project.container_count)),
                ],
            ),
        ),
        TreeAction::Unfile { listed, project } => (
            Text::SolutionsHeaderUnfile.get(lang).to_owned(),
            fill(
                Text::SolutionsUnfileConsequence.get(lang),
                &[("target", &listed.name), ("project", &project.name)],
            ),
        ),
        _ => return None,
    })
}

#[component]
pub fn Solutions() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let administers = session().is_some_and(|s| s.can_administer());
    let token = move || Bearer::of(&session());
    let tree = use_api(move |api, token| async move { api.solution_tree(&token).await });
    let error = use_signal(|| None::<String>);
    let mut panel = use_signal(|| None::<Panel>);

    // Every write ends the same way: the panel closed and the tree read again, or the refusal said.
    let settle = move |outcome: Result<(), ApiFailure>, what: Text| {
        // Signals are copies of a handle: the closure stays `Fn`, callable from every task.
        let (mut panel, mut error, mut tree) = (panel, error, tree);
        match outcome {
            Ok(()) => {
                panel.set(None);
                error.set(None);
            }
            Err(failure) => error.set(Some(format!(
                "{} {}",
                what.get(l),
                failure_text(l, &failure)
            ))),
        }
        tree.restart();
    };

    let save_node = {
        let api = api.clone();
        move |(action, request): (TreeAction, NodeRequest)| {
            let api = api.clone();
            spawn(async move {
                let token = token();
                let outcome = match &action {
                    TreeAction::NewSolution => {
                        api.create_solution(&token, &request).await.map(drop)
                    }
                    TreeAction::EditSolution(solution) => api
                        .update_solution(&token, solution.id, &request)
                        .await
                        .map(drop),
                    TreeAction::NewProject(solution) => api
                        .create_project(&token, solution.id, &request)
                        .await
                        .map(drop),
                    TreeAction::EditProject(project) => {
                        let change = ProjectChangeRequest {
                            name: request.name.clone(),
                            description: request.description.clone(),
                            solution_id: None,
                        };
                        api.update_project(&token, project.id, &change)
                            .await
                            .map(drop)
                    }
                    _ => Ok(()),
                };
                settle(outcome, Text::SolutionsErrorSave);
            });
        }
    };

    let confirm = {
        let api = api.clone();
        move |action: TreeAction| {
            let api = api.clone();
            spawn(async move {
                let token = token();
                let outcome = match &action {
                    TreeAction::DeleteSolution(solution) => {
                        api.delete_solution(&token, solution.id).await
                    }
                    TreeAction::DeleteProject(project) => {
                        api.delete_project(&token, project.id).await
                    }
                    TreeAction::Unfile { listed, project } => {
                        api.remove_from_project(&token, project.id, listed.target)
                            .await
                    }
                    _ => Ok(()),
                };
                settle(outcome, Text::SolutionsErrorChange);
            });
        }
    };

    let navigator = use_navigator();
    let act = move |action: TreeAction| {
        let (mut panel, mut error) = (panel, error);
        let next = match action {
            TreeAction::Open(id) => {
                navigator.push(Route::ProjectPage { id });
                return;
            }
            TreeAction::MoveProject(project) => Panel::Move(project),
            TreeAction::File { listed, from } => Panel::File { listed, from },
            TreeAction::DeleteSolution(_)
            | TreeAction::DeleteProject(_)
            | TreeAction::Unfile { .. } => Panel::Confirm(action),
            node => Panel::Node(node),
        };
        error.set(None);
        panel.set(Some(next));
    };

    let current = tree.read().as_ref().and_then(|r| r.as_ref().ok()).cloned();
    let side = match (panel(), current.as_ref()) {
        (Some(Panel::Node(action)), _) => {
            let (title, name, description) = match &action {
                TreeAction::EditSolution(s) => (
                    Text::SolutionsHeaderEditSolution.get(l).to_owned(),
                    s.name.clone(),
                    s.description.clone().unwrap_or_default(),
                ),
                TreeAction::NewProject(s) => (
                    fill(
                        Text::SolutionsHeaderNewProject.get(l),
                        &[("solution", &s.name)],
                    ),
                    String::new(),
                    String::new(),
                ),
                TreeAction::EditProject(p) => (
                    Text::SolutionsHeaderEditProject.get(l).to_owned(),
                    p.name.clone(),
                    p.description.clone().unwrap_or_default(),
                ),
                _ => (
                    Text::SolutionsHeaderNewSolution.get(l).to_owned(),
                    String::new(),
                    String::new(),
                ),
            };
            let save_node = save_node.clone();
            rsx! {
                NodeForm { key: "{title}", lang: l, title, name, description,
                    on_save: move |request| save_node((action.clone(), request)),
                    on_cancel: move |()| panel.set(None) }
            }
        }
        (Some(Panel::Move(project)), Some(tree)) => {
            let solutions: Vec<(i64, String)> = tree
                .solutions
                .iter()
                .filter(|s| s.id != project.solution_id)
                .map(|s| (s.id, s.name.clone()))
                .collect();
            let api = api.clone();
            let id = project.id;
            rsx! {
                MoveForm { key: "m{project.id}", lang: l, project, solutions,
                    on_move: move |change: ProjectChangeRequest| {
                        let api = api.clone();
                        spawn(async move {
                            let outcome = api.update_project(&token(), id, &change).await.map(drop);
                            settle(outcome, Text::SolutionsErrorSave);
                        });
                    },
                    on_cancel: move |()| panel.set(None) }
            }
        }
        (Some(Panel::File { listed, from }), Some(tree)) => {
            let projects = project_choices(tree, from.as_ref().map(|p| p.id));
            let api = api.clone();
            let target = listed.target;
            rsx! {
                FileForm { key: "f{listed.target}", lang: l, listed, projects,
                    on_file: move |project: i64| {
                        let api = api.clone();
                        spawn(async move {
                            let outcome = api.file_into_project(&token(), project, target).await;
                            settle(outcome, Text::SolutionsErrorChange);
                        });
                    },
                    on_cancel: move |()| panel.set(None) }
            }
        }
        (Some(Panel::Confirm(action)), _) => match confirmation(l, &action) {
            Some((question, consequence)) => {
                let confirm = confirm.clone();
                rsx! {
                    super::Confirm { lang: l, question, consequence,
                        action: Text::CommonConfirm.get(l).to_owned(),
                        on_confirm: move |()| confirm(action.clone()),
                        on_cancel: move |()| panel.set(None) }
                }
            }
            None => rsx! {},
        },
        _ => rsx! {},
    };

    rsx! {
        section {
            h1 { {Text::SolutionsTitle.get(l)} }
            p { class: "subtitle", {Text::SolutionsSubtitle.get(l)} }
            if administers {
                button { r#type: "button", onclick: move |_| act(TreeAction::NewSolution),
                    {Text::SolutionsNewSolution.get(l)} }
            }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            {side}
            {Loaded::of(l, tree).lead(Text::SolutionsErrorLoad.get(l)).show(|loaded| rsx! {
                    SolutionTreeView { lang: l, tree: loaded.clone(), administers, on_action: act }
                })}
        }
    }
}
