//! What the administration screens share: a role's name, a confirmation, a secret shown once, and the
//! editor of what an account or a team is granted.

use super::failure_text;
use super::{Loaded, use_api};
use crate::api::Api;
use crate::focus::Trap;
use crate::i18n::{Lang, Text};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::api_key_admin::{KeyTargetOption, KeyTargets};
use vectispire_contracts::grants::{Grant, GrantKind, TargetGrant};
use vectispire_contracts::role::Role;
use vectispire_contracts::target_admin::ProjectChoice;
use vectispire_kernel::secret::Secret;

#[must_use]
pub(crate) const fn role_label(lang: Lang, role: Role) -> &'static str {
    match role {
        Role::Superuser => Text::RolesSuperuser,
        Role::Admin => Text::RolesAdmin,
        Role::Ciso => Text::RolesCiso,
        Role::SecurityChampion => Text::RolesSecurityChampion,
        Role::Auditor => Text::RolesAuditor,
        Role::Developer => Text::RolesDeveloper,
        Role::User => Text::RolesUser,
        Role::AuditReader => Text::RolesAuditReader,
    }
    .get(lang)
}

#[must_use]
pub(crate) const fn grant_kind_label(lang: Lang, kind: GrantKind) -> &'static str {
    match kind {
        GrantKind::Repository => Text::UsersTargetRepository,
        GrantKind::Container => Text::UsersTargetImage,
        GrantKind::Project => Text::UsersTargetProject,
    }
    .get(lang)
}

/// An irreversible gesture, asked once more on the page with what it will cost.
#[component]
pub fn Confirm(
    lang: Lang,
    question: String,
    consequence: String,
    action: String,
    on_confirm: EventHandler<()>,
    on_cancel: EventHandler<()>,
) -> Element {
    rsx! {
        Dialog { label: question.clone(), on_cancel,
            h2 { "{question}" }
            p { "{consequence}" }
            div { class: "actions",
                button { r#type: "button", class: "danger", onclick: move |_| on_confirm.call(()), "{action}" }
                button { r#type: "button", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(lang)} }
            }
        }
    }
}

/// A question over the page, which waits for its answer (the WAI-ARIA dialog pattern): the page behind is dimmed
/// and out of reach of the pointer; the focus moves into the question when it opens — a keyboard or a screen
/// reader is not left on the button that asked it, out of sight below —, Tab and Shift+Tab go round inside it
/// and never onto the page behind, Escape is the cancel, and the focus goes back to what opened it when it
/// closes (`crate::focus`).
///
/// The keys are read on the backdrop, which can hold the focus (`tabindex="-1"`): a click beside the question
/// focuses the backdrop rather than `<body>`, whose keys no handler here would see.
#[component]
pub fn Dialog(
    label: Option<String>,
    on_cancel: EventHandler<()>,
    /// A form rather than a question: `form-dialog` widens it and drops the danger edge.
    #[props(default)]
    class: Option<&'static str>,
    /// The name of a cross in the corner, for a dialog which asks nothing — it is read, or acted from, then left. A
    /// question has its Cancel instead. The way out was a link beside the export buttons, and was not seen.
    #[props(default)]
    close: Option<&'static str>,
    children: Element,
) -> Element {
    let class = class.map_or_else(|| "confirm".to_owned(), |more| format!("confirm {more}"));
    // Read as the dialog first renders, before it takes the focus: the focus is still on the opener.
    let trap = use_hook(Trap::opened);
    use_drop({
        let trap = trap.clone();
        move || trap.closed()
    });
    let on_mount = trap.clone();
    rsx! {
        div { class: "dialog-backdrop", tabindex: "-1",
            onkeydown: move |event| match event.key() {
                Key::Escape => on_cancel.call(()),
                Key::Tab => {
                    // The trap moves the focus itself at either end; the browser must not move it again.
                    let moved = trap.tab(event.modifiers().shift());
                    if moved {
                        event.prevent_default();
                    }
                }
                _ => {}
            },
            aside { class, role: "alertdialog", aria_modal: "true", aria_label: label, tabindex: "-1",
                onmounted: move |mounted: Event<MountedData>| {
                    on_mount.mounted(&mounted);
                    async move {
                        // Best effort: a renderer without focus (the tests' SSR) leaves it where it was.
                        let _ = mounted.set_focus(true).await;
                    }
                },
                if let Some(name) = close {
                    button { r#type: "button", class: "secondary icon-only dialog-close", aria_label: name, title: name,
                        onclick: move |_| on_cancel.call(()), "\u{00D7}" }
                }
                {children}
            }
        }
    }
}

/// A secret the server answers once. The page holds it only until this is dismissed, then forgets it:
/// nothing keeps a copy — not the list, which is read again from the server and carries no secret.
#[component]
pub fn SecretOnce(
    lang: Lang,
    title: String,
    warning: String,
    secret: Secret,
    on_dismiss: EventHandler<()>,
) -> Element {
    rsx! {
        aside { class: "secret", role: "alert",
            h2 { "{title}" }
            p { class: "warning", strong { "{warning}" } }
            code { {secret.expose().to_owned()} }
            button { r#type: "button", onclick: move |_| on_dismiss.call(()), {Text::CommonClose.get(lang)} }
        }
    }
}

/// The picker of grants — a pure component: what is ticked is the caller's, each tick an event.
///
/// Repositories, images and projects are offered by name, as checkboxes in the page's flow: no drop-down,
/// so nothing that opens a list a container could clip — Java's users and teams dialogs offered every
/// project in a multiselect that opened inside the dialog's scrolling body, cut to a strip nobody could
/// tick (`5b085ff99`). A project the list does not hold is still added by its id. A grant already held
/// whose target is in no list — a target since deleted — stays listed under the name the server gave it,
/// so it can be kept or removed rather than silently dropped by the wholesale replacement.
#[component]
pub fn GrantEditor(
    lang: Lang,
    options: KeyTargets,
    #[props(default)] projects: Vec<ProjectChoice>,
    held: Vec<TargetGrant>,
    chosen: Vec<Grant>,
    on_toggle: EventHandler<Grant>,
) -> Element {
    let l = lang;
    let mut project = use_signal(String::new);
    let offered = |kind: GrantKind, id: i64| match kind {
        GrantKind::Repository => options.repositories.iter().any(|o| o.id == id),
        GrantKind::Container => options.containers.iter().any(|o| o.id == id),
        GrantKind::Project => projects.iter().any(|p| p.id == id),
    };
    // Held or newly added, and in no list: named by the server, or by kind and id when just added.
    let mut others: Vec<(Grant, String)> = held
        .iter()
        .map(|g| (Grant::from(g), g.name.clone()))
        .filter(|(g, _)| !offered(g.kind, g.id))
        .collect();
    for grant in chosen.iter().filter(|g| !offered(g.kind, g.id)) {
        if !others.iter().any(|(g, _)| g == grant) {
            others.push((*grant, format!("#{}", grant.id)));
        }
    }
    let named = |list: &[KeyTargetOption]| -> Vec<(i64, String)> {
        list.iter().map(|o| (o.id, o.label.clone())).collect()
    };
    let lists = [
        (
            GrantKind::Repository,
            Text::UsersTargetRepository,
            named(&options.repositories),
        ),
        (
            GrantKind::Container,
            Text::UsersTargetImage,
            named(&options.containers),
        ),
        (
            GrantKind::Project,
            Text::UsersTargetProject,
            projects.iter().map(|p| (p.id, p.name.clone())).collect(),
        ),
    ];
    let already = chosen.clone();
    let add_project = move |_| {
        if let Ok(id) = project().trim().parse::<i64>() {
            let grant = Grant {
                kind: GrantKind::Project,
                id,
            };
            if !already.contains(&grant) {
                on_toggle.call(grant);
            }
            project.set(String::new());
        }
    };
    rsx! {
        div { class: "grants",
            for (kind, legend, list) in lists {
                fieldset { key: "{kind}",
                    legend { {legend.get(l)} }
                    if list.is_empty() {
                        p { {Text::UsersAccessNone.get(l)} }
                    }
                    for (id, label) in list {
                        {
                            let grant = Grant { kind, id };
                            rsx! {
                                label { key: "{id}",
                                    input { r#type: "checkbox", checked: chosen.contains(&grant),
                                        onchange: move |_| on_toggle.call(grant) }
                                    "{label}"
                                }
                            }
                        }
                    }
                }
            }
            fieldset {
                legend { {Text::AdminOtherGrants.get(l)} }
                for (grant, name) in others {
                    label { key: "{grant.kind}-{grant.id}",
                        input { r#type: "checkbox", checked: chosen.contains(&grant),
                            onchange: move |_| on_toggle.call(grant) }
                        {format!("{} — {name}", grant_kind_label(l, grant.kind))}
                    }
                }
                label { {Text::AdminProjectId.get(l)}
                    input { r#type: "number", min: "1", value: "{project}", oninput: move |e| project.set(e.value()) }
                }
                button { r#type: "button", onclick: add_project, {Text::CommonAdd.get(l)} }
            }
        }
    }
}

/// Whose grants a [`GrantsPanel`] edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grantee {
    Account(i64),
    Team(i64),
}

/// Reads the grants and the targets on offer, edits a draft, and replaces the grants wholesale on save.
#[component]
pub fn GrantsPanel(
    lang: Lang,
    grantee: Grantee,
    title: String,
    hints: Vec<&'static str>,
    on_close: EventHandler<()>,
    on_saved: EventHandler<()>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let loaded = use_api(move |api, token| async move {
        let held = match grantee {
            Grantee::Account(id) => api.account_grants(&token, id).await,
            Grantee::Team(id) => api.team_grants(&token, id).await,
        }?;
        let options = api.key_targets(&token).await?;
        let projects = api.projects(&token).await?;
        Ok::<_, crate::api::ApiFailure>((held, options, projects))
    });
    let mut draft = use_signal(|| None::<Vec<Grant>>);
    let mut error = use_signal(|| None::<String>);

    let content = Loaded::of(l, loaded).lead(Text::UsersAccessReadFailed.get(l)).show(|(held, options, projects)| {
            let base: Vec<Grant> = held.iter().map(Grant::from).collect();
            let chosen = draft().unwrap_or_else(|| base.clone());
            let toggle = move |grant: Grant| {
                let mut next = draft().unwrap_or_else(|| base.clone());
                if let Some(at) = next.iter().position(|g| *g == grant) {
                    next.remove(at);
                } else {
                    next.push(grant);
                }
                draft.set(Some(next));
            };
            let save = {
                let api = api.clone();
                let chosen = chosen.clone();
                move |_| {
                    let api = api.clone();
                    let chosen = chosen.clone();
                    spawn(async move {
                        let saved = match grantee {
                            Grantee::Account(id) => {
                                api.replace_account_grants(&token(), id, &chosen).await
                            }
                            Grantee::Team(id) => {
                                api.replace_team_grants(&token(), id, &chosen).await
                            }
                        };
                        match saved {
                            Ok(_) => on_saved.call(()),
                            Err(failure) => error.set(Some(format!(
                                "{} {}",
                                Text::UsersAccessSaveFailed.get(l),
                                failure_text(l, &failure)
                            ))),
                        }
                    });
                }
            };
            rsx! {
                GrantEditor { lang: l, options: options.clone(), projects: projects.clone(), held: held.clone(), chosen, on_toggle: toggle }
                button { r#type: "button", onclick: save, {Text::CommonSave.get(l)} }
            }
        });
    rsx! {
        section { class: "panel", aria_label: "{title}",
            h2 { "{title}" }
            for hint in hints {
                p { class: "hint", "{hint}" }
            }
            if let Some(message) = error() {
                p { class: "error", role: "alert", "{message}" }
            }
            {content}
            button { r#type: "button", onclick: move |_| on_close.call(()), {Text::CommonClose.get(l)} }
        }
    }
}
