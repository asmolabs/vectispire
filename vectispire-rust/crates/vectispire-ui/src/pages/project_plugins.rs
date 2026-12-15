//! The scan plugins switched on for a project (decision 0017) — Angular's plugins dialog of the solutions tree,
//! placed on the project's own page: the project is what a plugin is switched on for, and its page already
//! holds the languages the dialog matched against.
//!
//! Every registered plugin is offered, switched on or not, with the languages it would look for set against the
//! project's. **The match is information, never a block**: the count can be stale by one push, and a plugin with
//! no language of the project only reports itself not applicable at the next scan. Reading is everybody's who
//! sees the project; switching is a security lead's, and the server refuses anyone else anyway.

use super::words::minute;
use super::{Loaded, LoadedValue, failure_text, use_api};
use crate::api::Api;
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use std::collections::BTreeSet;
use vectispire_contracts::plugins::{PluginActivationView, PluginView};
use vectispire_contracts::role::Role;
use vectispire_contracts::rules::Language;
use vectispire_contracts::solution_tree::ProjectDetail;

/// How a plugin's declared languages meet the project's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fit {
    /// One of its languages is in the project: these.
    Present(Vec<Language>),
    /// None of its languages, every repository counted: not applicable at the next scan.
    Absent,
    /// None among the repositories counted so far; those not yet scanned may hold one.
    AbsentSoFar,
}

/// A plugin's languages against the project's detected ones.
#[must_use]
pub fn fit(plugin: &[Language], detected: &[Language], some_unknown: bool) -> Fit {
    let present: BTreeSet<&Language> = detected.iter().collect();
    let matched: Vec<Language> = plugin
        .iter()
        .filter(|l| present.contains(l))
        .copied()
        .collect();
    if !matched.is_empty() {
        Fit::Present(matched)
    } else if some_unknown {
        Fit::AbsentSoFar
    } else {
        Fit::Absent
    }
}

fn names(languages: &[Language]) -> String {
    languages
        .iter()
        .map(|l| l.wire_name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The plugins, each with its languages, its standing and its switch — a pure component.
#[component]
pub fn ProjectPluginList(
    lang: Lang,
    project: ProjectDetail,
    plugins: Vec<PluginView>,
    activations: Vec<PluginActivationView>,
    may_switch: bool,
    busy: Option<String>,
    on_toggle: EventHandler<(String, bool)>,
) -> Element {
    let l = lang;
    let unknown: Vec<String> = project
        .repositories
        .iter()
        .filter(|r| project.languages_unknown_for.contains(&r.id))
        .map(|r| r.name.clone())
        .collect();
    let some_unknown = !project.languages_unknown_for.is_empty();
    // Nothing counted and something unknown reads "not yet known", not "no language".
    let detected = if project.detected_languages.is_empty() && some_unknown {
        ProjectWords::LanguagesNotKnown.get(l).to_owned()
    } else if project.detected_languages.is_empty() {
        ProjectWords::LanguagesNone.get(l).to_owned()
    } else {
        names(&project.detected_languages)
    };
    rsx! {
        p { class: "muted", {ProjectWords::ScanPluginsExplain.get(l)} }
        if !may_switch { p { class: "notice", {ProjectWords::ScanPluginsReadOnly.get(l)} } }
        p { {ProjectWords::ProjectLanguages.get(l)} " " strong { "{detected}" } }
        if some_unknown {
            p { class: "hint", {fill(ProjectWords::LanguagesUnknown.get(l), &[
                ("count", &project.languages_unknown_for.len().to_string()),
                ("names", &unknown.join(", ")),
            ])} }
        }
        if plugins.is_empty() { p { class: "muted", {ProjectWords::ScanPluginsNone.get(l)} } }
        ul { class: "project-plugins",
            for plugin in plugins.iter() {
                {
                    let declared: Vec<Language> = plugin.manifest.as_ref().map(|m| m.languages().iter().copied().collect()).unwrap_or_default();
                    let verdict = fit(&declared, &project.detected_languages, some_unknown);
                    let activation = activations.iter().find(|a| a.plugin_id == plugin.id).cloned();
                    let on = activation.is_some();
                    let id = plugin.id.clone();
                    let matched: Vec<Language> = match &verdict { Fit::Present(m) => m.clone(), _ => Vec::new() };
                    rsx! {
                        li { key: "{plugin.id}",
                            label {
                                input { r#type: "checkbox", checked: on,
                                    disabled: !may_switch || busy.as_deref() == Some(plugin.id.as_str()),
                                    aria_label: fill(ProjectWords::AriaPluginToggle.get(l), &[("id", &plugin.id)]),
                                    onchange: move |e| on_toggle.call((id.clone(), e.checked())),
                                }
                                " " code { "{plugin.id}" } " — " "{plugin.name}"
                            }
                            span { class: "chips",
                                for language in declared.iter() {
                                    if matched.contains(language) {
                                        span { class: "tag scan-completed", key: "{language.wire_name()}", "✓ " {language.wire_name()} }
                                    } else {
                                        span { class: "tag", key: "{language.wire_name()}", {language.wire_name()} }
                                    }
                                }
                            }
                            br {}
                            // Said in words as well as in colour, and never a block.
                            small {
                                {match &verdict {
                                    Fit::Present(found) => fill(ProjectWords::LanguagesPresent.get(l), &[("languages", &names(found))]),
                                    Fit::Absent => ProjectWords::LanguagesAbsent.get(l).to_owned(),
                                    Fit::AbsentSoFar => ProjectWords::LanguagesAbsentSoFar.get(l).to_owned(),
                                }}
                            }
                            if !plugin.enabled { br {} small { class: "warning", {ProjectWords::PluginDisabled.get(l)} } }
                            if let Some(activation) = &activation {
                                br {}
                                small { class: "muted", {fill(ProjectWords::ActivatedBy.get(l), &[("who", &activation.activated_by)])} " " {minute(activation.activated_at)} }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn ProjectPlugins(lang: Lang, project: ProjectDetail) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let may_switch = session()
        .map(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let id = project.id;
    let registry = use_api(move |api, token| async move { api.plugins(&token).await });
    let mut activations =
        use_api(move |api, token| async move { api.project_plugins(&token, id).await });
    let mut busy = use_signal(|| None::<String>);
    let mut error = use_signal(|| None::<String>);
    let toggle = move |(plugin, on): (String, bool)| {
        let api = api.clone();
        busy.set(Some(plugin.clone()));
        error.set(None);
        spawn(async move {
            let outcome = if on {
                api.activate_plugin(&token(), id, &plugin).await.map(drop)
            } else {
                api.deactivate_plugin(&token(), id, &plugin).await
            };
            if let Err(failure) = outcome {
                error.set(Some(format!(
                    "{} {}",
                    ProjectWords::ScanPluginsErrorChange.get(l),
                    failure_text(l, &failure)
                )));
            }
            activations.restart();
            busy.set(None);
        });
    };
    let switched = activations.loaded().unwrap_or_default();
    rsx! {
        section { class: "card", aria_labelledby: "project-plugins-heading",
            h2 { id: "project-plugins-heading", {ProjectWords::ScanPluginsTitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            {Loaded::of(l, activations).lead(ProjectWords::ScanPluginsErrorLoad.get(l)).show(|_| rsx! {
                {Loaded::of(l, registry).lead(ProjectWords::ScanPluginsErrorLoad.get(l)).show(|plugins| rsx! {
                    ProjectPluginList { lang: l, project: project.clone(), plugins: plugins.clone(),
                        activations: switched.clone(), may_switch, busy: busy(), on_toggle: toggle.clone() }
                })}
            })}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plugin_fits_by_the_languages_it_shares() {
        let detected = [Language::Java, Language::Python];
        assert_eq!(
            fit(&[Language::Kotlin, Language::Java], &detected, false),
            Fit::Present(vec![Language::Java])
        );
        assert_eq!(fit(&[Language::Go], &detected, false), Fit::Absent);
        // Some repositories not counted yet: absent so far, never absent.
        assert_eq!(fit(&[Language::Go], &detected, true), Fit::AbsentSoFar);
        assert_eq!(fit(&[], &[], true), Fit::AbsentSoFar);
    }
}
