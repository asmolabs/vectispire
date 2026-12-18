//! The certified scope (Angular's `certified-scope`): what the management system's certification covers, and how
//! much of it carries current evidence — read by the governance readers, drawn by a security lead. The menu offers it
//! to those roles alone; anyone else reaching the address reads the server's 403 in the page's error line.
//!
//! **A tool measuring its own coverage always announces one hundred per cent.** Every other screen answers a
//! question about the targets somebody registered; a scope is declared in a document, and the two are not the
//! same set. Hence the number this screen leads with when there is one: the assets the declaration claims and
//! this instance holds no row for.
//!
//! **Nothing is in scope by default, and an undeclared scope gives no percentage.** The share of fresh evidence
//! is taken against the *declared* number — dividing by what the instance holds is exactly how a tool announces
//! full coverage over a tenth of an estate — and with no declared number the screen says so instead.

use super::{Loaded, draws_scope, failure_text, use_api};
use crate::api::Api;
use crate::app::use_lang;
use crate::i18n::evidence::Words;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::compliance::scope::ScopeView;
use vectispire_contracts::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};

/// The share of the declared scope carrying current evidence, rounded — `None` when nothing is declared: zero
/// declared assets make no percentage, not a hundred.
#[must_use]
pub fn fresh_share(scope: &ScopeView) -> Option<i64> {
    let declared = scope.coverage.declared_assets;
    (declared > 0).then(|| {
        let fresh = i64::try_from(scope.coverage.scanned_recently).unwrap_or(i64::MAX);
        (fresh.saturating_mul(100) + declared / 2) / declared
    })
}

/// The declared assets no in-scope target accounts for — zero when nothing is declared, which
/// [`fresh_share`]'s `None` tells apart from a complete coverage.
#[must_use]
pub fn unaccounted(scope: &ScopeView) -> i64 {
    let declared = scope.coverage.declared_assets;
    if declared <= 0 {
        return 0;
    }
    let held = i64::try_from(scope.coverage.in_scope).unwrap_or(i64::MAX);
    (declared - held).max(0)
}

/// Whether `target` is in the scope.
#[must_use]
pub fn in_scope(scope: &ScopeView, target: ScanTarget) -> bool {
    let (kind, id) = match target {
        ScanTarget::Repository(id) => ("REPOSITORY", id.0),
        ScanTarget::Container(id) => ("CONTAINER", id.0),
    };
    scope.targets.iter().any(|t| t.kind == kind && t.id == id)
}

/// A target the screen lists: what it is and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub target: ScanTarget,
    pub name: String,
}

#[component]
pub fn CertifiedScope() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let editable = draws_scope(session().map(|s| s.role()));
    let scope = use_api(move |api, token| async move { api.certified_scope(&token).await });
    let candidates = use_api(move |api, token| async move {
        let repositories = api.repositories(&token).await?;
        let containers = api.containers(&token).await?;
        Ok::<_, crate::api::ApiFailure>(
            repositories
                .into_iter()
                .map(|r| Candidate {
                    target: ScanTarget::Repository(RepositoryId(r.id)),
                    name: r.display_name,
                })
                .chain(containers.into_iter().map(|c| Candidate {
                    target: ScanTarget::Container(ContainerId(c.id)),
                    name: c.reference,
                }))
                .collect::<Vec<_>>(),
        )
    });
    // The scope as the last change answered it: the server sends it back, and reading it again would only race.
    let mut changed = use_signal(|| None::<ScopeView>);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut said = use_signal(|| None::<String>);
    let toggle = move |(target, next, name): (ScanTarget, bool, String)| {
        busy.set(true);
        error.set(None);
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api.set_in_scope(&token, target, next).await {
                Ok(view) => {
                    changed.set(Some(view));
                    let words = if next {
                        Words::ScopeEntered
                    } else {
                        Words::ScopeLeft
                    };
                    said.set(Some(fill(words.get(l), &[("name", &name)])));
                }
                Err(failure) => error.set(Some(format!(
                    "{} {}",
                    Words::ScopeUpdateFailed.get(l),
                    failure_text(l, &failure)
                ))),
            }
            busy.set(false);
        });
    };
    rsx! {
        section {
            h1 { {Words::ScopeTitle.get(l)} }
            p { class: "subtitle", {Words::ScopeSubtitle.get(l)} }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            // Live: a reader who ticked a box hears what changed without leaving it.
            p { class: "visually-hidden", role: "status", {said().unwrap_or_default()} }
            {Loaded::of(l, scope).lead(Words::ScopeLoadFailed.get(l)).show(|loaded| {
                let view = changed().unwrap_or_else(|| loaded.clone());
                rsx! {
                    ScopeSummary { lang: l, scope: view.clone() }
                    if !editable { p { class: "notice", {Words::ScopeReadOnly.get(l)} } }
                    {Loaded::of(l, candidates).lead(Words::ScopeTargetsFailed.get(l)).show(|all| rsx! {
                        ScopeChoices { lang: l, scope: view.clone(), candidates: all.clone(),
                            editable, busy: busy(), on_toggle: toggle }
                    })}
                    p { class: "hint", {Words::ScopeFootnote.get(l)} }
                }
            })}
        }
    }
}

/// The statement, the gap and the figures — a pure component.
#[component]
pub fn ScopeSummary(lang: Lang, scope: ScopeView) -> Element {
    let l = lang;
    let coverage = scope.coverage;
    let share = fresh_share(&scope);
    let missing = unaccounted(&scope);
    rsx! {
        if !scope.statement.trim().is_empty() {
            section { class: "card", aria_labelledby: "scope-statement",
                h2 { id: "scope-statement", {Words::ScopeStatement.get(l)} }
                p { "{scope.statement}" }
            }
        }
        if share.is_none() {
            p { class: "warning", {Words::ScopeUndeclared.get(l)} }
        } else if missing > 0 {
            p { class: "error",
                strong { {fill(Words::ScopeUnaccounted.get(l), &[("count", &missing.to_string())])} }
                br {}
                {Words::ScopeUnaccountedHelp.get(l)}
            }
        }
        dl { class: "scan-figures",
            div { dt { {Words::ScopeDeclared.get(l)} }
                dd { {if share.is_some() { coverage.declared_assets.to_string() } else { Words::ScopeNotDeclared.get(l).to_owned() }} } }
            div { dt { {Words::ScopeInScope.get(l)} } dd { "{coverage.in_scope}" } }
            div { dt { {Words::ScopeFresh.get(l)} } dd { "{coverage.scanned_recently}" } }
            div { dt { {Words::ScopeStale.get(l)} } dd { "{coverage.stale}" } }
            div { dt { {Words::ScopeNever.get(l)} } dd { "{coverage.never_scanned}" } }
        }
        if let Some(share) = share {
            div { class: "card kpi",
                p { class: "kpi-label", {fill(Words::ScopeFreshShare.get(l), &[("share", &share.to_string())])} }
                // The sentence above says the number; the bar only draws it.
                svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                    rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                    rect { class: "grow", x: "0", y: "0", width: "{share.clamp(0, 100)}", height: "6", rx: "3" }
                }
            }
        }
    }
}

/// The repositories and the images, each a box ticked when in scope — a pure component. A reader who may not
/// draw the scope sees the boxes as they stand, disabled.
#[component]
pub fn ScopeChoices(
    lang: Lang,
    scope: ScopeView,
    candidates: Vec<Candidate>,
    editable: bool,
    busy: bool,
    on_toggle: EventHandler<(ScanTarget, bool, String)>,
) -> Element {
    let l = lang;
    let (repositories, containers): (Vec<Candidate>, Vec<Candidate>) = candidates
        .into_iter()
        .partition(|c| matches!(c.target, ScanTarget::Repository(_)));
    rsx! {
        div { class: "scope-lists",
            for (heading, rows, empty, anchor) in [
                (Words::ScopeRepositories, repositories, Words::ScopeNoRepository, "scope-repositories"),
                (Words::ScopeContainers, containers, Words::ScopeNoContainer, "scope-containers"),
            ] {
                fieldset { key: "{anchor}",
                    legend { {heading.get(l)} }
                    if rows.is_empty() { p { class: "muted", {empty.get(l)} } }
                    for candidate in rows {
                        {
                            let checked = in_scope(&scope, candidate.target);
                            let (target, name) = (candidate.target, candidate.name.clone());
                            rsx! {
                                label { key: "{candidate.target.kind().wire_name()}-{candidate.target.id()}",
                                    input { r#type: "checkbox", checked, disabled: !editable || busy,
                                        onchange: move |event: FormEvent| on_toggle.call((target, event.checked(), name.clone())) }
                                    " " span { title: "{candidate.name}", {super::targets::short_image(&candidate.name)} }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
