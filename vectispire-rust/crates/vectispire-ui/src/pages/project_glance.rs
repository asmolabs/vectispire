//! "My project in one page": the project page in the simplified view — whether each repository and image can be
//! released, how far the checklist is, profile by profile, and which proof expires soon.
//!
//! **The verdict alone** (decided 18/12/2026): a product owner reads "can be released", "not yet" or "not checked
//! yet", never a finding, a count or a reason — the page draws no more than that, whatever the overview it reads
//! carries. Whoever fixes (`can_cause_effects`) gets a link to "Can I release?", where the reasons are theirs to read.
//! **No new read**: the project, the security overview and the checklist, each read as the normal view reads them.

use super::{Loaded, LoadedValue, RouteLink, use_api, use_api_when};
use crate::app::{Route, use_lang};
use crate::i18n::project_glance::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::checklists::answers::{ChecklistStatus, LineProblem};
use vectispire_contracts::checklists::contacts::ContactsView;
use vectispire_contracts::checklists::views::ChecklistView;
use vectispire_contracts::posture::security::{ObservationView, TargetView};
use vectispire_contracts::role::Role;
use vectispire_contracts::solution_tree::ProjectDetail;
use vectispire_contracts::target::TargetKind;

/// What "can it be released?" answers for one target — and nothing else about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseState {
    Ready,
    NotYet,
    /// Never scanned, or not in the verdicts read: no verdict exists to say.
    NotChecked,
}

#[must_use]
pub fn release_state(target: Option<&TargetView>) -> ReleaseState {
    match target {
        None => ReleaseState::NotChecked,
        Some(t) if t.observation == ObservationView::NeverScanned => ReleaseState::NotChecked,
        Some(t) if t.passed => ReleaseState::Ready,
        Some(_) => ReleaseState::NotYet,
    }
}

/// One of the project's targets, as this page may show it: a name and a state.
#[derive(Debug, Clone, PartialEq)]
pub struct GlanceTarget {
    pub kind: TargetKind,
    pub id: i64,
    pub name: String,
    pub state: ReleaseState,
}

/// The project's repositories, then its images, each with its state from the overview's verdicts.
#[must_use]
pub fn glance_targets(project: &ProjectDetail, verdicts: &[TargetView]) -> Vec<GlanceTarget> {
    let of = |kind: TargetKind, id: i64| {
        verdicts
            .iter()
            .find(|t| t.kind == kind && t.target_id == id)
    };
    let repositories = project
        .repositories
        .iter()
        .map(|r| (TargetKind::Repository, r));
    let containers = project
        .containers
        .iter()
        .map(|c| (TargetKind::Container, c));
    repositories
        .chain(containers)
        .map(|(kind, target)| GlanceTarget {
            kind,
            id: target.id,
            name: target.name.clone(),
            state: release_state(of(kind, target.id)),
        })
        .collect()
}

/// A profile of the checklist and how much it still has to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileProgress {
    pub label: String,
    /// The reminder's count for the profile.
    pub left: usize,
    pub linked: Option<String>,
    pub mine: bool,
}

/// The lines answered (none waiting) out of all, and the profiles' own counts.
#[must_use]
pub fn progress(
    view: &ChecklistView,
    contacts: &ContactsView,
) -> (usize, usize, Vec<ProfileProgress>) {
    let waiting = |line: &&vectispire_contracts::checklists::views::LineView| super::waits(line);
    let answered = view.lines.len() - view.lines.iter().filter(waiting).count();
    let profiles = contacts
        .profiles
        .iter()
        .map(|p| ProfileProgress {
            label: p.label.clone(),
            left: p.open_lines,
            linked: p.account_name.clone(),
            mine: p.mine,
        })
        .collect();
    (answered, view.lines.len(), profiles)
}

/// A proof that has lapsed (`until: None`) or lapses by `horizon`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    pub line: String,
    pub until: Option<String>,
}

/// The proofs to renew, lapsed first, then by date: a line's newest proof in force is the one that counts — an
/// older one lapsing beside a fresh one asks nothing. `horizon` is a `yyyy-mm-dd` day, compared as text.
#[must_use]
pub fn due(view: &ChecklistView, horizon: &str) -> Vec<Due> {
    let mut found: Vec<Due> = view
        .lines
        .iter()
        .filter_map(|line| {
            if line.problems.contains(&LineProblem::EvidenceExpired) {
                return Some(Due {
                    line: line.control.clone(),
                    until: None,
                });
            }
            line.evidence
                .iter()
                .filter(|e| e.withdrawn_at.is_none() && e.in_date)
                .filter_map(|e| e.valid_until.clone())
                .max()
                .filter(|until| until.as_str() <= horizon)
                .map(|until| Due {
                    line: line.control.clone(),
                    until: Some(until),
                })
        })
        .collect();
    found.sort_by(|a, b| a.until.cmp(&b.until));
    found
}

#[component]
pub fn ReleaseCard(lang: Lang, targets: Vec<GlanceTarget>, links: bool) -> Element {
    let l = lang;
    let ready = targets
        .iter()
        .filter(|t| t.state == ReleaseState::Ready)
        .count();
    rsx! {
        if targets.is_empty() {
            p { class: "empty", {Words::NoTargets.get(l)} }
        } else {
            p { class: "plan-summary", {fill(Words::ReleaseCount.get(l), &[("ready", &ready.to_string()), ("total", &targets.len().to_string())])} }
            ul { class: "work-list glance",
                for target in targets {
                    li { key: "{target.kind.wire_name()}-{target.id}",
                        span { class: "name", {target.name.clone()} }
                        " "
                        {match target.state {
                            ReleaseState::Ready => rsx! { span { class: "tag ok", "\u{2713} " {Words::Ready.get(l)} } },
                            ReleaseState::NotYet => rsx! { span { class: "tag danger", {Words::NotYet.get(l)} } },
                            ReleaseState::NotChecked => rsx! { span { class: "tag", {Words::NotChecked.get(l)} } },
                        }}
                        if links && target.state != ReleaseState::Ready {
                            " "
                            RouteLink { to: Route::CanIRelease { kind: target.kind.wire_name().to_owned(), id: target.id }, class: "more-link".to_owned(),
                                {Words::Why.get(l)} " \u{2192}" }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn ChecklistCard(
    lang: Lang,
    project: i64,
    view: ChecklistView,
    contacts: ContactsView,
) -> Element {
    let l = lang;
    let (answered, total, profiles) = progress(&view, &contacts);
    let status = match view.checklist.status.known() {
        Some(ChecklistStatus::Submitted) => Words::StatusSubmitted,
        Some(ChecklistStatus::SignedOff) => Words::StatusSignedOff,
        _ => Words::StatusDraft,
    };
    let mine: usize = profiles.iter().filter(|p| p.mine).map(|p| p.left).sum();
    let draft = view.checklist.status.is(ChecklistStatus::Draft);
    rsx! {
        p { class: "plan-summary", {view.checklist.template_name.clone()} " \u{b7} " {status.get(l)} }
        p { {fill(Words::Answered.get(l), &[("done", &answered.to_string()), ("total", &total.to_string())])} }
        progress { max: "{total.max(1)}", value: "{answered}" }
        ul { class: "work-list",
            for profile in profiles {
                li { key: "{profile.label}",
                    strong { {profile.label.clone()} }
                    " \u{b7} "
                    {match &profile.linked {
                        _ if profile.mine => Words::You.get(l).to_owned(),
                        Some(name) => name.clone(),
                        None => Words::ProfileNobody.get(l).to_owned(),
                    }}
                    " \u{b7} "
                    {if profile.left == 0 { Words::ProfileDone.get(l).to_owned() } else { fill(Words::ProfileLeft.get(l), &[("count", &profile.left.to_string())]) }}
                }
            }
        }
        if draft && mine > 0 {
            p {
                RouteLink { to: Route::OneQuestion { id: project }, class: "button primary".to_owned(),
                    {if mine == 1 { Words::AnswerMineOne.get(l).to_owned() } else { fill(Words::AnswerMine.get(l), &[("count", &mine.to_string())]) }} }
            }
        }
        p { RouteLink { to: Route::ProjectChecklist { id: project }, class: "more-link".to_owned(), {Words::SeeAll.get(l)} " \u{2192}" } }
    }
}

#[component]
pub fn DueCard(lang: Lang, due: Vec<Due>) -> Element {
    let l = lang;
    rsx! {
        if due.is_empty() {
            p { class: "empty", {Words::DueNothing.get(l)} }
        } else {
            ul { class: "work-list",
                for (at, item) in due.iter().enumerate() {
                    li { key: "{at}",
                        {match &item.until {
                            None => fill(Words::DueExpired.get(l), &[("line", &item.line)]),
                            Some(date) => fill(Words::DueOn.get(l), &[("line", &item.line), ("date", date)]),
                        }}
                    }
                }
            }
        }
    }
}

/// Thirty days from now, as the `yyyy-mm-dd` a proof's validity is written in.
fn horizon() -> String {
    const THIRTY_DAYS: i64 = 30 * 24 * 60 * 60 * 1000;
    crate::page::now()
        .and_then(|now| {
            vectispire_kernel::instant::Instant::from_unix_millis(now.unix_millis() + THIRTY_DAYS)
        })
        .map(|then| then.canonical_millis().chars().take(10).collect())
        // A clock out of range: nothing reads as due rather than everything.
        .unwrap_or_default()
}

#[component]
pub fn ProjectGlance(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let links = session()
        .map(|s| s.role())
        .is_some_and(Role::can_cause_effects);
    let detail = use_api(move |api, token| async move { api.project(&token, id).await });
    crate::page::use_subject(
        crate::app::Route::ProjectPage { id },
        detail.loaded().map(|p| p.name),
    );
    let overview = use_api(move |api, token| async move { api.security_overview(&token).await });
    let contacts =
        use_api(move |api, token| async move { api.checklist_contacts(&token, id).await });
    let view = use_api_when(move |api, token| {
        contacts
            .loaded()
            .and_then(|c| c.revision)
            .map(|revision| async move { api.checklist(&token, id, revision).await })
    });
    let page = Loaded::of(l, detail)
        .lead(Words::GlanceLoadFailed.get(l))
        // Absent and hidden are one answer by design, as on the normal page.
        .refusal(|failure| (failure.status == 404).then(|| rsx! { p { class: "empty", {Words::GlanceNotFound.get(l)} } }))
        .show(|project| {
            let project = project.clone();
            let release = Loaded::of(l, overview).lead(Words::ReleaseLoadFailed.get(l)).show(|overview| {
                rsx! { ReleaseCard { lang: l, targets: glance_targets(&project, &overview.targets), links } }
            });
            let checklist = Loaded::of(l, contacts).lead(Words::ChecklistLoadFailed.get(l)).show(|contacts| {
                if contacts.revision.is_none() {
                    return rsx! { p { class: "empty", {Words::NoChecklistYet.get(l)} } };
                }
                let contacts = contacts.clone();
                Loaded::asked(l, view).lead(Words::ChecklistLoadFailed.get(l)).unasked(rsx! {}).show(|view| rsx! {
                    ChecklistCard { lang: l, project: id, view: view.clone(), contacts: contacts.clone() }
                })
            });
            let due_soon = Loaded::asked(l, view).lead(Words::ChecklistLoadFailed.get(l)).unasked(rsx! {
                p { class: "empty", {Words::DueNothing.get(l)} }
            }).show(|view| rsx! { DueCard { lang: l, due: due(view, &horizon()) } });
            rsx! {
                div { class: "page-head", h1 { {project.name.clone()} } }
                div { class: "card", h2 { {Words::ReleaseTitle.get(l)} } {release} }
                div { class: "card", h2 { {Words::ChecklistTitle.get(l)} } {checklist} }
                div { class: "card", h2 { {Words::DueTitle.get(l)} } {due_soon} }
            }
        });
    rsx! {
        section { class: "project-glance",
            {page}
            p { class: "muted", {Words::FullPage.get(l)} }
        }
    }
}
