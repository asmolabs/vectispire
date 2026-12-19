//! The simplified view's home, "My work": what blocks a release, the checklist questions asked of the reader, and
//! the reader's own requests waiting for a second person — three things to act on, and nothing to analyse.
//!
//! **No figure is computed here**: what blocks a release is the dashboard's own answer (the same failing targets,
//! narrowed to the reader by the server), the questions are the server's count (`/api/v1/me/checklist-lines`, the
//! weekly reminder's), and the waiting requests are the approvals screen's "mine" — the same rule
//! ([`super::approvals::same_person`]), so the two screens cannot disagree.
//!
//! **A part the role has no use for is left out, not shown as zero**: a plain account asks for no decision, so it
//! is not told that none of its requests waits.

use super::approvals::same_person;
use super::dashboard::{kind_word, rule_word};
use super::glossary::TermButton;
use super::{Loaded, use_api};
use crate::app::{Route, use_lang};
use crate::i18n::glossary::Term;
use crate::i18n::my_work::Words;
use crate::i18n::{Lang, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::exceptions::PendingApprovals;
use vectispire_contracts::my_work::ChecklistLinesForYou;
use vectispire_contracts::posture::dashboard::FailingTarget;
use vectispire_contracts::role::Role;

/// How many of the reader's own requests wait — exceptions asked and standing rules proposed — and whether the
/// server's page held them all.
#[must_use]
pub fn waiting_of(pending: &PendingApprovals, me: &str) -> (usize, bool) {
    let issues = pending
        .issues
        .iter()
        .filter(|e| {
            e.requested_by
                .as_deref()
                .is_some_and(|by| same_person(by, me))
        })
        .count();
    let rules = pending
        .rules
        .iter()
        .filter(|r| same_person(&r.proposed_by, me))
        .count();
    (issues + rules, pending.truncated)
}

/// What blocks a release: each failing target with the first reason its gate gives — a pure component.
#[component]
pub fn BlockedList(lang: Lang, rows: Vec<FailingTarget>, total: usize) -> Element {
    let l = lang;
    let shown = rows.len();
    rsx! {
        h2 { {Words::BlockedTitle.get(l)} }
        if rows.is_empty() {
            p { class: "empty", {Words::BlockedNone.get(l)} }
        } else {
            p { class: "help",
                {Words::BlockedBefore.get(l)} TermButton { lang: l, term: Term::Gate } {Words::BlockedAfter.get(l)}
            }
            ul { class: "work-list",
                for row in rows {
                    li { key: "{row.kind.wire_name()}-{row.target_id}",
                        span { class: "tag verdict-failing", {crate::i18n::posture::Words::Fails.get(l)} }
                        " "
                        super::RouteLink { to: Route::CanIRelease { kind: row.kind.wire_name().to_owned(), id: row.target_id },
                            strong { "{row.name}" } }
                        small { class: "muted", " \u{b7} " {kind_word(l, row.kind)} }
                        if let Some(first) = row.violations.first() {
                            p { class: "why",
                                {Words::WhyBlocked.get(l)} {Words::Colon.get(l)} {rule_word(l, first)} " "
                                if let Some(id) = first.identifier.clone() { code { "{id}" } " " }
                                small { "{first.reason}" }
                            }
                        }
                    }
                }
            }
            if total > shown {
                p { super::RouteLink { to: Route::Security {}, class: "more-link".to_owned(),
                    {fill(Words::BlockedMore.get(l), &[("count", &(total - shown).to_string())])} " \u{2192}"
                } }
            }
        }
    }
}

/// The checklist questions asked of the reader, a line a project with its link — a pure component.
#[component]
pub fn LinesForYou(lang: Lang, rows: Vec<ChecklistLinesForYou>) -> Element {
    let l = lang;
    rsx! {
        h2 { {Words::LinesTitle.get(l)} }
        if rows.is_empty() {
            p { class: "empty", {Words::LinesNone.get(l)} }
        } else {
            p { class: "help",
                {Words::LinesBefore.get(l)} TermButton { lang: l, term: Term::Checklist } {Words::LinesAfter.get(l)}
            }
            ul { class: "work-list",
                for row in rows {
                    li { key: "{row.project_id}",
                        {fill(
                            if row.open_lines == 1 { Words::LinesOne.get(l) } else { Words::LinesMany.get(l) },
                            &[
                                ("count", &row.open_lines.to_string()),
                                ("project", &row.project_name),
                                ("profiles", &row.profiles.join(", ")),
                            ],
                        )}
                        " "
                        super::RouteLink { to: Route::ProjectChecklist { id: row.project_id }, class: "button small".to_owned(), {Words::Answer.get(l)} }
                    }
                }
            }
        }
    }
}

/// The reader's own requests waiting for a second person — a pure component.
#[component]
pub fn WaitingOnOthers(lang: Lang, count: usize, truncated: bool) -> Element {
    let l = lang;
    let shown = if truncated {
        format!("{count}+")
    } else {
        count.to_string()
    };
    rsx! {
        h2 { {Words::WaitingTitle.get(l)} }
        p { class: "help",
            {Words::WaitingBefore.get(l)} TermButton { lang: l, term: Term::FourEyes } {Words::WaitingAfter.get(l)}
        }
        if count == 0 && !truncated {
            p { class: "empty", {Words::WaitingNone.get(l)} }
        } else {
            p {
                {if count == 1 && !truncated {
                    Words::WaitingOne.get(l).to_owned()
                } else {
                    fill(Words::WaitingSome.get(l), &[("count", &shown)])
                }}
                " "
                super::RouteLink { to: Route::Approvals {}, class: "more-link".to_owned(), {Words::WaitingOpen.get(l)} " \u{2192}" }
            }
        }
    }
}

#[component]
pub fn MyWork() -> Element {
    let l = use_lang()();
    let session = use_session();
    let acts = session()
        .map(|s| s.role())
        .is_some_and(Role::can_cause_effects);
    let fills = session()
        .map(|s| s.role())
        .is_some_and(Role::can_fill_checklists);
    let me = session()
        .map(|s| s.user.username.clone())
        .unwrap_or_default();
    let overview = use_api(|api, token| async move { api.dashboard(&token).await });
    let lines = use_api(move |api, token| async move {
        if fills {
            api.my_checklist_lines(&token).await
        } else {
            Ok(Vec::new())
        }
    });
    let pending = use_api(move |api, token| async move {
        if acts {
            api.pending_approvals(&token).await.map(Some)
        } else {
            Ok(None)
        }
    });
    rsx! {
        section { class: "my-work",
            div { class: "page-head",
                div {
                    h1 { {Words::Title.get(l)} }
                    p { class: "subtitle", {Words::Subtitle.get(l)} }
                }
            }
            div { class: "kpis",
                div { class: "card kpi",
                    p { class: "kpi-label", {Words::FigureBlocked.get(l)} }
                    {Loaded::of(l, overview).show(|o| rsx! {
                        p { class: if o.posture.counts.failing_count > 0 { "kpi-value danger-ink" } else { "kpi-value" },
                            "{o.posture.counts.failing_count}" }
                    })}
                }
                if fills {
                    div { class: "card kpi",
                        p { class: "kpi-label", {Words::FigureLines.get(l)} }
                        {Loaded::of(l, lines).show(|rows| {
                            let total: usize = rows.iter().map(|r| r.open_lines).sum();
                            rsx! { p { class: "kpi-value", "{total}" } }
                        })}
                    }
                }
                if acts {
                    div { class: "card kpi",
                        p { class: "kpi-label", {Words::FigureWaiting.get(l)} }
                        {Loaded::of(l, pending).show(|p| {
                            let (count, truncated) = p.as_ref().map_or((0, false), |p| waiting_of(p, &me));
                            rsx! { p { class: "kpi-value", if truncated { "{count}+" } else { "{count}" } } }
                        })}
                    }
                }
            }
            div { class: "card",
                {Loaded::of(l, overview).lead(Words::LoadFailed.get(l)).show(|o| rsx! {
                    BlockedList { lang: l, rows: o.failing.clone(), total: o.posture.counts.failing_count }
                })}
            }
            if fills {
                div { class: "card",
                    {Loaded::of(l, lines).show(|rows| rsx! { LinesForYou { lang: l, rows: rows.clone() } })}
                }
            }
            if acts {
                div { class: "card",
                    {Loaded::of(l, pending).show(|p| {
                        let (count, truncated) = p.as_ref().map_or((0, false), |p| waiting_of(p, &me));
                        rsx! { WaitingOnOthers { lang: l, count, truncated } }
                    })}
                }
            }
        }
    }
}
