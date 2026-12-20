//! "My findings": what the reader can see, in three groups — what blocks a release, what is left to fix, what waits
//! for somebody's decision — with no filter to learn. The full backlog, with its filters, is one link away.
//!
//! **No figure of its own**: the first group is the gate's verdicts (`/security/overview`), the other two the
//! backlog's own filters, so a count here and the full list it opens never disagree.

use super::dashboard::reason_words;
use super::glossary::TermButton;
use super::words;
use super::{Loaded, RouteLink, use_api};
use crate::api::BacklogFilter;
use crate::app::{Route, use_lang};
use crate::i18n::glossary::Term;
use crate::i18n::release::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::issue_view::IssuePage;
use vectispire_contracts::posture::security::TargetView;

/// How many rows a group shows before it points to the full list.
pub(super) const SHOWN: u32 = 10;

/// The open findings nobody has settled yet: the backlog's own "to fix".
#[must_use]
pub fn to_fix() -> BacklogFilter {
    BacklogFilter {
        unsettled: true,
        ..BacklogFilter::default()
    }
}

/// The findings whose request to be set aside waits for a second person.
#[must_use]
pub fn waiting() -> BacklogFilter {
    BacklogFilter {
        triage_status: Some("pending_approval".to_owned()),
        ..BacklogFilter::default()
    }
}

/// Each failing target with what blocks it, the observation aside (a scan that failed is said on the target's
/// own page, not counted as a finding) — a pure component.
#[component]
pub fn BlocksGroup(lang: Lang, targets: Vec<TargetView>) -> Element {
    let l = lang;
    let failing: Vec<TargetView> = targets.into_iter().filter(|t| !t.passed).collect();
    rsx! {
        h2 { {Words::GroupBlocks.get(l)} }
        if failing.is_empty() {
            p { class: "empty", {Words::GroupBlocksNone.get(l)} }
        }
        ul { class: "work-list",
            for target in failing.iter() {
                li { key: "{target.kind.wire_name()}-{target.target_id}",
                    RouteLink { to: Route::CanIRelease { kind: target.kind.wire_name().to_owned(), id: target.target_id },
                        strong { "{target.name}" } }
                    // A target held back by its last scan alone had its name and nothing under it: the reader
                    // could not tell why it blocks. The observation is said then — still not a finding, and no
                    // link to one.
                    if target.verdict.violations.iter().all(|v| v.rule == "observation") {
                        for (i, violation) in target.verdict.violations.iter().enumerate() {
                            p { key: "o{i}", class: "why", {reason_words(l, violation)} }
                        }
                    }
                    for (i, violation) in target.verdict.violations.iter().filter(|v| v.rule != "observation").enumerate() {
                        p { key: "{i}", class: "why",
                            if let Some(id) = violation.identifier.clone() { code { "{id}" } " " }
                            {reason_words(l, violation)}
                            if let Some(issue) = violation.issue_id {
                                " " RouteLink { to: Route::IssueDetail { id: issue }, class: "more-link".to_owned(),
                                    {Words::SeeFinding.get(l)} " \u{2192}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// One group of the backlog: its first rows, and the way to all of them — a pure component.
#[component]
pub fn IssuesGroup(
    lang: Lang,
    title: Words,
    none: Words,
    page: IssuePage,
    filter: BacklogFilter,
    #[props(default)] help: Option<(Words, Term, Words)>,
) -> Element {
    let l = lang;
    let total = usize::try_from(page.total).unwrap_or(0);
    rsx! {
        h2 { {title.get(l)} " " span { class: "count", "{total}" } }
        if let Some((before, term, after)) = help {
            p { class: "help", {before.get(l)} TermButton { lang: l, term } {after.get(l)} }
        }
        if page.items.is_empty() {
            p { class: "empty", {none.get(l)} }
        } else {
            ul { class: "work-list",
                for entry in page.items.iter() {
                    li { key: "{entry.issue.id}",
                        span { class: "tag severity-{entry.issue.severity.as_ref().map_or(\"unknown\", |s| s.as_str())}",
                            {words::severity(l, entry.issue.severity.as_ref().map(|s| s.as_str()))} }
                        " "
                        RouteLink { to: Route::IssueDetail { id: entry.issue.id },
                            {entry.issue.identifier.clone().or_else(|| entry.issue.package_name.clone()).unwrap_or_else(|| words::finding_type(l, entry.issue.kind.as_str()))}
                        }
                        small { class: "muted", " \u{b7} " {fill(Words::On.get(l), &[("target", &entry.target_name)])} }
                    }
                }
            }
            if total > page.items.len() {
                p { RouteLink { to: Route::issues(filter), class: "more-link".to_owned(),
                    {fill(Words::AllOf.get(l), &[("count", &total.to_string())])} " \u{2192}" } }
            }
        }
    }
}

#[component]
pub fn MyFindings() -> Element {
    let l = use_lang()();
    let overview = use_api(move |api, token| async move { api.security_overview(&token).await });
    let fix =
        use_api(move |api, token| async move { api.issues(&token, &to_fix(), SHOWN, 0).await });
    let pending =
        use_api(move |api, token| async move { api.issues(&token, &waiting(), SHOWN, 0).await });
    rsx! {
        section { class: "my-findings",
            div { class: "page-head",
                h1 { {Words::FindingsTitle.get(l)} }
                p { class: "subtitle", {Words::FindingsSubtitle.get(l)} }
            }
            div { class: "card",
                {Loaded::of(l, overview).lead(Words::FindingsLoadFailed.get(l))
                    .show(|o| rsx! { BlocksGroup { lang: l, targets: o.targets.clone() } })}
            }
            div { class: "card",
                {Loaded::of(l, fix).lead(Words::FindingsLoadFailed.get(l)).show(|page| rsx! {
                    IssuesGroup { lang: l, title: Words::GroupFix, none: Words::GroupFixNone, page: page.clone(), filter: to_fix() }
                })}
            }
            div { class: "card",
                {Loaded::of(l, pending).lead(Words::FindingsLoadFailed.get(l)).show(|page| rsx! {
                    IssuesGroup { lang: l, title: Words::GroupWaiting, none: Words::GroupWaitingNone, page: page.clone(), filter: waiting(),
                        help: (Words::GroupWaitingHelpBefore, Term::FourEyes, Words::GroupWaitingHelpAfter) }
                })}
            }
        }
    }
}
