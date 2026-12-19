//! "One decision at a time": the approvals queue in the simplified view, for whoever approves — the exception
//! requests others made, one card each: who asks, for what, the reason they gave, the finding, approve or turn down.
//!
//! **The queue's own rules and writes**: the requests are the server's (`/exceptions/pending`), oldest first; the
//! reader's own requests are left to the full queue, where they may be withdrawn, never approved; a request the
//! server reserves to a CISO or an administrator says so and offers no approval, as the table does; approving and
//! turning down are the table's routes. A refusal here **requires** its reason: the person who asked reads it.
//! Standing rules stay in the full queue — a rule is read with its conditions, which one card does not hold.

use super::approvals::{ago, reasons, until};
use super::{Loaded, RouteLink, failure_text, same_person, use_api};
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::approvals::Words as QueueWords;
use crate::i18n::security_roles::Words;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::exceptions::{ExceptionEntry, PendingApprovals};
use vectispire_contracts::issue::TriageStatus;
use vectispire_kernel::instant::Instant;

/// The requests the reader is asked to decide: everybody's but their own, the oldest first — those the server
/// reserves to someone else included, since the reader may still turn them down.
#[must_use]
pub fn to_decide(pending: &PendingApprovals, me: &str) -> Vec<ExceptionEntry> {
    let mut found: Vec<ExceptionEntry> = pending
        .issues
        .iter()
        .filter(|e| {
            !e.requested_by
                .as_deref()
                .is_some_and(|by| same_person(by, me))
        })
        .cloned()
        .collect();
    found.sort_by_key(|e| (e.requested_at.map(Instant::unix_millis), e.issue_id));
    found
}

/// What the card's buttons ask for.
#[derive(Debug, Clone, PartialEq)]
pub enum DecisionAct {
    Approve,
    Refuse,
    Reason(String),
    Later,
}

/// One request — a pure component.
#[component]
pub fn DecisionCard(
    lang: Lang,
    entry: ExceptionEntry,
    at: usize,
    total: usize,
    reserved: bool,
    endorses: bool,
    reason: String,
    busy: bool,
    refusal: Option<String>,
    now: Option<Instant>,
    on_act: EventHandler<DecisionAct>,
) -> Element {
    let l = lang;
    let finding = entry
        .identifier
        .clone()
        .unwrap_or_else(|| format!("#{}", entry.issue_id));
    let status =
        super::words::triage_status(l, entry.requested_status.as_deref().unwrap_or_default());
    let requester = entry
        .requested_by
        .clone()
        .unwrap_or_else(|| Words::Someone.get(l).to_owned());
    let why = reasons(l, entry.justification.as_deref(), entry.comment.as_deref());
    let argued = !reason.trim().is_empty();
    rsx! {
        article { class: "card decision",
            p { class: "muted", {fill(Words::DecisionOf.get(l), &[("at", &(at + 1).to_string()), ("total", &total.to_string())])}
                " \u{b7} " {fill(Words::AskedAgo.get(l), &[("ago", &ago(l, entry.requested_at, now))])} }
            h2 { {fill(Words::Asks.get(l), &[("requester", &requester), ("finding", &finding), ("status", &status)])} }
            if let Some(endorser) = entry.endorsed_by.as_deref() {
                p { class: "muted", {fill(QueueWords::EndorsedBy.get(l), &[("endorser", endorser)])} }
            }
            h3 { {Words::ReasonGiven.get(l)} }
            if why.is_empty() {
                p { class: "empty", {Words::NoReason.get(l)} }
            } else {
                blockquote { {why} }
            }
            if entry.expires_at.is_some() {
                p { {Words::Until.get(l)} " " {until(l, entry.expires_at, now)} }
            }
            h3 { {Words::TheFinding.get(l)} }
            p {
                if let Some(severity) = entry.severity.as_deref() {
                    span { class: "tag severity-{severity.to_lowercase()}", {super::words::severity(l, Some(severity))} } " "
                }
                strong { {finding.clone()} }
                if let Some(target) = entry.target_name.as_deref() {
                    " " {fill(Words::In.get(l), &[("target", target)])}
                }
                " "
                RouteLink { to: Route::IssueDetail { id: entry.issue_id }, class: "more-link".to_owned(), {Words::OpenFinding.get(l)} " \u{2192}" }
            }
            if reserved {
                p { class: "hint", {QueueWords::Reserved.get(l)} }
            }
            label { class: "field",
                span { {Words::RefuseWhy.get(l)} }
                textarea { rows: 2, maxlength: 16000, value: "{reason}", disabled: busy,
                    oninput: move |e| on_act.call(DecisionAct::Reason(e.value())) }
            }
            if let Some(refused) = refusal {
                p { class: "error", role: "alert", {fill(Words::NotSaved.get(l), &[("detail", &refused)])} }
            }
            div { class: "actions",
                if !reserved {
                    button { r#type: "button", class: "button primary", disabled: busy,
                        onclick: move |_| on_act.call(DecisionAct::Approve),
                        {if endorses { QueueWords::Endorse.get(l) } else { QueueWords::Approve.get(l) }} }
                }
                // A refusal without its reason leaves the person who asked with nothing to act on.
                button { r#type: "button", class: "button danger", disabled: busy || !argued,
                    onclick: move |_| on_act.call(DecisionAct::Refuse), {QueueWords::Refuse.get(l)} }
                button { r#type: "button", class: "button", disabled: busy,
                    onclick: move |_| on_act.call(DecisionAct::Later), {Words::Skip.get(l)} }
            }
            if !argued {
                p { class: "hint", {Words::RefuseFirst.get(l)} }
            }
        }
    }
}

/// What is said past the last card, or instead of any — a pure component.
#[component]
pub fn DecisionsState(
    lang: Lang,
    remaining: usize,
    decided: usize,
    on_restart: EventHandler<()>,
) -> Element {
    let l = lang;
    if remaining > 0 {
        return rsx! {
            p { class: "empty",
                {if remaining == 1 { Words::SkippedOne.get(l).to_owned() } else { fill(Words::Skipped.get(l), &[("count", &remaining.to_string())]) }}
                " "
                button { r#type: "button", class: "button", onclick: move |_| on_restart.call(()), {Words::BackToFirst.get(l)} }
            }
        };
    }
    if decided > 0 {
        rsx! { p { class: "done", role: "status", "\u{2713} " {Words::AllDecided.get(l)} } }
    } else {
        rsx! { p { class: "empty", {Words::NothingToDecide.get(l)} } }
    }
}

#[component]
pub fn OneDecision() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let me = session()
        .map(|s| s.user.username.clone())
        .unwrap_or_default();
    let mut pending = use_api(|api, token| async move { api.pending_approvals(&token).await });
    let mut at = use_signal(|| 0_usize);
    let mut decided = use_signal(|| 0_usize);
    let mut reason = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut refusal = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);
    let body = Loaded::of(l, pending).lead(Words::DecideLoadFailed.get(l)).show(|found| {
        let cards = to_decide(found, &me);
        let others = found.issues.len() - cards.len();
        let also = (others > 0 || !found.rules.is_empty()).then(|| {
            rsx! {
                p { class: "hint",
                    {fill(Words::AlsoWait.get(l), &[("rules", &found.rules.len().to_string())])} " "
                    RouteLink { to: Route::Approvals {}, class: "more-link".to_owned(), {Words::FullQueue.get(l)} " \u{2192}" }
                }
            }
        });
        let truncated = found.truncated.then(|| rsx! { p { class: "hint", {QueueWords::Truncated.get(l)} } });
        let Some(entry) = cards.get(at()).cloned() else {
            return rsx! {
                DecisionsState { lang: l, remaining: cards.len(), decided: decided(), on_restart: move |()| at.set(0) }
                {also} {truncated}
            };
        };
        let id = entry.issue_id;
        let reserved = found.reserved_issues.contains(&id);
        let api = api.clone();
        let mut settle = move |result: Result<Option<&'static str>, String>| match result {
            Ok(said) => {
                refusal.set(None);
                reason.set(String::new());
                notice.set(said.map(str::to_owned));
                *decided.write() += 1;
                // The request leaves the queue it is read again from: the same place now holds the next.
                pending.restart();
            }
            Err(detail) => refusal.set(Some(detail)),
        };
        rsx! {
            DecisionCard { lang: l, entry, at: at(), total: cards.len(), reserved, endorses: found.endorses,
                reason: reason(), busy: busy(), refusal: refusal(), now: crate::page::now(),
                on_act: move |act: DecisionAct| match act {
                    DecisionAct::Reason(text) => reason.set(text),
                    DecisionAct::Later => { refusal.set(None); reason.set(String::new()); at.set(at() + 1); }
                    DecisionAct::Approve => {
                        let (api, token) = (api.clone(), Bearer::of(&session.peek()));
                        busy.set(true);
                        spawn(async move {
                            let result = api.approve_exception(&token, id).await;
                            busy.set(false);
                            settle(result
                                .map(|issue| Some(if issue.triage_status.is(TriageStatus::PendingApproval) {
                                    QueueWords::Endorsed.get(l)
                                } else {
                                    QueueWords::Approved.get(l)
                                }))
                                .map_err(|failure| failure_text(l, &failure)));
                        });
                    }
                    DecisionAct::Refuse => {
                        let why = reason.peek().trim().to_owned();
                        if why.is_empty() {
                            return;
                        }
                        let (api, token) = (api.clone(), Bearer::of(&session.peek()));
                        busy.set(true);
                        spawn(async move {
                            let result = api.refuse_exception(&token, id, Some(why)).await;
                            busy.set(false);
                            settle(result.map(|_| Some(QueueWords::Refused.get(l))).map_err(|failure| failure_text(l, &failure)));
                        });
                    }
                }
            }
            {also} {truncated}
        }
    });
    rsx! {
        section { class: "one-decision",
            div { class: "page-head",
                h1 { {Words::DecideTitle.get(l)} }
                p { class: "subtitle", {QueueWords::Subtitle.get(l)} }
            }
            p { role: "status", aria_live: "polite", {notice().unwrap_or_default()} }
            {body}
        }
    }
}
