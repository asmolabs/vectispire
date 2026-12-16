//! The four-eyes queue (lot I §4): every exception waiting for a second person on the issues the reader sees,
//! and the standing rules waiting for theirs — approved or turned down from here — and the audit dossier of a
//! period, offered beside the audit trail.
//!
//! **What a person may do is the server's rule, said once here**: approving takes a role that approves triage
//! (`Role::can_approve_triage`) and somebody other than the author — the author is offered to withdraw instead;
//! turning down takes an approver or the author. The server refuses the rest whatever is shown.

use super::project_checklist::save_href;
use super::scan_evidence::EvidenceSave;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{Loaded, failure_text, use_api};
use crate::api::Api;
use crate::api::RuleGesture;
use crate::app::{Route, use_lang};
use crate::i18n::approvals::Words;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::audit_dossier::{Period, file_name};
use vectispire_contracts::exceptions::{ExceptionEntry, PendingApprovals};
use vectispire_contracts::role::Role;
use vectispire_contracts::triage::Approval;
use vectispire_kernel::instant::Instant;

fn when(at: Option<Instant>) -> String {
    at.map_or_else(|| "—".to_owned(), Instant::display_seconds)
}

/// The same person, as the server compares them: trimmed, case aside.
#[must_use]
pub fn same_person(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

/// Who asked for an exception and who approved it, in a line — four-eyes, waiting, or legacy. `None` on an
/// exception a standing rule settled: the rule is named instead, with its own approval.
#[must_use]
pub fn acceptance_line(lang: Lang, entry: &ExceptionEntry) -> Option<String> {
    if entry.rule_id.is_some() {
        return None;
    }
    let unrecorded = Words::Unrecorded.get(lang);
    let requester = entry.requested_by.as_deref().unwrap_or(unrecorded);
    if entry.decision == "pending_approval" {
        return Some(fill(Words::Waiting.get(lang), &[("requester", requester)]));
    }
    match entry.approval.as_deref().and_then(Approval::from_wire) {
        Some(Approval::FourEyes) => {
            let approver = entry.approved_by.as_deref().unwrap_or(unrecorded);
            Some(match entry.requested_by.as_deref() {
                Some(requester) => fill(
                    Words::FourEyes.get(lang),
                    &[("requester", requester), ("approver", approver)],
                ),
                None => fill(
                    Words::FourEyesNoRequester.get(lang),
                    &[("approver", approver)],
                ),
            })
        }
        Some(Approval::Legacy) => Some(fill(
            Words::Legacy.get(lang),
            &[("actor", entry.actor.as_deref().unwrap_or(unrecorded))],
        )),
        None => entry.actor.clone(),
    }
}

/// A gesture on the queue: an issue's exception or a standing rule, approved or turned down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Awaiting {
    Issue(i64),
    Rule(i64),
}

/// The queue — a pure component. `me` is the reader's user name, `approves` whether the reader's role approves.
#[component]
pub fn PendingTable(
    lang: Lang,
    pending: PendingApprovals,
    me: String,
    approves: bool,
    on_approve: EventHandler<Awaiting>,
    on_refuse: EventHandler<Awaiting>,
) -> Element {
    let l = lang;
    let unrecorded = Words::Unrecorded.get(l);
    let issue_table = use_table();
    let issue_total = pending.issues.len();
    let issues = issue_table.arrange(&pending.issues, |entry, column| match column {
        "target" => SortKey::text(entry.target_name.as_deref().unwrap_or_default()),
        "asked" => SortKey::text(entry.requested_status.as_deref().unwrap_or_default()),
        "by" => SortKey::text(entry.requested_by.as_deref().unwrap_or_default()),
        "at" => SortKey::instant(entry.requested_at.or(entry.decided_at)),
        "expires" => SortKey::instant(entry.expires_at),
        _ => SortKey::text(entry.identifier.as_deref().unwrap_or_default()),
    });
    let rule_table = use_table();
    let rule_total = pending.rules.len();
    let rules = rule_table.arrange(&pending.rules, |rule, column| match column {
        "asked" => SortKey::text(&rule.decision()),
        "by" => SortKey::text(&rule.proposed_by),
        "at" => SortKey::instant(Some(rule.proposed_at)),
        "expires" => SortKey::instant(Some(rule.expires_at)),
        _ => SortKey::number(Some(rule.id)),
    });
    rsx! {
        h2 { {Words::IssuesTitle.get(l)} }
        if pending.issues.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } } else {
            div { class: "table-scroll",
            table {
                thead { tr {
                    SortHeader { table: issue_table, column: "issue", label: Words::ColIssue.get(l) }
                    SortHeader { table: issue_table, column: "target", label: Words::ColTarget.get(l) }
                    SortHeader { table: issue_table, column: "asked", label: Words::ColAsked.get(l) }
                    th { {Words::ColWhy.get(l)} }
                    SortHeader { table: issue_table, column: "by", label: Words::ColRequestedBy.get(l) }
                    SortHeader { table: issue_table, column: "at", label: Words::ColRequestedAt.get(l) }
                    SortHeader { table: issue_table, column: "expires", label: Words::ColExpires.get(l) }
                    th {}
                } }
                tbody {
                    for entry in issues.iter() {
                        tr { key: "issue-{entry.issue_id}",
                            td { super::RouteLink { to: Route::IssueDetail { id: entry.issue_id },
                                {entry.identifier.clone().unwrap_or_else(|| format!("#{}", entry.issue_id))} } }
                            td { {entry.target_name.clone().unwrap_or_else(|| "—".to_owned())} }
                            td { {entry.requested_status.clone().unwrap_or_default()} }
                            td {
                                {entry.justification.clone().unwrap_or_default()}
                                if let Some(comment) = &entry.comment { " " em { "{comment}" } }
                            }
                            td { {entry.requested_by.clone().unwrap_or_else(|| unrecorded.to_owned())} }
                            td { {when(entry.requested_at.or(entry.decided_at))} }
                            td { {when(entry.expires_at)} }
                            td {
                                {gestures(l, Awaiting::Issue(entry.issue_id), entry.requested_by.as_deref(), &me, approves, on_approve, on_refuse)}
                            }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table: issue_table, total: issue_total }
        }
        if pending.truncated { p { class: "hint", role: "status", {Words::Truncated.get(l)} } }
        h2 { {Words::RulesTitle.get(l)} }
        if pending.rules.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } } else {
            div { class: "table-scroll",
            table {
                thead { tr {
                    SortHeader { table: rule_table, column: "rule", label: Words::ColIssue.get(l) }
                    SortHeader { table: rule_table, column: "asked", label: Words::ColAsked.get(l) }
                    SortHeader { table: rule_table, column: "by", label: Words::ColRequestedBy.get(l) }
                    SortHeader { table: rule_table, column: "at", label: Words::ColRequestedAt.get(l) }
                    SortHeader { table: rule_table, column: "expires", label: Words::ColExpires.get(l) }
                    th {}
                } }
                tbody {
                    for rule in rules.iter() {
                        tr { key: "rule-{rule.id}",
                            td { super::RouteLink { to: Route::TriageRuleDetail { id: rule.id },
                                "#{rule.id} · {rule.finding_type} · {rule.identifier.clone().unwrap_or_else(|| Words::AnyIdentifier.get(l).to_owned())} · {rule.path_glob}" } }
                            td { {rule.decision()} }
                            td { "{rule.proposed_by}" }
                            td { {when(Some(rule.proposed_at))} }
                            td { {when(Some(rule.expires_at))} }
                            td {
                                {gestures(l, Awaiting::Rule(rule.id), Some(rule.proposed_by.as_str()), &me, approves, on_approve, on_refuse)}
                            }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table: rule_table, total: rule_total }
        }
    }
}

/// The buttons one request offers its reader: approve to an approver who did not ask; withdraw to its author;
/// turn down to an approver. The author is told why they may not approve.
fn gestures(
    l: Lang,
    item: Awaiting,
    author: Option<&str>,
    me: &str,
    approves: bool,
    on_approve: EventHandler<Awaiting>,
    on_refuse: EventHandler<Awaiting>,
) -> Element {
    let own = author.is_some_and(|a| same_person(a, me));
    rsx! {
        if approves && !own {
            button { r#type: "button", onclick: move |_| on_approve.call(item), {Words::Approve.get(l)} }
        }
        if own {
            span { class: "hint", {Words::OwnRequest.get(l)} " " }
            button { r#type: "button", class: "secondary", onclick: move |_| on_refuse.call(item), {Words::Withdraw.get(l)} }
        } else if approves {
            button { r#type: "button", class: "secondary", onclick: move |_| on_refuse.call(item), {Words::Refuse.get(l)} }
        }
    }
}

#[component]
pub fn Approvals() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let me = session()
        .map(|s| s.user.username.clone())
        .unwrap_or_default();
    let approves = session()
        .map(|s| s.role())
        .is_some_and(Role::can_approve_triage);
    let mut reason = use_signal(String::new);
    let mut notice = use_signal(|| None::<String>);
    let mut pending = use_api(|api, token| async move { api.pending_approvals(&token).await });
    let approve = {
        let api = api.clone();
        move |item: Awaiting| {
            let api = api.clone();
            spawn(async move {
                let done = match item {
                    Awaiting::Issue(id) => api
                        .approve_exception(&token(), id)
                        .await
                        .map(|_| Words::Approved),
                    Awaiting::Rule(id) => api
                        .triage_rule_gesture(&token(), id, RuleGesture::Approve, None)
                        .await
                        .map(|_| Words::ApprovedRule),
                };
                match done {
                    Ok(word) => {
                        notice.set(Some(word.get(l).to_owned()));
                        pending.restart();
                    }
                    Err(failure) => notice.set(Some(failure_text(l, &failure))),
                }
            });
        }
    };
    let refuse = {
        let api = api.clone();
        move |item: Awaiting| {
            let api = api.clone();
            let why = Some(reason()).filter(|r| !r.trim().is_empty());
            spawn(async move {
                let done = match item {
                    Awaiting::Issue(id) => api
                        .refuse_exception(&token(), id, why)
                        .await
                        .map(|_| Words::Refused),
                    Awaiting::Rule(id) => api
                        .triage_rule_gesture(&token(), id, RuleGesture::Refuse, why)
                        .await
                        .map(|_| Words::RefusedRule),
                };
                match done {
                    Ok(word) => {
                        notice.set(Some(word.get(l).to_owned()));
                        reason.set(String::new());
                        pending.restart();
                    }
                    Err(failure) => notice.set(Some(failure_text(l, &failure))),
                }
            });
        }
    };
    rsx! {
        section {
            h1 { {Words::Title.get(l)} }
            p { class: "subtitle", {Words::Subtitle.get(l)} }
            // Present before any answer, so that a screen reader hears the outcome of a gesture.
            p { role: "status", aria_live: "polite", {notice().unwrap_or_default()} }
            label { {Words::ReasonLabel.get(l)}
                input { value: "{reason}", maxlength: 16000, oninput: move |e| reason.set(e.value()) } }
            {Loaded::of(l, pending).show(|found| rsx! {
                PendingTable { lang: l, pending: found.clone(), me: me.clone(), approves,
                    on_approve: approve.clone(), on_refuse: refuse.clone() }
            })}
        }
    }
}

// -------------------------------------------------------------------------------------- the audit dossier

/// Whether the audit dossier is offered: `AuditLogReader` on the server — the governance readers and the audit
/// reader.
#[must_use]
pub fn takes_dossier(role: Option<Role>) -> bool {
    role.is_some_and(Role::can_read_audit_log)
}

/// The dossier's form and where its download stands — a pure component.
#[component]
pub fn DossierDownload(lang: Lang, save: EvidenceSave, on_take: EventHandler<Period>) -> Element {
    let l = lang;
    let mut from = use_signal(String::new);
    let mut to = use_signal(String::new);
    let mut refused = use_signal(|| false);
    let busy = save == EvidenceSave::Preparing;
    rsx! {
        section { class: "card", aria_labelledby: "audit-dossier",
            h2 { id: "audit-dossier", {Words::DossierTitle.get(l)} }
            p { class: "muted", {Words::DossierHint.get(l)} }
            form {
                onsubmit: move |event: FormEvent| {
                    event.prevent_default();
                    // The server's own reading of the dates, so the form refuses what the route would.
                    match Period::parse(Some(&from()), Some(&to())) {
                        Ok(period) => {
                            refused.set(false);
                            on_take.call(period);
                        }
                        Err(_) => refused.set(true),
                    }
                },
                label { {Words::DossierFrom.get(l)}
                    input { value: "{from}", inputmode: "numeric", oninput: move |e| from.set(e.value()) } }
                label { {Words::DossierTo.get(l)}
                    input { value: "{to}", inputmode: "numeric", oninput: move |e| to.set(e.value()) } }
                button { r#type: "submit", disabled: busy, {Words::DossierTake.get(l)} }
            }
            if refused() { p { class: "error", role: "alert", {Words::DossierBadDates.get(l)} } }
            match save {
                EvidenceSave::Idle => rsx! {},
                EvidenceSave::Preparing => rsx! { p { class: "muted", role: "status", {Text::ExportsPreparing.get(l)} } },
                EvidenceSave::Ready { file, href } => rsx! {
                    p { class: "download", a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                },
                EvidenceSave::Failed(message) => rsx! { p { class: "error", role: "alert", {Words::DossierFailed.get(l)} " {message}" } },
            }
        }
    }
}

/// The dossier offered on the audit log's page to whom the route serves.
#[component]
pub fn AuditDossier() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let mut save = use_signal(|| EvidenceSave::Idle);
    if !takes_dossier(session().map(|s| s.role())) {
        return rsx! {};
    }
    let take = move |period: Period| {
        save.set(EvidenceSave::Preparing);
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            let (from, to) = (period.from.to_string(), period.to.to_string());
            match api.audit_dossier(&token, &from, &to).await {
                Ok(bytes) => save.set(EvidenceSave::Ready {
                    file: file_name(&period),
                    href: save_href(&bytes),
                }),
                Err(refused) => save.set(EvidenceSave::Failed(failure_text(l, &refused.failure))),
            }
        });
    };
    rsx! { DossierDownload { lang: l, save: save(), on_take: take } }
}
