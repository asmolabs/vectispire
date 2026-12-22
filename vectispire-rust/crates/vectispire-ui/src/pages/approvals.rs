//! The four-eyes queue (lot I §4): every exception waiting for a second person on the issues the reader sees,
//! and the standing rules waiting for theirs — approved or turned down from here — and the audit dossier of a
//! period, offered beside the audit trail.
//!
//! **What a person may do is the server's rule, said once here**: approving takes a role that approves triage
//! (`Role::can_approve_triage`) and somebody other than the author — the author is offered to withdraw instead;
//! turning down takes an approver or the author. The server refuses the rest whatever is shown.
//!
//! **What a champion may not approve is the server's reading, not the screen's**: where the settings keep the
//! security champions to developers' requests, the queue names the requests reserved to a CISO or an
//! administrator (`PendingApprovals::reserved_issues`, `reserved_rules`) — the screen knows nobody's role but
//! its reader's. Such a request says why instead of offering a button that would answer 409; turning it down
//! stays offered, since a refusal approves nothing.

use super::project_checklist::save_href;
use super::scan_evidence::EvidenceSave;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{Loaded, LoadedValue, failure_text, use_api};
use crate::api::Api;
use crate::api::RuleGesture;
use crate::app::{Route, use_lang};
use crate::i18n::approvals::Words;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::audit_dossier::{Period, file_name};
use vectispire_contracts::exceptions::{ExceptionEntry, PendingApprovals};
use vectispire_contracts::exports::disposition::VexJustification;
use vectispire_contracts::issue::{Severity, TriageStatus};
use vectispire_contracts::role::Role;
use vectispire_contracts::triage::Approval;
use vectispire_kernel::instant::Instant;

/// How long ago, in the largest unit that says it: minutes, hours, then days.
pub(super) fn ago(l: Lang, at: Option<Instant>, now: Option<Instant>) -> String {
    let (Some(at), Some(now)) = (at, now) else {
        return "—".to_owned();
    };
    let minutes = (now.unix_millis() - at.unix_millis()).max(0) / 60_000;
    match minutes {
        0 => Words::JustNow.get(l).to_owned(),
        1..60 => fill(Words::MinutesAgo.get(l), &[("n", &minutes.to_string())]),
        60..2880 => fill(
            Words::HoursAgo.get(l),
            &[("n", &(minutes / 60).to_string())],
        ),
        _ => fill(
            Words::DaysAgo.get(l),
            &[("n", &(minutes / 1440).to_string())],
        ),
    }
}

/// The reader, named as themself.
pub(super) fn you(l: Lang) -> &'static str {
    Words::You.get(l)
}

/// The day an exception would lapse, and how far off it is.
pub(super) fn until(l: Lang, at: Option<Instant>, now: Option<Instant>) -> Element {
    let Some(at) = at else {
        return rsx! { "—" };
    };
    let days = now.map(|now| (at.unix_millis() - now.unix_millis()) / 86_400_000);
    rsx! {
        {super::words::day(at)}
        if let Some(days) = days {
            small { class: "muted",
                {if days >= 0 { fill(Words::InDays.get(l), &[("n", &days.to_string())]) } else { Words::Lapsed.get(l).to_owned() }} }
        }
    }
}

/// The decision asked for, as a tag in the reader's words.
fn asked(l: Lang, status: Option<&str>) -> Element {
    let status = status.unwrap_or_default();
    rsx! { span { class: "tag triage-{status}", {super::words::triage_status(l, status)} } }
}

/// Why, in the reader's words: the VEX justification, then the comment in quotes.
pub(super) fn reasons(l: Lang, justification: Option<&str>, comment: Option<&str>) -> String {
    let named = VexJustification::lenient(justification)
        .map(|j| super::words::justification(l, j).to_owned());
    let quoted = comment.filter(|c| !c.trim().is_empty()).map(|c| match l {
        // Each language its own quotation marks.
        Lang::Fr => format!("\u{ab}\u{a0}{}\u{a0}\u{bb}", c.trim()),
        Lang::En => format!("\u{201c}{}\u{201d}", c.trim()),
    });
    match (named, quoted) {
        (Some(n), Some(q)) => format!("{n} \u{2014} {q}"),
        (Some(n), None) => n,
        (None, Some(q)) => q,
        (None, None) => String::new(),
    }
}

fn severity_rank(value: Option<&str>) -> SortKey {
    SortKey::number(
        value
            .and_then(Severity::from_wire)
            .and_then(|s| Severity::ALL.iter().position(|known| *known == s))
            .and_then(|at| i64::try_from(at).ok()),
    )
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

/// The queue's three lists: what others ask of the reader, what the reader asked, and the standing rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    ToDecide,
    Mine,
    Rules,
}

/// The queue — a pure component. `me` is the reader's user name, `approves` whether the reader's role approves.
/// What others asked and what the reader asked are apart: the reader can decide the one and only withdraw the
/// other, and mixing them hid which was which behind a sentence on every row.
#[component]
pub fn PendingTable(
    lang: Lang,
    pending: PendingApprovals,
    me: String,
    approves: bool,
    on_approve: EventHandler<Awaiting>,
    /// Turning down — the page asks why first.
    on_refuse: EventHandler<Awaiting>,
    /// Withdrawing one's own request — nothing to explain.
    #[props(default)]
    on_withdraw: EventHandler<Awaiting>,
    /// Now, for "4 h ago" and "in 30 d"; the tests give a fixed one.
    #[props(default)]
    now: Option<Instant>,
) -> Element {
    let l = lang;
    let now = now.or_else(crate::page::now);
    let own = |by: Option<&str>| by.is_some_and(|by| same_person(by, &me));
    let (mine, others): (Vec<ExceptionEntry>, Vec<ExceptionEntry>) = pending
        .issues
        .iter()
        .cloned()
        .partition(|e| own(e.requested_by.as_deref()));
    let first = if others.is_empty() && !mine.is_empty() {
        Tab::Mine
    } else {
        Tab::ToDecide
    };
    let mut tab = use_signal(|| first);
    let table = use_table();
    let shown: Vec<ExceptionEntry> = if tab() == Tab::Mine {
        mine.clone()
    } else {
        others.clone()
    };
    let total = shown.len();
    let issues = table.arrange(&shown, |entry, column| match column {
        "issue" => SortKey::text(entry.identifier.as_deref().unwrap_or_default()),
        "asked" => SortKey::text(&super::words::triage_status(
            l,
            entry.requested_status.as_deref().unwrap_or_default(),
        )),
        "by" => SortKey::text(entry.requested_by.as_deref().unwrap_or_default()),
        "at" => SortKey::instant(entry.requested_at.or(entry.decided_at)),
        "expires" => SortKey::instant(entry.expires_at),
        _ => severity_rank(entry.severity.as_deref()),
    });
    let rule_table = use_table();
    let rule_total = pending.rules.len();
    let rules = rule_table.arrange(&pending.rules, |rule, column| match column {
        "asked" => SortKey::text(&super::words::triage_status(l, &rule.status)),
        "by" => SortKey::text(&rule.proposed_by),
        "at" => SortKey::instant(Some(rule.proposed_at)),
        "expires" => SortKey::instant(Some(rule.expires_at)),
        _ => SortKey::number(Some(rule.id)),
    });
    let counts = [
        (Tab::ToDecide, Words::TabToDecide, others.len()),
        (Tab::Mine, Words::TabMine, mine.len()),
        (Tab::Rules, Words::TabRules, pending.rules.len()),
    ];
    let unrecorded = Words::Unrecorded.get(l);
    // A literal in a component's props is read as text to format: the column is chosen here.
    let asked_column: &'static str = if tab() == Tab::Mine { "at" } else { "by" };
    rsx! {
        div { class: "views", role: "group", aria_label: Words::Title.get(l),
            for (which, word, count) in counts {
                button { key: "{word:?}", r#type: "button", aria_pressed: if tab() == which { "true" } else { "false" },
                    onclick: move |_| tab.set(which),
                    {word.get(l)} " " span { class: "count", "{count}" } }
            }
        }
        if tab() == Tab::Rules {
            if pending.rules.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } } else {
                div { class: "table-scroll",
                table { class: "queue",
                    thead { tr {
                        SortHeader { table: rule_table, column: "rule", label: Words::ColRule.get(l), class: "grow" }
                        SortHeader { table: rule_table, column: "asked", label: Words::ColAsked.get(l), class: "asked" }
                        SortHeader { table: rule_table, column: "by", label: Words::ColRequested.get(l), class: "by" }
                        SortHeader { table: rule_table, column: "expires", label: Words::ColExpires.get(l), class: "until" }
                        th { class: "actions" }
                    } }
                    tbody {
                        for rule in rules.iter() {
                            tr { key: "rule-{rule.id}",
                                td { class: "what",
                                    div { class: "cell-line",
                                        super::RouteLink { to: Route::TriageRuleDetail { id: rule.id }, "#{rule.id}" }
                                        " " {super::words::finding_type(l, &rule.finding_type)} " \u{b7} "
                                        code { {rule.identifier.clone().unwrap_or_else(|| Words::AnyIdentifier.get(l).to_owned())} }
                                        " \u{b7} " code { "{rule.path_glob}" } }
                                    small { class: "muted", {reasons(l, rule.justification.as_deref(), Some(rule.comment.as_str()))} }
                                }
                                td { class: "asked", {asked(l, Some(rule.status.as_str()))} }
                                td { class: "by",
                                    {if own(Some(rule.proposed_by.as_str())) { you(l).to_owned() } else { rule.proposed_by.clone() }}
                                    small { class: "muted", {ago(l, Some(rule.proposed_at), now)} } }
                                td { class: "until", {until(l, Some(rule.expires_at), now)} }
                                td { class: "actions",
                                    {gestures(l, Awaiting::Rule(rule.id), own(Some(rule.proposed_by.as_str())), approves,
                                        pending.reserved_rules.contains(&rule.id).then_some(if pending.endorses {
                                            Words::RulesToSeniors
                                        } else {
                                            Words::Reserved
                                        }), false, on_approve, on_refuse, on_withdraw)} }
                            }
                        }
                    }
                }
                }
                TablePager { lang: l, table: rule_table, total: rule_total }
            }
        } else if shown.is_empty() {
            p { class: "empty", {if tab() == Tab::Mine { Words::NothingMine.get(l) } else { Words::Nothing.get(l) }} }
        } else {
            div { class: "table-scroll",
            table { class: "queue",
                thead { tr {
                    SortHeader { table, column: "severity", label: Words::ColSeverity.get(l), class: "severity" }
                    SortHeader { table, column: "issue", label: Words::ColIssueWhy.get(l), class: "grow" }
                    SortHeader { table, column: "asked", label: Words::ColAsked.get(l), class: "asked" }
                    SortHeader { table, column: asked_column, label: Words::ColRequested.get(l), class: "by" }
                    SortHeader { table, column: "expires", label: Words::ColExpires.get(l), class: "until" }
                    th { class: "actions" }
                } }
                tbody {
                    for entry in issues.iter() {
                        tr { key: "issue-{entry.issue_id}",
                            td { class: "severity",
                                span { class: "tag severity-{entry.severity.as_deref().unwrap_or_default()}",
                                    {super::words::severity(l, entry.severity.as_deref())} } }
                            td { class: "what",
                                div { class: "cell-line",
                                    super::RouteLink { to: Route::IssueDetail { id: entry.issue_id },
                                        {entry.identifier.clone().unwrap_or_else(|| format!("#{}", entry.issue_id))} }
                                    if let Some(target) = &entry.target_name { span { class: "muted", " \u{b7} {target}" } } }
                                small { class: "muted", {reasons(l, entry.justification.as_deref(), entry.comment.as_deref())} }
                            }
                            td { class: "asked", {asked(l, entry.requested_status.as_deref())} }
                            td { class: "by",
                                if tab() != Tab::Mine { {entry.requested_by.clone().unwrap_or_else(|| unrecorded.to_owned())} }
                                small { class: "muted", {ago(l, entry.requested_at.or(entry.decided_at), now)} }
                                if let Some(endorser) = &entry.endorsed_by {
                                    small { class: "muted", {fill(Words::EndorsedBy.get(l), &[("endorser", endorser)])} }
                                } }
                            td { class: "until", {until(l, entry.expires_at, now)} }
                            td { class: "actions",
                                {gestures(l, Awaiting::Issue(entry.issue_id), tab() == Tab::Mine, approves,
                                    issue_reserved(&pending, entry), pending.endorses && asks_an_exception(entry),
                                    on_approve, on_refuse, on_withdraw)} }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
        }
        if pending.truncated { p { class: "hint", role: "status", {Words::Truncated.get(l)} } }
    }
}

/// Whether a listed request asks for an exception — what a champion held to endorsing endorses rather than
/// approves; a `fixed` is still approved.
fn asks_an_exception(entry: &ExceptionEntry) -> bool {
    entry
        .requested_status
        .as_deref()
        .and_then(TriageStatus::lenient)
        .is_some_and(TriageStatus::is_exception)
}

/// Why the reader may not approve a listed request, as the server reserved it: endorsed already, where the
/// reader only endorses; out of the champion's scope otherwise.
fn issue_reserved(pending: &PendingApprovals, entry: &ExceptionEntry) -> Option<Words> {
    pending.reserved_issues.contains(&entry.issue_id).then_some(
        if pending.endorses && entry.endorsed_by.is_some() && asks_an_exception(entry) {
            Words::AlreadyEndorsed
        } else {
            Words::Reserved
        },
    )
}

/// The buttons one request offers its reader: approve — or endorse, `endorses` — and turn down to an approver
/// who did not ask and whom the request is not `reserved` from; withdraw to its author, whatever their role —
/// four eyes are two people. A champion reading a request reserved to a CISO or an administrator is told why,
/// in the reason the server reserved it for, and may still turn it down.
#[expect(clippy::too_many_arguments)]
fn gestures(
    l: Lang,
    item: Awaiting,
    own: bool,
    approves: bool,
    reserved: Option<Words>,
    endorses: bool,
    on_approve: EventHandler<Awaiting>,
    on_refuse: EventHandler<Awaiting>,
    on_withdraw: EventHandler<Awaiting>,
) -> Element {
    let approve = if endorses {
        Words::Endorse
    } else {
        Words::Approve
    };
    rsx! {
        if own {
            button { r#type: "button", class: "secondary", onclick: move |_| on_withdraw.call(item), {Words::Withdraw.get(l)} }
        } else if approves {
            if let Some(why) = reserved { span { class: "hint", {why.get(l)} " " } }
            button { r#type: "button", class: "secondary", onclick: move |_| on_refuse.call(item), {Words::RefuseAsk.get(l)} }
            if reserved.is_none() {
                button { r#type: "button", onclick: move |_| on_approve.call(item), {approve.get(l)} }
            }
        }
    }
}

/// The approvals page: "One decision at a time" for an approver in the simplified view, the full queue otherwise —
/// two components, so that neither's hooks depend on the switch. Whoever does not approve keeps the full queue,
/// where their own requests are.
#[component]
pub fn Approvals() -> Element {
    let session = use_session();
    let decides = session().is_some_and(|s| {
        s.user.view == vectispire_contracts::view::ViewMode::Simplified
            && s.role().can_approve_triage()
    });
    if decides {
        rsx! { super::OneDecision {} }
    } else {
        rsx! { FullApprovals {} }
    }
}

#[component]
pub fn FullApprovals() -> Element {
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
    let mut notice = use_signal(|| None::<String>);
    // The request being turned down, while the dialog asks why.
    let mut refusing = use_signal(|| None::<Awaiting>);
    let mut reason = use_signal(String::new);
    let mut pending = use_api(|api, token| async move { api.pending_approvals(&token).await });
    let approve = {
        let api = api.clone();
        move |item: Awaiting| {
            let api = api.clone();
            spawn(async move {
                let done = match item {
                    // An endorsement answers the issue still waiting: said so, not called an approval.
                    Awaiting::Issue(id) => api.approve_exception(&token(), id).await.map(|issue| {
                        if issue.triage_status.is(TriageStatus::PendingApproval) {
                            Words::Endorsed
                        } else {
                            Words::Approved
                        }
                    }),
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
    // Turning down and withdrawing are one route: the reason, given or not, is what tells them apart in the history.
    let refuse = {
        let api = api.clone();
        move |(item, why): (Awaiting, Option<String>)| {
            let api = api.clone();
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
                        refusing.set(None);
                        reason.set(String::new());
                        pending.restart();
                    }
                    Err(failure) => notice.set(Some(failure_text(l, &failure))),
                }
            });
        }
    };
    let described = move |item: Awaiting| -> String {
        let found = pending.loaded();
        let name = match (item, found) {
            (Awaiting::Issue(id), Some(p)) => p
                .issues
                .iter()
                .find(|e| e.issue_id == id)
                .and_then(|e| e.identifier.clone()),
            (Awaiting::Rule(id), _) => Some(format!("#{id}")),
            _ => None,
        };
        fill(
            Words::RefuseTitle.get(l),
            &[("name", &name.unwrap_or_default())],
        )
    };
    rsx! {
        section {
            h1 { {Words::Title.get(l)} }
            p { class: "subtitle", {Words::Subtitle.get(l)} }
            // Present before any answer, so that a screen reader hears the outcome of a gesture.
            p { role: "status", aria_live: "polite", {notice().unwrap_or_default()} }
            {Loaded::of(l, pending).show(|found| rsx! {
                PendingTable { lang: l, pending: found.clone(), me: me.clone(), approves,
                    on_approve: approve.clone(),
                    on_refuse: move |item| { reason.set(String::new()); refusing.set(Some(item)); },
                    on_withdraw: { let refuse = refuse.clone(); move |item| refuse((item, None)) } }
            })}
            if let Some(item) = refusing() {
                super::Dialog { label: described(item), class: "form-dialog",
                    on_cancel: move |()| refusing.set(None),
                    form { class: "refusal",
                        onsubmit: { let refuse = refuse.clone(); move |event: FormEvent| {
                            event.prevent_default();
                            let why = reason().trim().to_owned();
                            if !why.is_empty() {
                                refuse((item, Some(why)));
                            }
                        } },
                        h2 { {described(item)} }
                        label { {Words::ReasonLabel.get(l)}
                            textarea { value: "{reason}", maxlength: 16000, required: true, rows: 4,
                                oninput: move |e| reason.set(e.value()) } }
                        div { class: "actions",
                            button { r#type: "button", class: "secondary", onclick: move |_| refusing.set(None), {Text::CommonCancel.get(l)} }
                            button { r#type: "submit", class: "danger", disabled: reason().trim().is_empty(), {Words::Refuse.get(l)} }
                        }
                    }
                }
            }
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
            form { class: "search-bar",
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
                // A date picker writes `YYYY-MM-DD`, the reading `Period::parse` makes.
                label { class: "narrow", {Words::DossierFrom.get(l)}
                    input { r#type: "date", value: "{from}", oninput: move |e| from.set(e.value()) } }
                label { class: "narrow", {Words::DossierTo.get(l)}
                    input { r#type: "date", value: "{to}", oninput: move |e| to.set(e.value()) } }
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
