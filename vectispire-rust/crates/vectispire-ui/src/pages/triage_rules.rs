//! The standing triage rules (decision 0050): a list with a state filter, a rule's page, and the proposal form.
//! Every account reads the rules whose scope it sees, as the server lists them.
//!
//! **The gestures are offered only to whom the server grants them** — approve to an approver who did not
//! propose, refuse to an approver or to the proposer (worded "withdraw"), retire and revoke to an account that
//! may triage — and the server stays the authority: its refusal is shown as it is. Retiring and revoking are
//! asked once more with what each costs, since the two differ on exactly what a reader would assume: revoking
//! sends the rule's issues back to review, retiring leaves them decided.

use super::admin::Confirm;
use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::words::{day, finding_type, justification, minute, triage_status};
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, RuleGesture};
use crate::app::{Route, use_lang};
use crate::i18n::triage_rules::Words;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::exports::disposition::VexJustification;
use vectispire_contracts::triage_rules::{
    ProposeTriageRuleRequest, TriageRuleMatches, TriageRuleState, TriageRuleView,
};
use vectispire_kernel::instant::Instant;

/// A rule's state in the reader's words; one this interface does not know, as sent.
#[must_use]
pub fn rule_state(lang: Lang, state: &str) -> String {
    let word = match TriageRuleState::from_wire(state) {
        Some(TriageRuleState::PendingApproval) => Words::StatePending,
        Some(TriageRuleState::Active) => Words::StateActive,
        Some(TriageRuleState::Retired) => Words::StateRetired,
        Some(TriageRuleState::Revoked) => Words::StateRevoked,
        Some(TriageRuleState::Lapsed) => Words::StateLapsed,
        Some(TriageRuleState::Refused) => Words::StateRefused,
        None => return state.to_owned(),
    };
    word.get(lang).to_owned()
}

/// The repositories and the projects a rule may be scoped to, by name: a rule carries only their number.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ScopeNames {
    pub repositories: Vec<(i64, String)>,
    pub projects: Vec<(i64, String)>,
}

impl ScopeNames {
    fn name(list: &[(i64, String)], id: i64) -> String {
        list.iter()
            .find(|(known, _)| *known == id)
            .map_or_else(|| format!("#{id}"), |(_, name)| name.clone())
    }
}

/// The scope in a line, on a rule's own page: "Repository #3".
fn scope_line(lang: Lang, rule: &TriageRuleView) -> String {
    match (rule.repository_id, rule.project_id) {
        (Some(id), _) => fill(
            Words::ScopeRepository.get(lang),
            &[("name", &format!("#{id}"))],
        ),
        (None, Some(id)) => fill(
            Words::ScopeProject.get(lang),
            &[("name", &format!("#{id}"))],
        ),
        (None, None) => "—".to_owned(),
    }
}

/// The rule's scope: its name, and whether it is a repository or a project. A number the reader cannot name —
/// a list that failed, or a target they do not see — stays a number.
fn scope_cell(lang: Lang, rule: &TriageRuleView, names: &ScopeNames) -> (String, &'static str) {
    match (rule.repository_id, rule.project_id) {
        (Some(id), _) => (
            ScopeNames::name(&names.repositories, id),
            Words::ScopeKindRepository.get(lang),
        ),
        (None, Some(id)) => (
            ScopeNames::name(&names.projects, id),
            Words::ScopeKindProject.get(lang),
        ),
        (None, None) => ("—".to_owned(), ""),
    }
}

fn decision_line(lang: Lang, rule: &TriageRuleView) -> String {
    let mut line = triage_status(lang, &rule.status);
    if let Some(reason) = rule
        .justification
        .as_deref()
        .and_then(VexJustification::from_wire)
    {
        line.push_str(&format!(" ({})", justification(lang, reason)));
    }
    line
}

/// Where a rule's state puts it: in force, waiting for its second person, or over in one of four ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Band {
    Active,
    Pending,
    Ended,
    All,
}

impl Band {
    fn holds(self, state: &str) -> bool {
        let state = TriageRuleState::from_wire(state);
        match self {
            Self::All => true,
            Self::Active => state == Some(TriageRuleState::Active),
            Self::Pending => state == Some(TriageRuleState::PendingApproval),
            Self::Ended => matches!(
                state,
                Some(
                    TriageRuleState::Retired
                        | TriageRuleState::Revoked
                        | TriageRuleState::Lapsed
                        | TriageRuleState::Refused
                )
            ),
        }
    }
}

/// The rules — a pure component: a tab a state, then one line a rule. `me` names the reader's own proposals.
/// The first tab is the rules in force, unless there are none: then every rule, so that a page never opens empty
/// on rules that exist.
#[component]
pub fn RuleTable(
    lang: Lang,
    rules: Vec<TriageRuleView>,
    #[props(default)] names: ScopeNames,
    #[props(default)] me: String,
    /// Now, for "2 d ago" and "in 30 d"; the tests give a fixed one.
    #[props(default)]
    now: Option<Instant>,
) -> Element {
    let l = lang;
    let now = now.or_else(crate::page::now);
    let first = if rules.iter().any(|r| Band::Active.holds(&r.state)) {
        Band::Active
    } else {
        Band::All
    };
    let mut band = use_signal(|| first);
    let table = use_table();
    let shown: Vec<TriageRuleView> = rules
        .iter()
        .filter(|r| band().holds(&r.state))
        .cloned()
        .collect();
    let total = shown.len();
    // State and decision sort by the words shown, not the wire values the reader never sees.
    let arranged = table.arrange(&shown, |rule, column| match column {
        "state" => SortKey::text(&rule_state(l, &rule.state)),
        "match" => SortKey::text(rule.identifier.as_deref().unwrap_or_default()),
        "scope" => SortKey::text(&scope_cell(l, rule, &names).0),
        "decision" => SortKey::text(&decision_line(l, rule)),
        "review" => SortKey::instant(Some(rule.expires_at)),
        "proposer" => SortKey::text(&rule.proposed_by),
        _ => SortKey::number(Some(rule.id)),
    });
    let tabs = [
        (Band::Active, Words::TabActive),
        (Band::Pending, Words::TabPending),
        (Band::Ended, Words::TabEnded),
        (Band::All, Words::TabAll),
    ];
    rsx! {
        if rules.is_empty() { p { class: "muted", {Words::Empty.get(l)} } } else {
            div { class: "views", role: "group", aria_label: Words::Title.get(l),
                for (which, word) in tabs {
                    button { key: "{word:?}", r#type: "button", aria_pressed: if band() == which { "true" } else { "false" },
                        onclick: move |_| band.set(which),
                        {word.get(l)} " " span { class: "count", {rules.iter().filter(|r| which.holds(&r.state)).count().to_string()} } }
                }
            }
            if shown.is_empty() { p { class: "muted", {Words::EmptyTab.get(l)} } } else {
            div { class: "table-scroll",
            table { class: "rules",
                thead { tr {
                    SortHeader { table, column: "rule", label: Words::ColNumber.get(l), class: "number" }
                    SortHeader { table, column: "state", label: Words::ColState.get(l), class: "state" }
                    SortHeader { table, column: "match", label: Words::ColMatch.get(l), class: "grow" }
                    SortHeader { table, column: "scope", label: Words::ColScope.get(l), class: "scope" }
                    SortHeader { table, column: "decision", label: Words::ColDecision.get(l), class: "decision" }
                    SortHeader { table, column: "review", label: Words::ColReview.get(l), class: "review" }
                    SortHeader { table, column: "proposer", label: Words::ColProposedBy.get(l), class: "proposer" }
                } }
                tbody {
                    for rule in arranged.iter() {
                        {
                            let (scope, scope_kind) = scope_cell(l, rule, &names);
                            let over = Band::Ended.holds(&rule.state);
                            let reason = rule.justification.as_deref().and_then(VexJustification::from_wire);
                            let mine = !me.is_empty() && rule.proposed_by.trim().eq_ignore_ascii_case(me.trim());
                            rsx! {
                                tr { key: "{rule.id}", class: if over { "over" } else { "" },
                                    td { class: "number",
                                        super::RouteLink { to: Route::TriageRuleDetail { id: rule.id }, "#{rule.id}" }
                                        span { class: "visually-hidden", {fill(Words::RuleNumber.get(l), &[("id", &rule.id.to_string())])} } }
                                    td { class: "state", span { class: "tag rule-{rule.state}", {rule_state(l, &rule.state)} } }
                                    td { class: "what",
                                        div { class: "cell-line",
                                            if rule.tool.is_some() { {super::issues::tool_badge(rule.tool.as_deref())} " " }
                                            match &rule.identifier {
                                                Some(identifier) => rsx! { code { "{identifier}" } },
                                                None => rsx! { em { {Words::AnyIdentifier.get(l)} } },
                                            } }
                                        small { class: "muted", {finding_type(l, &rule.finding_type)} " \u{b7} " code { "{rule.path_glob}" } } }
                                    td { class: "scope", "{scope}" small { class: "muted", "{scope_kind}" } }
                                    td { class: "decision",
                                        span { class: "tag triage-{rule.status}", {triage_status(l, &rule.status)} }
                                        if let Some(reason) = reason { small { class: "muted", {justification(l, reason)} } } }
                                    td { class: "review", {super::approvals::until(l, Some(rule.expires_at), if over { None } else { now })} }
                                    td { class: "proposer",
                                        {if mine { super::approvals::you(l).to_owned() } else { rule.proposed_by.clone() }}
                                        small { class: "muted", {super::approvals::ago(l, Some(rule.proposed_at), now)} } }
                                }
                            }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
            }
        }
    }
}

/// The gestures a reader may make on `rule`, as the server would grant them.
#[must_use]
pub fn gestures(
    rule: &TriageRuleView,
    reader: &str,
    can_triage: bool,
    can_approve: bool,
) -> Vec<RuleGesture> {
    let proposer = rule.proposed_by == reader;
    match rule.known_state() {
        Some(TriageRuleState::PendingApproval) => {
            let mut offered = Vec::new();
            if can_approve && !proposer {
                offered.push(RuleGesture::Approve);
            }
            if can_triage && (can_approve || proposer) {
                offered.push(RuleGesture::Refuse);
            }
            offered
        }
        Some(TriageRuleState::Active) if can_triage => {
            vec![RuleGesture::Retire, RuleGesture::Revoke]
        }
        Some(TriageRuleState::Retired) if can_triage => vec![RuleGesture::Revoke],
        _ => Vec::new(),
    }
}

fn gesture_word(gesture: RuleGesture, proposer: bool) -> Words {
    match gesture {
        RuleGesture::Approve => Words::Approve,
        RuleGesture::Refuse if proposer => Words::Withdraw,
        RuleGesture::Refuse => Words::Refuse,
        RuleGesture::Retire => Words::Retire,
        RuleGesture::Revoke => Words::Revoke,
    }
}

/// A rule's page — a pure component: its terms, who decided it, what it would match, and the gestures offered.
#[component]
pub fn RuleSheet(
    lang: Lang,
    rule: TriageRuleView,
    matches: Option<TriageRuleMatches>,
    gestures: Vec<RuleGesture>,
    proposer: bool,
    on_gesture: EventHandler<RuleGesture>,
    /// The scopes' names, where they could be read: a number otherwise.
    #[props(default)]
    names: Option<ScopeNames>,
) -> Element {
    let l = lang;
    let ended = rule.ended_at.map(|at| {
        let by = rule
            .ended_by
            .clone()
            .unwrap_or_else(|| Words::EndedByNobody.get(l).to_owned());
        format!("{by} \u{b7} {}", minute(at))
    });
    let (scope_name, scope_kind) = match &names {
        Some(names) => scope_cell(l, &rule, names),
        None => (scope_line(l, &rule), ""),
    };
    rsx! {
        div { class: "page-head with-action rule-head",
            div {
                h1 { {fill(Words::RuleNumber.get(l), &[("id", &rule.id.to_string())])} " "
                    span { class: "tag rule-{rule.state}", {rule_state(l, &rule.state)} } }
                p { class: "subtitle", {decision_line(l, &rule)} " \u{b7} " "{scope_name}" " \u{b7} " {Words::FieldReview.get(l)} " " {day(rule.expires_at)} }
            }
            if !gestures.is_empty() {
                div { class: "head-actions",
                    for gesture in gestures.iter().copied() {
                        button { key: "{gesture.verb()}", r#type: "button",
                            class: if matches!(gesture, RuleGesture::Revoke) { "danger" } else { "" },
                            onclick: move |_| on_gesture.call(gesture),
                            {gesture_word(gesture, proposer).get(l)} }
                    }
                }
            }
        }
        if gestures.contains(&RuleGesture::Approve) { p { class: "hint", {Words::ApproveHelp.get(l)} } }
        div { class: "issue-grid rule-grid",
            div { class: "issue-main",
                section { class: "card",
                    h2 { {Words::MatchTitle.get(l)} }
                    dl { class: "facts",
                        dt { {Words::FieldType.get(l)} } dd { {finding_type(l, &rule.finding_type)} }
                        dt { {Words::FieldIdentifier.get(l)} }
                        dd { match &rule.identifier {
                            Some(identifier) => rsx! { code { "{identifier}" } },
                            None => rsx! { span { class: "muted", {Words::AnyIdentifier.get(l)} } },
                        } }
                        dt { {Words::FieldPath.get(l)} } dd { code { "{rule.path_glob}" } }
                        if let Some(tool) = &rule.tool { dt { {Words::FieldTool.get(l)} } dd { code { "{tool}" } } }
                        dt { {Words::FieldScope.get(l)} }
                        dd { if !scope_kind.is_empty() { span { class: "tag", "{scope_kind}" } " " } "{scope_name}" }
                    }
                }
                section { class: "card",
                    h2 { {Words::DecisionTitle.get(l)} }
                    dl { class: "facts",
                        dt { {Words::FieldStatus.get(l)} } dd { {decision_line(l, &rule)} }
                        dt { {Words::FieldComment.get(l)} } dd { blockquote { "{rule.comment}" } }
                        dt { {Words::FieldReview.get(l)} } dd { {day(rule.expires_at)} }
                    }
                }
                if let Some(found) = matches {
                    section { class: "card",
                        h2 { {Words::MatchesTitle.get(l)} }
                        p { class: "hint", {Words::MatchesHelp.get(l)} }
                        RuleMatches { lang: l, matches: found }
                    }
                }
            }
            aside { class: "issue-side",
                section { class: "card",
                    h2 { {Words::LifeTitle.get(l)} }
                    ol { class: "history",
                        li {
                            strong { {Words::Proposed.get(l)} }
                            p { class: "muted", "{rule.proposed_by} \u{b7} " {minute(rule.proposed_at)} } }
                        li {
                            strong { {Words::Approved.get(l)} }
                            p { class: "muted",
                                {match (&rule.approved_by, rule.approved_at) {
                                    (Some(by), Some(at)) => format!("{by} \u{b7} {}", minute(at)),
                                    _ => Words::NotApproved.get(l).to_owned(),
                                }} } }
                        if let Some(ended) = ended {
                            li {
                                strong { {Words::Ended.get(l)} }
                                p { class: "muted", "{ended}" }
                                if let Some(reason) = &rule.ended_reason { blockquote { "{reason}" } } }
                        }
                    }
                }
            }
        }
    }
}

/// The existing open issues under review that match a standing rule — a pure component.
#[component]
pub fn RuleMatches(lang: Lang, matches: TriageRuleMatches) -> Element {
    let l = lang;
    rsx! {
        if matches.issues.is_empty() {
            p { class: "muted", {Words::MatchesNone.get(l)} }
        } else {
            p { {fill(if matches.truncated { Words::MatchesTruncated.get(l) } else { Words::MatchesCount.get(l) },
                &[("count", &matches.issues.len().to_string())])} }
            table {
                thead { tr { th { {Words::ColIssue.get(l)} } th { {Words::FieldPath.get(l)} } } }
                tbody {
                    for issue in matches.issues.iter() {
                        tr { key: "{issue.id}",
                            td { super::RouteLink { to: Route::IssueDetail { id: issue.id }, {issue.identifier.clone().unwrap_or_else(|| format!("#{}", issue.id))} } }
                            td { {issue.file_path.clone().or_else(|| issue.package_name.clone()).unwrap_or_default()} }
                        }
                    }
                }
            }
        }
    }
}

/// The proposal as typed — read into a request, or the reason it cannot be one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleDraft {
    pub kind: String,
    pub identifier: String,
    pub path: String,
    pub tool: String,
    pub status: String,
    pub justification: String,
    pub comment: String,
    /// `YYYY-MM-DD`: the rule's review is at the end of that day, UTC.
    pub review: String,
    /// The scope: `repository` or `project`, and its id as typed.
    pub scope_kind: String,
    pub scope_id: String,
}

impl RuleDraft {
    #[must_use]
    pub fn fresh() -> Self {
        Self {
            kind: "vulnerability".to_owned(),
            path: "**".to_owned(),
            status: "not_affected".to_owned(),
            scope_kind: "repository".to_owned(),
            ..Self::default()
        }
    }

    /// The request, or the sentence that says what is unreadable. Only what is certain is checked here — the
    /// date's form and the scope's number —: the server stays the authority on what a rule may say.
    pub fn request(&self, lang: Lang) -> Result<ProposeTriageRuleRequest, String> {
        let some = |text: &str| Some(text.trim().to_owned()).filter(|t| !t.is_empty());
        let expires_at = review_day(&self.review)
            .ok_or_else(|| Words::FormReviewUnreadable.get(lang).to_owned())?;
        let scope: Option<i64> = self.scope_id.trim().parse().ok();
        let (repository_id, project_id) = if self.scope_kind == "project" {
            (None, scope)
        } else {
            (scope, None)
        };
        Ok(ProposeTriageRuleRequest {
            kind: some(&self.kind),
            identifier: some(&self.identifier),
            path: some(&self.path),
            tool: some(&self.tool),
            status: some(&self.status),
            justification: if self.status == "not_affected" {
                some(&self.justification)
            } else {
                None
            },
            comment: some(&self.comment),
            expires_at: Some(expires_at),
            repository_id,
            project_id,
        })
    }
}

/// `YYYY-MM-DD` as the end of that day, UTC.
fn review_day(text: &str) -> Option<Instant> {
    let mut parts = text.trim().split('-');
    let (y, m, d) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    Instant::utc(
        y.parse().ok()?,
        m.parse().ok()?,
        d.parse().ok()?,
        23,
        59,
        59,
    )
}

const TYPES: [&str; 9] = [
    "vulnerability",
    "secret",
    "iac",
    "license",
    "sast",
    "quality",
    "eol",
    "plugin",
    "imported",
];

const JUSTIFICATIONS: [&str; 5] = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
];

/// The proposal form — a component of its own state, handing the request up.
#[component]
pub fn ProposeRuleForm(
    lang: Lang,
    error: Option<String>,
    on_submit: EventHandler<ProposeTriageRuleRequest>,
    #[props(default)] names: ScopeNames,
    #[props(default)] on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut draft = use_signal(RuleDraft::fresh);
    let mut unreadable = use_signal(|| None::<String>);
    let d = draft();
    let secret = d.kind == "secret";
    let tool_named = d.kind == "plugin" || d.kind == "imported";
    rsx! {
        form { class: "rule-form", onsubmit: move |event| {
                event.prevent_default();
                match draft().request(l) {
                    Ok(request) => { unreadable.set(None); on_submit.call(request); }
                    Err(sentence) => unreadable.set(Some(sentence)),
                }
            },
            h2 { class: "wide", {Words::FormTitle.get(l)} }
            p { class: "hint wide", {Words::FormSubtitle.get(l)} }
            label { {Words::FieldType.get(l)}
                select { value: "{d.kind}", onchange: move |e| draft.write().kind = e.value(),
                    for kind in TYPES { option { key: "{kind}", value: kind, selected: d.kind == kind, {finding_type(l, kind)} } }
                }
            }
            label { {Words::FieldIdentifier.get(l)}
                input { value: "{d.identifier}", maxlength: 255, oninput: move |e| draft.write().identifier = e.value() }
                small { class: "hint", {Words::FormIdentifierHelp.get(l)} }
            }
            label { {Words::FieldPath.get(l)}
                input { value: "{d.path}", maxlength: 500, placeholder: "src/test/**", oninput: move |e| draft.write().path = e.value() }
                small { class: "hint", {Words::FormPathHelp.get(l)} }
            }
            if tool_named {
                label { {Words::FieldTool.get(l)}
                    input { value: "{d.tool}", maxlength: 200, oninput: move |e| draft.write().tool = e.value() }
                    small { class: "hint", {Words::FormToolHelp.get(l)} }
                }
            }
            if names.repositories.is_empty() && names.projects.is_empty() {
                // The lists could not be read: the number, typed, as before.
                fieldset {
                    legend { {Words::FieldScope.get(l)} }
                    select { value: "{d.scope_kind}", onchange: move |e| draft.write().scope_kind = e.value(),
                        option { value: "repository", selected: d.scope_kind == "repository", {Words::FormScopeRepository.get(l)} }
                        option { value: "project", selected: d.scope_kind == "project", {Words::FormScopeProject.get(l)} }
                    }
                    input { r#type: "number", min: 1, value: "{d.scope_id}", oninput: move |e| draft.write().scope_id = e.value() }
                }
            } else {
                label { {Words::FieldScope.get(l)}
                    select { required: true,
                        onchange: move |e| {
                            let value = e.value();
                            let (kind, id) = value.split_once(':').unwrap_or(("repository", ""));
                            let mut draft = draft.write();
                            draft.scope_kind = kind.to_owned();
                            draft.scope_id = id.to_owned();
                        },
                        option { value: "", selected: d.scope_id.is_empty(), "—" }
                        optgroup { label: Words::FormScopeRepository.get(l),
                            for (id, name) in names.repositories.clone() {
                                option { key: "r{id}", value: "repository:{id}",
                                    selected: d.scope_kind == "repository" && d.scope_id == id.to_string(), "{name}" } } }
                        optgroup { label: Words::FormScopeProject.get(l),
                            for (id, name) in names.projects.clone() {
                                option { key: "p{id}", value: "project:{id}",
                                    selected: d.scope_kind == "project" && d.scope_id == id.to_string(), "{name}" } } }
                    }
                }
            }
            label { {Words::FieldStatus.get(l)}
                select { value: "{d.status}", onchange: move |e| draft.write().status = e.value(),
                    for status in ["not_affected", "will_not_fix"] {
                        option { key: "{status}", value: status, selected: d.status == status, {triage_status(l, status)} }
                    }
                }
            }
            if d.status == "not_affected" {
                label { {Words::FieldJustification.get(l)}
                    select { value: "{d.justification}", onchange: move |e| draft.write().justification = e.value(),
                        option { value: "", "—" }
                        for reason in JUSTIFICATIONS {
                            option { key: "{reason}", value: reason, selected: d.justification == reason,
                                {VexJustification::from_wire(reason).map_or(reason, |j| justification(l, j))} }
                        }
                    }
                }
            }
            label { class: "wide", {Words::FieldComment.get(l)}
                textarea { rows: 3, maxlength: 16000, value: "{d.comment}", oninput: move |e| draft.write().comment = e.value() }
            }
            label { {Words::FieldReview.get(l)}
                input { value: "{d.review}", placeholder: "2027-03-01", oninput: move |e| draft.write().review = e.value() }
                small { class: "hint", {Words::FormReviewHelp.get(l)} }
            }
            if secret { p { class: "warning wide", {Words::FormSecretNote.get(l)} } }
            if let Some(sentence) = unreadable().or(error) { p { class: "error wide", role: "alert", "{sentence}" } }
            div { class: "actions wide",
                button { r#type: "button", class: "secondary", onclick: move |_| on_cancel.call(()), {Text::CommonCancel.get(l)} }
                button { r#type: "submit", {Words::FormSubmit.get(l)} } }
        }
    }
}

/// `/triage-rules`: the list, filtered by state, and the proposal for whoever may triage.
#[component]
pub fn TriageRules() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let can_triage = session().is_some_and(|s| s.can_triage());
    let me = session()
        .map(|s| s.user.username.clone())
        .unwrap_or_default();
    let mut proposing = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    // Every rule: the tabs filter here, so that each can count its own.
    let mut rules = use_api(move |api, token| async move { api.triage_rules(&token, None).await });
    // The names of the scopes: a list that fails leaves the numbers, never the page.
    let repositories = use_api(|api, token| async move { api.repositories(&token).await });
    // The tree, which every reader reads as far as they see it — the list of projects is the administrators'.
    let projects = use_api(|api, token| async move { api.solution_tree(&token).await });
    let names = ScopeNames {
        repositories: repositories
            .loaded()
            .map(|found| found.into_iter().map(|r| (r.id, r.display_name)).collect())
            .unwrap_or_default(),
        projects: projects
            .loaded()
            .map(|tree| {
                tree.solutions
                    .into_iter()
                    .flat_map(|solution| {
                        solution
                            .projects
                            .into_iter()
                            .map(move |p| (p.id, format!("{} \u{203a} {}", solution.name, p.name)))
                    })
                    .collect()
            })
            .unwrap_or_default(),
    };
    let navigator = use_navigator();
    let submit = move |request: ProposeTriageRuleRequest| {
        let api = api.clone();
        spawn(async move {
            match api.propose_triage_rule(&token(), &request).await {
                Ok(saved) => {
                    error.set(None);
                    proposing.set(false);
                    rules.restart();
                    navigator.push(Route::TriageRuleDetail { id: saved.id });
                }
                Err(failure) => error.set(Some(failure_text(l, &failure))),
            }
        });
    };
    let close = move |()| {
        proposing.set(false);
        error.set(None);
    };
    rsx! {
        section {
            div { class: "page-head with-action",
                div {
                    h1 { {Words::Title.get(l)} }
                    p { class: "subtitle", {Words::Subtitle.get(l)} }
                }
                if can_triage {
                    button { r#type: "button", onclick: move |_| proposing.set(true), {Words::Proposal.get(l)} }
                }
            }
            if proposing() {
                super::Dialog { label: Words::FormTitle.get(l).to_owned(), class: "form-dialog", on_cancel: close,
                    ProposeRuleForm { lang: l, error: error(), on_submit: submit, names: names.clone(), on_cancel: close }
                }
            }
            {Loaded::of(l, rules).show(|found| rsx! { RuleTable { lang: l, rules: found.clone(), names: names.clone(), me: me.clone() } })}
        }
    }
}

/// `/triage-rules/:id`: one rule, what it would match, and the gestures the reader may make.
#[component]
pub fn TriageRuleDetail(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let reader = session()
        .map(|s| s.user.username.clone())
        .unwrap_or_default();
    let can_triage = session().is_some_and(|s| s.can_triage());
    let can_approve = session().is_some_and(|s| s.can_approve_triage());
    let mut notice = use_signal(|| None::<String>);
    let mut asking = use_signal(|| None::<RuleGesture>);
    let mut reason = use_signal(String::new);
    let mut rule = use_api(move |api, token| async move { api.triage_rule(&token, id).await });
    let mut matches =
        use_api(move |api, token| async move { api.triage_rule_matches(&token, id).await });
    // The scopes' names, as the list shows them: a list that fails leaves the number.
    let repositories = use_api(|api, token| async move { api.repositories(&token).await });
    let projects = use_api(|api, token| async move { api.solution_tree(&token).await });
    let names = ScopeNames {
        repositories: repositories
            .loaded()
            .map(|found| found.into_iter().map(|r| (r.id, r.display_name)).collect())
            .unwrap_or_default(),
        projects: projects
            .loaded()
            .map(|tree| {
                tree.solutions
                    .into_iter()
                    .flat_map(|solution| {
                        solution
                            .projects
                            .into_iter()
                            .map(move |p| (p.id, format!("{} \u{203a} {}", solution.name, p.name)))
                    })
                    .collect()
            })
            .unwrap_or_default(),
    };
    let make = move |gesture: RuleGesture| {
        let api = api.clone();
        let why = Some(reason()).filter(|r| !r.trim().is_empty());
        spawn(async move {
            match api.triage_rule_gesture(&token(), id, gesture, why).await {
                Ok(_) => {
                    notice.set(Some(Words::Done.get(l).to_owned()));
                    asking.set(None);
                    rule.restart();
                    matches.restart();
                }
                Err(failure) => notice.set(Some(failure_text(l, &failure))),
            }
        });
    };
    let ask = {
        let make = make.clone();
        move |gesture: RuleGesture| {
            if gesture == RuleGesture::Approve {
                make(gesture);
            } else {
                asking.set(Some(gesture));
            }
        }
    };
    rsx! {
        section { class: "rule-detail",
            p { class: "back", Link { to: Route::TriageRules {}, {Words::Back.get(l)} } }
            if let Some(message) = notice() { p { role: "status", "{message}" } }
            if let Some(gesture) = asking() {
                Confirm { lang: l,
                    question: gesture_word(gesture, false).get(l).to_owned(),
                    consequence: match gesture {
                        RuleGesture::Revoke => Words::RevokeConsequence,
                        RuleGesture::Retire => Words::RetireConsequence,
                        _ => Words::RefuseConsequence,
                    }.get(l).to_owned(),
                    action: gesture_word(gesture, false).get(l).to_owned(),
                    on_confirm: { let make = make.clone(); move |()| make(gesture) },
                    on_cancel: move |()| asking.set(None) }
                label { {Words::Reason.get(l)} input { value: "{reason}", maxlength: 2000, oninput: move |e| reason.set(e.value()) } }
            }
            {Loaded::of(l, rule).lead(Words::DetailLoadFailed.get(l)).show(|found| {
                let offered = gestures(found, &reader, can_triage, can_approve);
                let proposer = found.proposed_by == reader;
                // The matches inside the sheet's card once read; a failure to read them said on its own.
                let found_matches = matches.loaded();
                rsx! {
                    RuleSheet { lang: l, rule: found.clone(), matches: found_matches,
                        gestures: offered, proposer, on_gesture: ask.clone(), names: Some(names.clone()) }
                    if matches.loaded().is_none() {
                        section { class: "card",
                            h2 { {Words::MatchesTitle.get(l)} }
                            {Loaded::of(l, matches).lead(Words::MatchesLoadFailed.get(l)).show(|_| rsx! {})}
                        }
                    }
                }
            })}
        }
    }
}
