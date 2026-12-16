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
use super::{Loaded, use_api};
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

/// What the rule matches, in one line: type, identifier (or any), path, and the tool key when it names one.
fn match_line(lang: Lang, rule: &TriageRuleView) -> String {
    let identifier = rule
        .identifier
        .clone()
        .unwrap_or_else(|| Words::AnyIdentifier.get(lang).to_owned());
    let mut line = format!(
        "{} · {identifier} · {}",
        finding_type(lang, &rule.finding_type),
        rule.path_glob
    );
    if let Some(tool) = &rule.tool {
        line.push_str(&format!(" · {tool}"));
    }
    line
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

/// The rules — a pure component.
#[component]
pub fn RuleTable(lang: Lang, rules: Vec<TriageRuleView>) -> Element {
    let l = lang;
    let table = use_table();
    let total = rules.len();
    // State and decision sort by the words shown, not the wire values the reader never sees.
    let rules = table.arrange(&rules, |rule, column| match column {
        "state" => SortKey::text(&rule_state(l, &rule.state)),
        "decision" => SortKey::text(&decision_line(l, rule)),
        "review" => SortKey::instant(Some(rule.expires_at)),
        "proposer" => SortKey::text(&rule.proposed_by),
        _ => SortKey::number(Some(rule.id)),
    });
    rsx! {
        if rules.is_empty() { p { class: "muted", {Words::Empty.get(l)} } } else {
            table {
                thead { tr {
                    SortHeader { table, column: "rule", label: Words::ColRule.get(l) }
                    SortHeader { table, column: "state", label: Words::ColState.get(l) }
                    th { {Words::ColMatch.get(l)} }
                    th { {Words::ColScope.get(l)} }
                    SortHeader { table, column: "decision", label: Words::ColDecision.get(l) }
                    SortHeader { table, column: "review", label: Words::ColReview.get(l) }
                    SortHeader { table, column: "proposer", label: Words::ColProposedBy.get(l) }
                } }
                tbody {
                    for rule in rules.iter() {
                        tr { key: "{rule.id}",
                            td { super::RouteLink { to: Route::TriageRuleDetail { id: rule.id }, {fill(Words::RuleNumber.get(l), &[("id", &rule.id.to_string())])} } }
                            td { {rule_state(l, &rule.state)} }
                            td { {match_line(l, rule)} }
                            td { {scope_line(l, rule)} }
                            td { {decision_line(l, rule)} }
                            td { {day(rule.expires_at)} }
                            td { "{rule.proposed_by}" }
                        }
                    }
                }
            }
            TablePager { lang: l, table, total }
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
) -> Element {
    let l = lang;
    let approval = match (&rule.approved_by, rule.approved_at) {
        (Some(by), Some(at)) => format!("{by} · {}", minute(at)),
        _ => Words::NotApproved.get(l).to_owned(),
    };
    let ended = rule.ended_at.map(|at| {
        let by = rule
            .ended_by
            .clone()
            .unwrap_or_else(|| Words::EndedByNobody.get(l).to_owned());
        format!("{by} · {}", minute(at))
    });
    rsx! {
        h1 { {fill(Words::RuleNumber.get(l), &[("id", &rule.id.to_string())])} " · " {rule_state(l, &rule.state)} }
        h2 { {Words::MatchTitle.get(l)} }
        dl { class: "facts",
            dt { {Words::FieldType.get(l)} } dd { {finding_type(l, &rule.finding_type)} }
            dt { {Words::FieldIdentifier.get(l)} } dd { {rule.identifier.clone().unwrap_or_else(|| Words::AnyIdentifier.get(l).to_owned())} }
            dt { {Words::FieldPath.get(l)} } dd { code { "{rule.path_glob}" } }
            if let Some(tool) = &rule.tool { dt { {Words::FieldTool.get(l)} } dd { code { "{tool}" } } }
            dt { {Words::FieldScope.get(l)} } dd { {scope_line(l, &rule)} }
        }
        h2 { {Words::DecisionTitle.get(l)} }
        dl { class: "facts",
            dt { {Words::FieldStatus.get(l)} } dd { {decision_line(l, &rule)} }
            dt { {Words::FieldComment.get(l)} } dd { blockquote { "{rule.comment}" } }
            dt { {Words::FieldReview.get(l)} } dd { {day(rule.expires_at)} }
        }
        h2 { {Words::LifeTitle.get(l)} }
        dl { class: "facts",
            dt { {Words::Proposed.get(l)} } dd { "{rule.proposed_by} · " {minute(rule.proposed_at)} }
            dt { {Words::Approved.get(l)} } dd { "{approval}" }
            if let Some(ended) = ended {
                dt { {Words::Ended.get(l)} }
                dd { "{ended}" if let Some(reason) = &rule.ended_reason { blockquote { "{reason}" } } }
            }
        }
        if !gestures.is_empty() {
            div { class: "actions",
                for gesture in gestures.iter().copied() {
                    button { key: "{gesture.verb()}", r#type: "button",
                        class: if matches!(gesture, RuleGesture::Revoke) { "danger" } else { "" },
                        onclick: move |_| on_gesture.call(gesture),
                        {gesture_word(gesture, proposer).get(l)} }
                }
            }
            if gestures.contains(&RuleGesture::Approve) { p { class: "hint", {Words::ApproveHelp.get(l)} } }
        }
        if let Some(found) = matches {
            h2 { {Words::MatchesTitle.get(l)} }
            p { class: "hint", {Words::MatchesHelp.get(l)} }
            RuleMatches { lang: l, matches: found }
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
) -> Element {
    let l = lang;
    let mut draft = use_signal(RuleDraft::fresh);
    let mut unreadable = use_signal(|| None::<String>);
    let d = draft();
    let secret = d.kind == "secret";
    let tool_named = d.kind == "plugin" || d.kind == "imported";
    rsx! {
        form { onsubmit: move |event| {
                event.prevent_default();
                match draft().request(l) {
                    Ok(request) => { unreadable.set(None); on_submit.call(request); }
                    Err(sentence) => unreadable.set(Some(sentence)),
                }
            },
            h2 { {Words::FormTitle.get(l)} }
            p { class: "hint", {Words::FormSubtitle.get(l)} }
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
            fieldset {
                legend { {Words::FieldScope.get(l)} }
                select { value: "{d.scope_kind}", onchange: move |e| draft.write().scope_kind = e.value(),
                    option { value: "repository", selected: d.scope_kind == "repository", {Words::FormScopeRepository.get(l)} }
                    option { value: "project", selected: d.scope_kind == "project", {Words::FormScopeProject.get(l)} }
                }
                input { r#type: "number", min: 1, value: "{d.scope_id}", oninput: move |e| draft.write().scope_id = e.value() }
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
            label { {Words::FieldComment.get(l)}
                textarea { rows: 3, maxlength: 16000, value: "{d.comment}", oninput: move |e| draft.write().comment = e.value() }
            }
            label { {Words::FieldReview.get(l)}
                input { value: "{d.review}", placeholder: "2027-03-01", oninput: move |e| draft.write().review = e.value() }
                small { class: "hint", {Words::FormReviewHelp.get(l)} }
            }
            if secret { p { class: "warning", {Words::FormSecretNote.get(l)} } }
            if let Some(sentence) = unreadable().or(error) { p { class: "error", role: "alert", "{sentence}" } }
            button { r#type: "submit", {Words::FormSubmit.get(l)} }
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
    let mut state = use_signal(String::new);
    let mut proposing = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut rules = use_api(move |api, token| async move {
        let wanted = state();
        api.triage_rules(&token, Some(wanted.as_str()).filter(|s| !s.is_empty()))
            .await
    });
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
    let states = [
        "pending_approval",
        "active",
        "retired",
        "revoked",
        "lapsed",
        "refused",
    ];
    rsx! {
        section {
            h1 { {Words::Title.get(l)} }
            p { class: "subtitle", {Words::Subtitle.get(l)} }
            div { class: "row",
                label { {Words::FilterState.get(l)}
                    select { value: "{state}", onchange: move |e| { state.set(e.value()); rules.restart(); },
                        option { value: "", {Words::AllStates.get(l)} }
                        for s in states { option { key: "{s}", value: s, {rule_state(l, s)} } }
                    }
                }
                if can_triage && !proposing() {
                    button { r#type: "button", onclick: move |_| proposing.set(true), {Words::Proposal.get(l)} }
                }
            }
            if proposing() {
                ProposeRuleForm { lang: l, error: error(), on_submit: submit }
                button { r#type: "button", onclick: move |_| { proposing.set(false); error.set(None); }, {Text::CommonCancel.get(l)} }
            }
            {Loaded::of(l, rules).show(|found| rsx! { RuleTable { lang: l, rules: found.clone() } })}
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
        section {
            Link { to: Route::TriageRules {}, {Words::Back.get(l)} }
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
                rsx! {
                    RuleSheet { lang: l, rule: found.clone(), matches: None,
                        gestures: offered, proposer, on_gesture: ask.clone() }
                    h2 { {Words::MatchesTitle.get(l)} }
                    p { class: "hint", {Words::MatchesHelp.get(l)} }
                    {Loaded::of(l, matches).lead(Words::MatchesLoadFailed.get(l)).show(|found| rsx! {
                        RuleMatches { lang: l, matches: found.clone() }
                    })}
                }
            })}
        }
    }
}
