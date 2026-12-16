//! Single issue detail view, sightings, history, remediation advice and triage flow.

use super::super::words::{finding_type, issue_state, justification, minute, safe_href, severity};
use super::super::{AdviceView, IssueTickets, Loaded, RouteLink, answered, failure_text, use_api};
use super::evidence::{IssueScannerOutput, JsonCopy, issue_scanner_tool, latest_issue_scan};
use super::{TriageDraft, TriageForm, refused, triage_cell};
use crate::api::{Api, BacklogFilter};
use crate::app::{Route, use_lang};
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::triage_rules::Words as RuleWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::advisor::Advice;
use vectispire_contracts::exports::disposition::VexJustification;
use vectispire_contracts::issue::FindingType;
use vectispire_contracts::issue_view::{IssueDetail as IssueDetailView, TriageDecision};
use vectispire_contracts::triage::TriageRequest;
use vectispire_kernel::lenient::Lenient;

/// One line of an issue's history: who moved it from what to what, why, and until when.
fn decision_line(l: Lang, decision: &TriageDecision) -> String {
    let to = decision.to_status.as_ref().map_or("—", Lenient::as_str);
    let mut line = format!(
        "{} → {}",
        super::super::words::triage_status(
            l,
            decision.from_status.as_ref().map_or("—", Lenient::as_str)
        ),
        super::super::words::triage_status(l, to)
    );
    match (decision.origin.as_deref(), decision.rule_id) {
        (Some("rule"), Some(rule)) => line.push_str(&format!(
            " — {}",
            fill(
                RuleWords::HistoryByRule.get(l),
                &[("id", &rule.to_string())]
            )
        )),
        (Some("expiry"), _) => line.push_str(&format!(" — {}", Text::HistoryExpiredAuto.get(l))),
        (Some("reopen"), _) => line.push_str(&format!(" — {}", Text::HistoryReopened.get(l))),
        _ => {}
    }
    if let Some(actor) = &decision.actor {
        line.push_str(&format!(" {} {actor}", Text::HistoryBy.get(l)));
        if let Some(rule) = decision.rule_id {
            line.push_str(&format!(
                " · {}",
                fill(
                    RuleWords::HistoryAboutRule.get(l),
                    &[("id", &rule.to_string())]
                )
            ));
        }
    }
    if let Some(reason) = decision
        .justification
        .as_deref()
        .and_then(VexJustification::from_wire)
    {
        line.push_str(&format!(" ({})", justification(l, reason)));
    }
    if let Some(until) = decision.expires_at {
        line.push_str(&format!(
            " · {}",
            fill(
                Text::IssuesReviewOn.get(l),
                &[("date", &super::super::words::day(until))]
            )
        ));
    }
    line
}

/// An issue's detail — a pure component: what it is, where it was seen, what was decided.
#[component]
pub fn IssueSheet(lang: Lang, detail: IssueDetailView) -> Element {
    let l = lang;
    let issue = &detail.issue;
    let seen = if issue.times_seen == 1 {
        Text::IssuesSeenOnce.get(l).to_owned()
    } else {
        fill(
            Text::IssuesSeenMany.get(l),
            &[("count", &issue.times_seen.to_string())],
        )
    };
    let link = safe_href(issue.link.as_deref());
    let json = serde_json::to_string_pretty(&detail).unwrap_or_default();
    rsx! {
        h1 { {issue.identifier.clone().unwrap_or_else(|| issue.kind.as_str().to_owned())} }
        p { class: "muted", "{detail.target_name} · {finding_type(l, issue.kind.as_str())} · {seen}" }
        dl { class: "facts",
            dt { {Text::IssuesFilterSeverity.get(l)} } dd { {severity(l, issue.severity.as_ref().map(Lenient::as_str))} }
            dt { {Text::IssuesFilterState.get(l)} } dd { {issue_state(l, issue.state.as_str())} }
            dt { {Text::HistoryTriage.get(l)} }
            dd {
                {triage_cell(l, issue)}
                if let Some(rule) = issue.triage_rule_id {
                    br {}
                    RouteLink { to: Route::TriageRuleDetail { id: rule },
                        {fill(RuleWords::SettledByRule.get(l), &[("id", &rule.to_string())])} }
                }
            }
            dt { "Fix" } dd { {issue.fix_versions.clone().unwrap_or_else(|| Text::IssuesFixNonePublished.get(l).to_owned())} }
            dt { {Text::IssuesDetectedBy.get(l)} }
            dd {
                {issue.detected_by().unwrap_or("—").to_owned()}
                if let Some(version) = &issue.tool_version { span { class: "muted", " {version}" } }
                if let (Some(first), Some(last)) = (issue.first_seen_scan_id, issue.last_seen_scan_id) {
                    br {}
                    small { class: "muted", {fill(Text::IssuesScansSeen.get(l), &[("first", &first.to_string()), ("last", &last.to_string())])} }
                }
            }
        }
        h2 { {Text::IssuesWhatItIs.get(l)} }
        if let Some(description) = &issue.description { p { "{description}" } }
        ul { class: "facts",
            if let Some(name) = &issue.package_name {
                li { {Text::IssuesComponent.get(l)} " · {name} {issue.package_version.clone().unwrap_or_default()}" }
            }
            if let Some(path) = &issue.file_path {
                li { {Text::IssuesLocation.get(l)} " · {path}" if let Some(line) = issue.line { ":{line}" } }
            }
            if let Some(direct) = issue.is_direct_dependency {
                li { {Text::IssuesDependency.get(l)} " · "
                    {if direct { Text::IssuesDeclaredDirect.get(l) } else { Text::IssuesTransitiveDep.get(l) }} }
            }
            if let Some(score) = issue.cvss_score { li { {Text::IssuesCvss.get(l)} " · {score}" } }
            if let Some(score) = issue.epss_score { li { {Text::IssuesEpss.get(l)} " · {score}" } }
            if issue.is_kev { li { class: "danger", {Text::IssuesCisaKevBadge.get(l)} } }
            if let Some(waiver) = &issue.suppressed_in_source {
                li { class: "warning", {Text::IssuesSuppressedInSource.get(l)} " · {waiver}" }
            }
            li { {Text::IssuesFirstSeen.get(l)} " · {minute(issue.first_seen_at)}" }
            li { {Text::IssuesLastSeen.get(l)} " · {minute(issue.last_seen_at)}" }
        }
        if let Some(href) = link {
            p { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{href}" } }
        }
        if issue.kind.is(FindingType::Plugin) || issue.kind.is(FindingType::Imported) {
            h2 { {Text::IssuesProvenance.get(l)} }
            p { {if issue.kind.is(FindingType::Plugin) { Text::IssuesProvenancePlugin.get(l) } else { Text::IssuesProvenanceImported.get(l) }} }
        }
        h2 { {Text::IssuesTicket.get(l)} }
        if issue.ticket_ref.is_none() { p { class: "muted", {Text::IssuesTicketNone.get(l)} } }
        h2 { {Text::IssuesSightingsTitle.get(l)} small { class: "muted", " {Text::IssuesSightingsSubtitle.get(l)}" } }
        if detail.sightings.is_empty() {
            p { class: "muted", {Text::IssuesSightingsEmpty.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Text::IssuesColScan.get(l)} }
                    th { {Text::IssuesColWhen.get(l)} }
                    th { {Text::HistoryBranch.get(l)} }
                    th { {Text::HistoryVersion.get(l)} }
                    th { {Text::IssuesFilterSeverity.get(l)} }
                } }
                tbody {
                    for sighting in detail.sightings.iter() {
                        tr { key: "{sighting.scan_id}",
                            td { "#{sighting.scan_id}" }
                            td { {minute(sighting.scanned_at)} }
                            td { "{sighting.branch}" }
                            td { {sighting.version.clone().unwrap_or_else(|| Text::HistoryUnknownVersion.get(l).to_owned())} }
                            td { {severity(l, sighting.severity.as_ref().map(Lenient::as_str))} }
                        }
                    }
                }
            }
        }
        h2 { {Text::HistoryDecisions.get(l)} }
        if detail.decisions.is_empty() {
            p { class: "muted", {Text::HistoryNoDecisionRecorded.get(l)} }
        } else {
            ol { class: "history",
                for decision in detail.decisions.iter() {
                    li {
                        span { class: "muted", {decision.occurred_at.map(minute).unwrap_or_default()} " " }
                        {decision_line(l, decision)}
                        if let Some(comment) = &decision.comment { blockquote { "{comment}" } }
                    }
                }
            }
        }
        details { class: "raw",
            summary { {Text::IssuesAllData.get(l)} }
            JsonCopy { key: "{issue.id}", lang: l, text: json.clone() }
            pre { tabindex: "0", role: "region", aria_label: Text::IssuesAllData.get(l), code { "{json}" } }
        }
    }
}

/// The proposed remediation, asked when the reader asks.
#[component]
fn IssueRemediation(lang: Lang, id: i64, on_apply: Option<EventHandler<Advice>>) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut advice = use_signal(|| None::<Result<Advice, String>>);
    let mut asking = use_signal(|| false);
    let language = match l {
        Lang::En => "en",
        Lang::Fr => "fr",
    };
    rsx! {
        h2 { {Text::IssuesRemediationTitle.get(l)} }
        if advice().is_none() {
            button { r#type: "button", disabled: asking(),
                onclick: move |_| {
                    asking.set(true);
                    let api = api.clone();
                    let token = Bearer::of(&session());
                    spawn(async move {
                        let answer = api.explain_issue(&token, id, language).await;
                        advice.set(Some(answer.map_err(|failure| {
                            format!("{} {}", Text::IssuesRemediationFailed.get(l), failure_text(l, &failure))
                        })));
                        asking.set(false);
                    });
                },
                {if asking() { Text::IssuesRemediationLoading.get(l) } else { Text::IssuesRemediationShow.get(l) }}
            }
        }
        {answered(advice().as_ref(), |found| rsx! {
            AdviceView { lang: l, advice: found.clone() }
            if let Some(apply) = on_apply {
                p {
                    button { r#type: "button", class: "secondary", "aria-describedby": "apply-vex-hint",
                        onclick: { let found = found.clone(); move |_| apply.call(found.clone()) },
                        {FilterWords::ApplyVex.get(l)} }
                    " " small { id: "apply-vex-hint", class: "hint", {FilterWords::ApplyVexHint.get(l)} }
                }
            }
        })}
    }
}

#[component]
pub fn IssueDetail(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let can_triage = session().is_some_and(|s| s.can_triage());
    let can_approve = session().is_some_and(|s| s.can_approve_triage());
    let mut deciding = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut suggested = use_signal(|| None::<(u32, TriageDraft)>);
    let mut detail = use_api(move |api, token| async move { api.issue(&token, id).await });
    use_effect(move || {
        if suggested().is_some() && deciding() {
            crate::page::focus_selector("form.triage select");
        }
    });
    let submit = {
        let api = api.clone();
        move |request: TriageRequest| {
            let api = api.clone();
            spawn(async move {
                match api.triage(&token(), id, &request).await {
                    Ok(_) => {
                        deciding.set(false);
                        error.set(None);
                        suggested.set(None);
                        detail.restart();
                    }
                    Err(failure) => error.set(Some(refused(l, &failure, None))),
                }
            });
        }
    };
    let action = if can_approve {
        Text::IssuesTriageAction
    } else {
        Text::IssuesTriageRequest
    };
    rsx! {
        section {
            Link { to: NavigationTarget::Internal(super::super::backlog_address(&BacklogFilter::default())), {Text::IssuesBackToIssues.get(l)} }
            {Loaded::of(l, detail).lead(Text::IssuesDetailLoadFailed.get(l)).show(|found| rsx! {
                    IssueSheet { lang: l, detail: found.clone() }
                    if let Some(tool) = issue_scanner_tool(&found.issue) {
                        {
                            let scan = latest_issue_scan(found);
                            let scan_key = scan.map_or_else(|| "none".to_owned(), |id| id.to_string());
                            let tool_name = tool.wire_name();
                            rsx! {
                                IssueScannerOutput {
                                    key: "{found.issue.id}-{scan_key}-{tool_name}",
                                    lang: l,
                                    scan,
                                    tool,
                                }
                            }
                        }
                    }
                    if can_triage {
                        IssueRemediation { lang: l, id,
                            on_apply: {
                                let issue = found.issue.clone();
                                move |advice: Advice| {
                                    let count = suggested.peek().as_ref().map_or(0, |(n, _)| *n) + 1;
                                    suggested.set(Some((count, TriageDraft::suggested(&issue, &advice, l))));
                                    error.set(None);
                                    deciding.set(true);
                                }
                            } }
                    }
                    IssueTickets { issue: id, reference: found.issue.ticket_ref.clone(), url: found.issue.ticket_url.clone(),
                        on_changed: move |()| detail.restart() }
                    if can_triage {
                        if deciding() {
                            TriageForm { key: "{found.issue.triage_status}-{found.decisions.len()}-{suggested().map_or(0, |(n, _)| n)}", lang: l,
                                heading: Text::IssuesTriageHeaderSingle.get(l).to_owned(),
                                draft: suggested().map_or_else(|| TriageDraft::of(&found.issue), |(_, draft)| draft), can_approve, error: error(),
                                on_submit: submit.clone(), on_cancel: move |()| { deciding.set(false); error.set(None); suggested.set(None); } }
                        } else {
                            button { r#type: "button", onclick: move |_| deciding.set(true), {action.get(l)} }
                        }
                    } else {
                        p { class: "muted", {Text::IssuesReadsOnly.get(l)} }
                    }
                })}
        }
    }
}
