//! Single issue detail view, sightings, history, remediation advice and triage flow.

use super::super::words::{finding_type, issue_state, justification, minute, safe_href, severity};
use super::super::{
    AdviceView, Dialog, IssueTickets, Loaded, RouteLink, answered, failure_text, use_api,
};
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

/// One line a scan that saw the issue, and how many places it saw it in: the server answers one sighting a
/// place, and two identical lines for #1002 read as a duplicate, not as two places.
fn sightings_by_scan(
    sightings: &[vectispire_contracts::issue_view::Sighting],
) -> Vec<(&vectispire_contracts::issue_view::Sighting, usize)> {
    let mut lines: Vec<(&vectispire_contracts::issue_view::Sighting, usize)> = Vec::new();
    for sighting in sightings {
        match lines
            .iter_mut()
            .find(|(seen, _)| seen.scan_id == sighting.scan_id)
        {
            Some((_, places)) => *places += 1,
            None => lines.push((sighting, 1)),
        }
    }
    lines
}

/// An issue's detail — a pure component: a head that names it and carries `actions`, what it is, where it was
/// seen and what was decided in the main column, then `after` (the raw output, the remediation); its triage and
/// detection in the side column, then `side` (the tickets).
#[component]
pub fn IssueSheet(
    lang: Lang,
    detail: IssueDetailView,
    #[props(default)] actions: Option<Element>,
    #[props(default)] after: Option<Element>,
    #[props(default)] side: Option<Element>,
) -> Element {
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
    let target = BacklogFilter {
        repository_id: issue.repo_id,
        container_id: issue.container_id,
        ..BacklogFilter::default()
    };
    let severity_class = issue.severity.as_ref().map_or("unknown", Lenient::as_str);
    let lines = sightings_by_scan(&detail.sightings);
    rsx! {
        div { class: "page-head with-action issue-head",
            div {
                h1 { {issue.identifier.clone().unwrap_or_else(|| issue.kind.as_str().to_owned())} }
                p { class: "issue-tags",
                    span { class: "tag severity-{severity_class}", {severity(l, issue.severity.as_ref().map(Lenient::as_str))} }
                    span { class: "tag", {issue_state(l, issue.state.as_str())} }
                    span { class: "tag triage-{issue.triage_status}", {super::super::words::triage_status(l, issue.triage_status.as_str())} }
                    span { class: "tag", {finding_type(l, issue.kind.as_str())} }
                    if issue.is_kev { span { class: "tag danger", "KEV" } }
                    span { class: "muted",
                        {Text::IssuesOnTarget.get(l)} " "
                        super::super::BacklogLink { filter: target, "{detail.target_name}" }
                        " \u{b7} {seen}" }
                }
            }
            if let Some(actions) = actions { div { class: "head-actions", {actions} } }
        }
        div { class: "issue-grid",
            div { class: "issue-main",
                section { class: "card",
                    h2 { {Text::IssuesWhatItIs.get(l)} }
                    if let Some(description) = &issue.description { p { class: "issue-description", "{description}" } }
                    dl { class: "facts",
                        if let Some(path) = &issue.file_path {
                            dt { {Text::IssuesLocation.get(l)} }
                            dd { code { "{path}" if let Some(line) = issue.line { ":{line}" } } }
                        }
                        if let Some(name) = &issue.package_name {
                            dt { {Text::IssuesComponent.get(l)} }
                            dd { code { "{name} {issue.package_version.clone().unwrap_or_default()}" } }
                        }
                        if let Some(direct) = issue.is_direct_dependency {
                            dt { {Text::IssuesDependency.get(l)} }
                            dd { {if direct { Text::IssuesDeclaredDirect.get(l) } else { Text::IssuesTransitiveDep.get(l) }} }
                        }
                        dt { {Text::IssuesFix.get(l)} }
                        dd { {issue.fix_versions.clone().unwrap_or_else(|| Text::IssuesFixNonePublished.get(l).to_owned())} }
                        if let Some(score) = issue.cvss_score { dt { {Text::IssuesCvss.get(l)} } dd { "{score:.1}" } }
                        if let Some(score) = issue.epss_score { dt { {Text::IssuesEpss.get(l)} } dd { {format!("{:.1} %", score * 100.0)} } }
                        if let Some(href) = &link {
                            dt { {Text::IssuesReference.get(l)} }
                            dd { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{href}" } }
                        }
                    }
                    if issue.is_kev { p { class: "error", {Text::IssuesCisaKevBadge.get(l)} } }
                    if let Some(waiver) = &issue.suppressed_in_source {
                        p { class: "warning", {Text::IssuesSuppressedInSource.get(l)} " \u{b7} " code { "{waiver}" } }
                    }
                }
                if issue.kind.is(FindingType::Plugin) || issue.kind.is(FindingType::Imported) {
                    section { class: "card",
                        h2 { {Text::IssuesProvenance.get(l)} }
                        p { {if issue.kind.is(FindingType::Plugin) { Text::IssuesProvenancePlugin.get(l) } else { Text::IssuesProvenanceImported.get(l) }} }
                    }
                }
                section { class: "card",
                    h2 { {Text::IssuesSightingsTitle.get(l)} small { class: "muted", " {Text::IssuesSightingsSubtitle.get(l)}" } }
                    if lines.is_empty() {
                        p { class: "muted", {Text::IssuesSightingsEmpty.get(l)} }
                    } else {
                        div { class: "table-scroll",
                        table { class: "sightings",
                            thead { tr {
                                th { {Text::IssuesColScan.get(l)} }
                                th { {Text::IssuesColWhen.get(l)} }
                                th { {Text::HistoryBranch.get(l)} }
                                th { {Text::HistoryVersion.get(l)} }
                                th { {Text::IssuesFilterSeverity.get(l)} }
                            } }
                            tbody {
                                for (sighting, places) in lines.iter() {
                                    tr { key: "{sighting.scan_id}",
                                        td { RouteLink { to: Route::ScanDetail { id: sighting.scan_id }, "#{sighting.scan_id}" } }
                                        td { {minute(sighting.scanned_at)} }
                                        td { "{sighting.branch}" }
                                        td { {sighting.version.clone().unwrap_or_else(|| Text::HistoryUnknownVersion.get(l).to_owned())} }
                                        td {
                                            span { class: "tag severity-{sighting.severity.as_ref().map_or(\"unknown\", Lenient::as_str)}",
                                                {severity(l, sighting.severity.as_ref().map(Lenient::as_str))} }
                                            if *places > 1 {
                                                span { class: "muted", " \u{b7} ", {fill(Text::IssuesPlaces.get(l), &[("count", &places.to_string())])} }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        }
                    }
                }
                section { class: "card",
                    h2 { {Text::HistoryDecisions.get(l)} }
                    if detail.decisions.is_empty() {
                        p { class: "muted", {Text::HistoryNoDecisionRecorded.get(l)} }
                    } else {
                        ol { class: "history events",
                            for decision in detail.decisions.iter() {
                                li {
                                    small { class: "muted", {decision.occurred_at.map(minute).unwrap_or_default()} }
                                    div { {decision_line(l, decision)} }
                                    if let Some(comment) = &decision.comment { blockquote { "{comment}" } }
                                }
                            }
                        }
                    }
                }
                if let Some(after) = after { {after} }
                details { class: "raw",
                    summary { {Text::IssuesAllData.get(l)} }
                    JsonCopy { key: "{issue.id}", lang: l, text: json.clone() }
                    pre { tabindex: "0", role: "region", aria_label: Text::IssuesAllData.get(l), code { "{json}" } }
                }
            }
            aside { class: "issue-side",
                section { class: "card",
                    h2 { {Text::HistoryTriage.get(l)} }
                    div { class: "triage-facts",
                        {triage_cell(l, issue)}
                        if let Some(rule) = issue.triage_rule_id {
                            div { RouteLink { to: Route::TriageRuleDetail { id: rule },
                                {fill(RuleWords::SettledByRule.get(l), &[("id", &rule.to_string())])} } }
                        }
                    }
                }
                section { class: "card",
                    h2 { {Text::IssuesDetection.get(l)} }
                    dl { class: "facts",
                        dt { {Text::IssuesDetectedBy.get(l)} }
                        dd {
                            {issue.detected_by().unwrap_or("\u{2014}").to_owned()}
                            if let Some(version) = &issue.tool_version { span { class: "muted", " {version}" } }
                        }
                        dt { {Text::IssuesFirstSeen.get(l)} }
                        dd { {minute(issue.first_seen_at)}
                            if let Some(scan) = issue.first_seen_scan_id { " \u{b7} " RouteLink { to: Route::ScanDetail { id: scan }, "#{scan}" } } }
                        dt { {Text::IssuesLastSeen.get(l)} }
                        dd { {minute(issue.last_seen_at)}
                            if let Some(scan) = issue.last_seen_scan_id { " \u{b7} " RouteLink { to: Route::ScanDetail { id: scan }, "#{scan}" } } }
                    }
                }
                if let Some(side) = side { {side} }
            }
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
        section { class: "card",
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
    let close = move |()| {
        deciding.set(false);
        error.set(None);
        suggested.set(None);
    };
    rsx! {
        section { class: "issue-page",
            Link { to: NavigationTarget::Internal(super::super::backlog_address(&BacklogFilter::default())), {Text::IssuesBackToIssues.get(l)} }
            {Loaded::of(l, detail).lead(Text::IssuesDetailLoadFailed.get(l)).show(|found| {
                let tracker = safe_href(found.issue.ticket_url.as_deref());
                let scan = latest_issue_scan(found);
                let tool = issue_scanner_tool(&found.issue);
                let heading = Text::IssuesTriageHeaderSingle.get(l).to_owned();
                rsx! {
                    if can_triage && deciding() {
                        Dialog { label: heading.clone(), class: "form-dialog", on_cancel: close,
                            TriageForm { key: "{found.issue.triage_status}-{found.decisions.len()}-{suggested().map_or(0, |(n, _)| n)}", lang: l,
                                heading,
                                draft: suggested().map_or_else(|| TriageDraft::of(&found.issue), |(_, draft)| draft), can_approve, error: error(),
                                on_submit: submit.clone(), on_cancel: close }
                        }
                    }
                    IssueSheet { lang: l, detail: found.clone(),
                        actions: rsx! {
                            if let Some(href) = tracker {
                                a { class: "button secondary", href: "{href}", target: "_blank", rel: "noopener noreferrer", {Text::IssuesOpenTicket.get(l)} }
                            }
                            if can_triage {
                                button { r#type: "button", onclick: move |_| deciding.set(true), {action.get(l)} }
                            } else {
                                span { class: "muted", {Text::IssuesReadsOnly.get(l)} }
                            }
                        },
                        after: rsx! {
                            if let Some(tool) = tool {
                                IssueScannerOutput {
                                    key: "{found.issue.id}-{scan.map_or_else(|| \"none\".to_owned(), |id| id.to_string())}-{tool.wire_name()}",
                                    lang: l,
                                    scan,
                                    tool,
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
                        },
                        side: rsx! {
                            IssueTickets { issue: id, reference: found.issue.ticket_ref.clone(), url: found.issue.ticket_url.clone(),
                                on_changed: move |()| detail.restart() }
                        },
                    }
                }
            })}
        }
    }
}
