//! The scans the caller may see, newest first, and one scan's detail — **what that scan observed**, not
//! the target's backlog: an issue seen three scans ago and still open belongs to the backlog; a scan
//! reports what it saw that day, what it examined, and what each plugin did.

use super::failure_text;
use super::words::{finding_type, minute, scan_status, severity};
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::{Lang, Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::scan_view::{
    FindingView, PluginOutcome, ScanDetail as ScanDetailView, ScanSummary,
};

/// The history's page: the CI/CD route's default.
const PAGE: u32 = 50;

/// The history's page — a pure component. `on_open` asks the page to show one scan.
#[component]
pub fn ScanTable(lang: Lang, rows: Vec<ScanSummary>, on_open: EventHandler<i64>) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { class: "muted", {Text::DashboardNoScansRun.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Text::ScansScanTitle.get(l)} }
                    th { {Text::IssuesColTarget.get(l)} }
                    th { {Text::HistoryBranch.get(l)} }
                    th { {Text::IssuesColWhen.get(l)} }
                    th { {Text::ScansState.get(l)} }
                    th { {Text::ScansIssues.get(l)} }
                    th { {Text::ScansNewIssues.get(l)} }
                    th { {Text::ScansResolvedIssues.get(l)} }
                } }
                tbody {
                    for scan in rows.iter().cloned() {
                        tr { key: "{scan.id}",
                            td { a { href: "/scans/{scan.id}",
                                onclick: move |event: MouseEvent| { event.prevent_default(); on_open.call(scan.id); },
                                "#{scan.id}" } }
                            td { "{scan.target_name}" }
                            td { "{scan.branch}" }
                            td { {minute(scan.created_at)} }
                            td {
                                span { class: "tag scan-{scan.status}", {scan_status(l, &scan.status)} }
                                if let Some(error) = &scan.error { div { class: "muted", "{error}" } }
                            }
                            td { "{scan.findings_count}" }
                            td { "{scan.new_issues_count}" }
                            td { "{scan.resolved_issues_count}" }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn Scans() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let navigator = use_navigator();
    let mut offset = use_signal(|| 0_u32);
    let history = use_resource(move || {
        let api = api.clone();
        let token = session().map(|s| s.token).unwrap_or_default();
        let offset = offset();
        async move { api.scans(&token, PAGE, offset).await }
    });
    rsx! {
        section {
            h1 { {Text::HistoryScans.get(l)} }
            match &*history.read() {
                None => rsx! { p { {Text::CommonLoading.get(l)} } },
                Some(Err(failure)) => rsx! { p { class: "error", role: "alert", "{failure_text(l, failure)}" } },
                Some(Ok(rows)) => rsx! {
                    ScanTable { lang: l, rows: rows.clone(),
                        on_open: move |id| { navigator.push(Route::ScanDetail { id }); } }
                    div { class: "pager",
                        button { r#type: "button", disabled: offset() == 0,
                            onclick: move |_| offset.set(offset().saturating_sub(PAGE)), {Text::CommonPrevious.get(l)} }
                        // A short page is the end of the history: the route never answers less than it was asked.
                        button { r#type: "button", disabled: rows.len() < PAGE as usize,
                            onclick: move |_| offset.set(offset() + PAGE), {Text::CommonNext.get(l)} }
                    }
                },
            }
        }
    }
}

fn plugin_line(l: Lang, plugin: &PluginOutcome) -> String {
    let name = plugin.plugin_id.clone().unwrap_or_else(|| "—".to_owned());
    let detail = match plugin.state.as_deref() {
        Some("produced") => {
            let count = plugin.findings.unwrap_or(0);
            let template = if count == 1 {
                Text::ScansPluginFindingsOne
            } else {
                Text::ScansPluginFindingsOther
            };
            format!(
                "{} — {}",
                Text::ScansPluginStateProduced.get(l),
                fill(template.get(l), &[("count", &count.to_string())])
            )
        }
        Some("not_applicable") => format!(
            "{} — {}",
            Text::ScansPluginStateNotApplicable.get(l),
            fill(
                Text::ScansPluginNotApplicableDetail.get(l),
                &[(
                    "languages",
                    &plugin.languages.clone().unwrap_or_default().join(", ")
                )]
            )
        ),
        Some("absent") => format!(
            "{} — {}",
            Text::ScansPluginStateAbsent.get(l),
            plugin
                .reason
                .clone()
                .unwrap_or_else(|| Text::ScansPluginAbsentNoReason.get(l).to_owned())
        ),
        Some("refused") => format!(
            "{} — {}",
            Text::ScansPluginStateRefused.get(l),
            plugin
                .refusal
                .clone()
                .or_else(|| plugin.reason.clone())
                .unwrap_or_else(|| Text::ScansPluginRefusedNoReason.get(l).to_owned())
        ),
        other => other.unwrap_or("—").to_owned(),
    };
    format!("{name}: {detail}")
}

/// A scan's findings, most severe first — a pure component.
#[component]
pub fn FindingTable(lang: Lang, rows: Vec<FindingView>) -> Element {
    let l = lang;
    rsx! {
        if rows.is_empty() {
            p { class: "muted", {Text::QualityNoFinding.get(l)} }
        } else {
            table {
                thead { tr {
                    th { {Text::IssuesFilterSeverity.get(l)} }
                    th { {Text::IssuesFilterType.get(l)} }
                    th { {Text::ScansColIdentifier.get(l)} }
                    th { {Text::IssuesComponent.get(l)} }
                    th { {Text::IssuesLocation.get(l)} }
                } }
                tbody {
                    for finding in rows.iter() {
                        tr { key: "{finding.id}",
                            td { {severity(l, finding.severity.as_deref())} }
                            td { {finding_type(l, &finding.kind)} }
                            td {
                                {finding.identifier.clone().unwrap_or_else(|| "—".to_owned())}
                                if let Some(tool) = &finding.tool_name {
                                    div { class: "muted", {fill(Text::ScansReportedBy.get(l), &[("tool", tool)])} }
                                }
                            }
                            td {
                                {finding.package_name.clone().unwrap_or_else(|| "—".to_owned())}
                                if let Some(version) = &finding.package_version { " {version}" }
                                div { class: "muted",
                                    {match &finding.fix_versions {
                                        Some(versions) => fill(Text::ScansFixedIn.get(l), &[("versions", versions)]),
                                        None => Text::IssuesFixNonePublished.get(l).to_owned(),
                                    }}
                                }
                            }
                            td {
                                {finding.file_path.clone().unwrap_or_else(|| "—".to_owned())}
                                if let Some(line) = finding.line { ":{line}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// One scan — a pure component.
#[component]
pub fn ScanSheet(lang: Lang, detail: ScanDetailView) -> Element {
    let l = lang;
    let scan = &detail.scan;
    rsx! {
        h1 { {Text::ScansScanTitle.get(l)} " #{scan.id}" }
        p { class: "muted", "{scan.target_name} · {scan.branch} · {minute(scan.created_at)}" }
        dl { class: "facts",
            dt { {Text::ScansState.get(l)} } dd { {scan_status(l, &scan.status)} }
            dt { {Text::ScansIssues.get(l)} } dd { "{scan.findings_count}" }
            dt { {Text::ScansNewIssues.get(l)} } dd { "{scan.new_issues_count}" }
            dt { {Text::ScansResolvedIssues.get(l)} } dd { "{scan.resolved_issues_count}" }
            if let Some(version) = &detail.project_version { dt { {Text::HistoryVersion.get(l)} } dd { "{version}" } }
        }
        if let Some(error) = &scan.error { p { class: "error", "{error}" } }
        if let (Some(at), "pending") = (scan.not_before, scan.status.as_str()) {
            p { class: "warning", {fill(Text::ScansRetryAt.get(l), &[("time", &minute(at))])} }
        }
        h2 { {Text::ScansExaminedTitle.get(l)} }
        match &detail.examined_types {
            None => rsx! { p { class: "muted", {Text::ScansExaminedUnrecorded.get(l)} } },
            Some(types) if types.is_empty() => rsx! { p { {Text::ScansExaminedNone.get(l)} } },
            Some(types) => rsx! {
                p { class: "muted", {Text::ScansExaminedExplain.get(l)} }
                p { {Text::ScansExaminedSteps.get(l)} " : "
                    {types.iter().map(|t| finding_type(l, t)).collect::<Vec<_>>().join(", ")} }
            },
        }
        if !detail.plugins.is_empty() {
            h2 { {Text::ScansPluginsTitle.get(l)} }
            p { class: "muted", {Text::ScansPluginsExplain.get(l)} }
            ul { for plugin in detail.plugins.iter() { li { {plugin_line(l, plugin)} } } }
        }
        h2 { {Text::ScansFindingsTitle.get(l)} small { class: "muted", " {Text::ScansFindingsSubtitle.get(l)}" } }
        if detail.findings_truncated {
            p { class: "muted", {fill(Text::ScansFindingsTruncated.get(l), &[("total", &detail.findings_total.to_string()), ("shown", &detail.findings.len().to_string())])} }
        }
        FindingTable { lang: l, rows: detail.findings.clone() }
    }
}

#[component]
pub fn ScanDetail(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let scan = use_resource(move || {
        let api = api.clone();
        let token = session().map(|s| s.token).unwrap_or_default();
        async move { api.scan(&token, id).await }
    });
    rsx! {
        section {
            Link { to: Route::Scans {}, "← " {Text::HistoryScans.get(l)} }
            match &*scan.read() {
                None => rsx! { p { {Text::CommonLoading.get(l)} } },
                Some(Err(failure)) if failure.status == 404 => rsx! { p { class: "error", role: "alert", {Text::ScansErrorNotFound.get(l)} } },
                Some(Err(failure)) => rsx! {
                    p { class: "error", role: "alert", {Text::ScansErrorLoad.get(l)} " " "{failure_text(l, failure)}" }
                },
                Some(Ok(found)) => rsx! { ScanSheet { lang: l, detail: found.clone() } },
            }
        }
    }
}
