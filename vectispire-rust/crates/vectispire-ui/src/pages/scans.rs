//! The scans the caller may see, newest first, and one scan's detail — **what that scan observed**, not
//! the target's backlog: an issue seen three scans ago and still open belongs to the backlog; a scan
//! reports what it saw that day, what it examined, and what each plugin did.

use super::table::{Direction, ServerSortHeader};
use super::words::{finding_type, minute, scan_status, severity};
use super::{Downloads, Loaded, Offer, ScanEvidence, use_api};
use crate::api::ScanExport;
use crate::app::{Route, use_lang};
use crate::i18n::evidence::Words;
use crate::i18n::{Lang, Text, fill};
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::scan::ScanStatus;
use vectispire_contracts::scan_view::{
    FindingView, PluginOutcome, ScanDetail as ScanDetailView, ScanSummary,
};
use vectispire_kernel::lenient::Lenient;

/// The history's page: the CI/CD route's default.
const PAGE: u32 = 50;

/// What the scan was, in one line: its target, its branch (an image has none), when, how long it ran and what
/// kind of project it found — Angular's header said the last two, and a slow or misdetected scan is read there.
fn subtitle(scan: &ScanSummary, project_type: Option<&str>) -> String {
    let mut parts = vec![scan.target_name.clone()];
    if !scan.branch.is_empty() {
        parts.push(scan.branch.clone());
    }
    parts.push(minute(scan.created_at));
    if let Some(ms) = scan.duration_ms.filter(|ms| *ms > 0) {
        parts.push(format!("{} s", (ms + 500) / 1000));
    }
    if let Some(kind) = project_type.filter(|k| !k.is_empty()) {
        parts.push(kind.to_owned());
    }
    parts.join(" · ")
}

/// The history's page — a pure component. `on_open` asks the page to show one scan.
#[component]
pub fn ScanTable(
    lang: Lang,
    rows: Vec<ScanSummary>,
    on_open: EventHandler<i64>,
    /// The order the server read the page in; `None` its own, the newest first.
    #[props(default)]
    sort: Option<String>,
    #[props(default)] on_sort: EventHandler<Option<String>>,
) -> Element {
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
                    ServerSortHeader { label: Text::IssuesColWhen.get(l), column: "created", default: Direction::Descending, current: sort.clone(), on_sort }
                    ServerSortHeader { label: Text::ScansState.get(l), column: "status", current: sort.clone(), on_sort }
                    ServerSortHeader { label: Text::ScansIssues.get(l), column: "findings", current: sort.clone(), on_sort }
                    ServerSortHeader { label: Text::ScansNewIssues.get(l), column: "new_issues", current: sort.clone(), on_sort }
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
                                span { class: "tag scan-{scan.status}", {scan_status(l, scan.status.as_str())} }
                                if let Some(error) = &scan.error { div { class: "muted", "{error}" } }
                                // A queued scan held back after a failed attempt: "Queued" alone read as stuck.
                                if let (Some(at), true) = (scan.not_before, scan.status.is(ScanStatus::Pending)) {
                                    div { class: "muted", {fill(Text::ScansRetryAt.get(l), &[("time", &minute(at))])} }
                                }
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

/// What the scan history's headers may ask the server, each way.
const SCAN_SORTS: [&str; 10] = [
    "created",
    "-created",
    "status",
    "-status",
    "duration",
    "-duration",
    "findings",
    "-findings",
    "new_issues",
    "-new_issues",
];

#[component]
pub fn Scans() -> Element {
    let l = use_lang()();
    let navigator = use_navigator();
    let mut offset = use_signal(|| 0_u32);
    // Unasked, the server's own order: the newest first, which the "When" header shows as descending.
    let mut sort = use_signal(|| None::<String>);
    let history = use_api(move |api, token| {
        let offset = offset();
        let asked = SCAN_SORTS
            .into_iter()
            .find(|s| sort().as_deref() == Some(*s));
        async move { api.scans(&token, PAGE, offset, asked).await }
    });
    rsx! {
        section {
            h1 { {Text::HistoryScans.get(l)} }
            {Loaded::of(l, history).show(|rows| rsx! {
                    ScanTable { lang: l, rows: rows.clone(), sort: sort(),
                        on_open: move |id| { navigator.push(Route::ScanDetail { id }); },
                        on_sort: move |next| { offset.set(0); sort.set(next); } }
                    div { class: "pager",
                        button { r#type: "button", disabled: offset() == 0,
                            onclick: move |_| offset.set(offset().saturating_sub(PAGE)), {Text::CommonPrevious.get(l)} }
                        // A short page is the end of the history: the route never answers less than it was asked.
                        button { r#type: "button", disabled: rows.len() < PAGE as usize,
                            onclick: move |_| offset.set(offset() + PAGE), {Text::CommonNext.get(l)} }
                    }
                })}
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
                            td { {severity(l, finding.severity.as_ref().map(Lenient::as_str))} }
                            td { {finding_type(l, finding.kind.as_str())} }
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
        div { class: "page-head",
            div {
                h1 { {Text::ScansScanTitle.get(l)} " #{scan.id}" }
                p { class: "subtitle", {subtitle(scan, detail.project_type.as_deref())} }
            }
            p { class: "scan-state",
                span { class: "visually-hidden", {Text::ScansState.get(l)} " " }
                span { class: "tag scan-{scan.status.as_str()}", {scan_status(l, scan.status.as_str())} }
            }
        }
        // The scan's three counts as figures, each with its word: what it found, what was new, what it resolved.
        dl { class: "scan-figures",
            div { dt { {Text::ScansIssues.get(l)} } dd { "{scan.findings_count}" } }
            div { dt { {Text::ScansNewIssues.get(l)} } dd { "{scan.new_issues_count}" } }
            div { dt { {Text::ScansResolvedIssues.get(l)} } dd { "{scan.resolved_issues_count}" } }
            if let Some(version) = &detail.project_version {
                div { dt { {Text::HistoryVersion.get(l)} } dd { class: "version", "{version}" } }
            }
        }
        if let Some(error) = &scan.error { p { class: "error", "{error}" } }
        if let (Some(at), true) = (scan.not_before, scan.status.is(ScanStatus::Pending)) {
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

/// A scan's documents (Angular's row under the figures): the SBOM where the scan carries one, the in-toto
/// attestation, the CSAF advisory and the CycloneDX VEX. Keyed by the scan, so a file prepared for one scan is
/// never offered on the next one's page.
#[component]
pub fn ScanDocuments(lang: Lang, scan: i64, has_sbom: bool) -> Element {
    let l = lang;
    let offers: Vec<Offer> = ScanExport::PAGE
        .into_iter()
        .filter(|export| has_sbom || *export != ScanExport::Sbom)
        .map(|export| {
            let label = match export {
                ScanExport::Sbom => Words::ScanSbom,
                ScanExport::Attestation => Words::ScanAttestation,
                ScanExport::Csaf => Words::ScanCsaf,
                ScanExport::CycloneDx | ScanExport::OpenVex => Words::ScanCycloneDx,
            };
            Offer::new(label.get(l), export.document(scan))
        })
        .collect();
    rsx! {
        section { class: "card", aria_labelledby: "scan-documents",
            h2 { id: "scan-documents", {Words::ScanDocsTitle.get(l)} }
            p { class: "muted", {Words::ScanDocsHint.get(l)} }
            // Said rather than a button that vanishes: a reader looking for the SBOM learns why there is none.
            if !has_sbom { p { class: "notice", {Words::ScanNoSbom.get(l)} } }
            Downloads { lang: l, offers }
        }
    }
}

#[component]
pub fn ScanDetail(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let scan = use_api(move |api, token| async move { api.scan(&token, id).await });
    rsx! {
        section {
            Link { to: Route::Scans {}, "← " {Text::HistoryScans.get(l)} }
            // Absent or hidden — one answer, and asking again will not change it: no retry.
            {Loaded::of(l, scan)
                .lead(Text::ScansErrorLoad.get(l))
                .refusal(|failure| (failure.status == 404).then(|| rsx! { p { class: "error", role: "alert", {Text::ScansErrorNotFound.get(l)} } }))
                .show(|found| rsx! {
                    ScanSheet { lang: l, detail: found.clone() }
                    if super::reads_documents(session().map(|s| s.role())) {
                        ScanDocuments { key: "{found.scan.id}", lang: l, scan: found.scan.id, has_sbom: found.has_sbom }
                    }
                    // Asked once the scan is known to be visible: a hidden scan's provenance answers the same
                    // 404, and a second refusal under the first would say nothing new. Keyed by the scan, so a zip
                    // prepared for one scan is never offered on the next one's page.
                    {rsx! { ScanEvidence { key: "{found.scan.id}", lang: l, scan: found.scan.id } }}
                })}
        }
    }
}
