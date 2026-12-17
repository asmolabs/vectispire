//! The scans the caller may see, newest first, and one scan's detail — **what that scan observed**, not
//! the target's backlog: an issue seen three scans ago and still open belongs to the backlog; a scan
//! reports what it saw that day, what it examined, and what each plugin did.

use super::BacklogLink;
use super::table::{Direction, ServerSortHeader, SortHeader, SortKey, TablePager, use_table};
use super::words::{finding_type, minute, scan_status, severity};
use super::{Downloads, Loaded, Offer, ScanEvidence, use_api};
use crate::api::BacklogFilter;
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

/// How long a scan ran, in seconds or minutes; a dash where it did not say.
fn duration(ms: Option<i64>) -> String {
    match ms.filter(|ms| *ms > 0) {
        Some(ms) if ms >= 60_000 => format!(
            "{} min {:02} s",
            ms / 60_000,
            (ms % 60_000 + 500) / 1000 % 60
        ),
        Some(ms) => format!("{} s", (ms + 500) / 1000),
        None => "\u{2014}".to_owned(),
    }
}

/// The backlog of the scan's target, where it has one still.
fn target_filter(scan: &ScanSummary) -> Option<BacklogFilter> {
    let id = scan.target_id?;
    Some(match scan.target_kind.as_str() {
        "container" => BacklogFilter {
            container_id: Some(id),
            ..BacklogFilter::default()
        },
        _ => BacklogFilter {
            repository_id: Some(id),
            ..BacklogFilter::default()
        },
    })
}

/// The history's page — a pure component. `on_open` asks the page to show one scan. One line a scan: its
/// number, its target with the branch under it, when, its state as a tag with why it failed under it, how
/// long it ran, then what it found, what was new and what it resolved.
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
            p { class: "empty", {Text::DashboardNoScansRun.get(l)} }
        } else {
            div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Text::HistoryScans.get(l),
            table { class: "scans",
                thead { tr {
                    th { class: "id", {Text::ScansScanTitle.get(l)} }
                    th { {Text::IssuesColTarget.get(l)} }
                    ServerSortHeader { label: Text::IssuesColWhen.get(l), column: "created", default: Direction::Descending, current: sort.clone(), on_sort, class: "when" }
                    ServerSortHeader { label: Text::ScansState.get(l), column: "status", current: sort.clone(), on_sort, class: "state" }
                    ServerSortHeader { label: Text::ScansDuration.get(l), column: "duration", current: sort.clone(), on_sort, class: "num" }
                    ServerSortHeader { label: Text::ScansIssues.get(l), column: "findings", current: sort.clone(), on_sort, class: "num" }
                    ServerSortHeader { label: Text::ScansNewIssues.get(l), column: "new_issues", current: sort.clone(), on_sort, class: "num" }
                    th { class: "num", {Text::ScansResolvedIssues.get(l)} }
                } }
                tbody {
                    for scan in rows.iter().cloned() {
                        tr { key: "{scan.id}",
                            td { class: "id", a { href: "/scans/{scan.id}",
                                onclick: move |event: MouseEvent| { event.prevent_default(); on_open.call(scan.id); },
                                "#{scan.id}" } }
                            td { class: "what",
                                strong { title: "{scan.target_name}", {super::targets::short_image(&scan.target_name)} }
                                if !scan.branch.is_empty() { small { class: "muted", code { "{scan.branch}" } } } }
                            td { class: "when", {minute(scan.created_at)} }
                            td { class: "state",
                                span { class: "tag scan-{scan.status}", {scan_status(l, scan.status.as_str())} }
                                if let Some(error) = &scan.error { small { class: "muted cell-line", title: "{error}", "{error}" } }
                                // A queued scan held back after a failed attempt: "Queued" alone read as stuck.
                                if let (Some(at), true) = (scan.not_before, scan.status.is(ScanStatus::Pending)) {
                                    small { class: "muted cell-line", {fill(Text::ScansRetryAt.get(l), &[("time", &minute(at))])} }
                                }
                            }
                            td { class: "num", {duration(scan.duration_ms)} }
                            td { class: "num", "{scan.findings_count}" }
                            td { class: if scan.new_issues_count > 0 { "num danger-ink" } else { "num" },
                                if scan.new_issues_count > 0 { "+" } "{scan.new_issues_count}" }
                            td { class: if scan.resolved_issues_count > 0 { "num ok-ink" } else { "num" }, "{scan.resolved_issues_count}" }
                        }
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
        section { class: "scans-page",
            div { class: "page-head",
                div {
                    h1 { {Text::HistoryScans.get(l)} }
                    p { class: "subtitle", {Text::ScansSubtitle.get(l)} }
                }
            }
            {Loaded::of(l, history).show(|rows| rsx! {
                    ScanTable { lang: l, rows: rows.clone(), sort: sort(),
                        on_open: move |id| { navigator.push(Route::ScanDetail { id }); },
                        on_sort: move |next| { offset.set(0); sort.set(next); } }
                    div { class: "pager",
                        span { class: "muted", {fill(Text::ScansShowing.get(l), &[
                            ("from", &(offset() + 1).to_string()),
                            ("to", &(offset() as usize + rows.len()).to_string()),
                        ])} }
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

/// A finding's severity, the most severe first.
fn rank(finding: &FindingView) -> i64 {
    match finding.severity.as_ref().map(Lenient::as_str) {
        Some("critical") => 0,
        Some("high") => 1,
        Some("medium") => 2,
        Some("low") => 3,
        Some("negligible") => 4,
        _ => 5,
    }
}

/// A scan's findings, most severe first, sortable and paged — a pure component.
#[component]
pub fn FindingTable(lang: Lang, rows: Vec<FindingView>) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let shown = table.arrange(&rows, |finding, column| match column {
        "type" => SortKey::text(finding.kind.as_str()),
        "identifier" => SortKey::text(finding.identifier.as_deref().unwrap_or_default()),
        "component" => SortKey::text(finding.package_name.as_deref().unwrap_or_default()),
        "location" => SortKey::text(finding.file_path.as_deref().unwrap_or_default()),
        _ => SortKey::number(Some(rank(finding))),
    });
    rsx! {
        if rows.is_empty() {
            p { class: "empty", {Text::QualityNoFinding.get(l)} }
        } else {
            div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Text::ScansFindingsTitle.get(l),
            table { class: "findings",
                thead { tr {
                    SortHeader { table, column: "severity", label: Text::IssuesFilterSeverity.get(l), class: "severity" }
                    SortHeader { table, column: "type", label: Text::IssuesFilterType.get(l), class: "kind" }
                    SortHeader { table, column: "identifier", label: Text::ScansColIdentifier.get(l) }
                    SortHeader { table, column: "component", label: Text::IssuesComponent.get(l) }
                    SortHeader { table, column: "location", label: Text::IssuesLocation.get(l) }
                } }
                tbody {
                    for finding in shown.iter() {
                        tr { key: "{finding.id}",
                            td { class: "severity",
                                span { class: "tag severity-{finding.severity.as_ref().map(Lenient::as_str).unwrap_or_default()}",
                                    {severity(l, finding.severity.as_ref().map(Lenient::as_str))} } }
                            td { class: "kind", {finding_type(l, finding.kind.as_str())} }
                            td { class: "what",
                                strong { {finding.identifier.clone().unwrap_or_else(|| "\u{2014}".to_owned())} }
                                if let Some(tool) = &finding.tool_name {
                                    small { class: "muted", {fill(Text::ScansReportedBy.get(l), &[("tool", tool)])} }
                                }
                            }
                            td { class: "what",
                                span { {finding.package_name.clone().unwrap_or_else(|| "\u{2014}".to_owned())}
                                    if let Some(version) = &finding.package_version { " " code { "{version}" } } }
                                if finding.package_name.is_some() {
                                    small { class: "muted",
                                        {match &finding.fix_versions {
                                            Some(versions) => fill(Text::ScansFixedIn.get(l), &[("versions", versions)]),
                                            None => Text::IssuesFixNonePublished.get(l).to_owned(),
                                        }}
                                    }
                                }
                            }
                            td { class: "location",
                                match &finding.file_path {
                                    Some(path) => rsx! { code { "{path}" if let Some(line) = finding.line { ":{line}" } } },
                                    None => rsx! { span { class: "muted", "\u{2014}" } },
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

/// A plugin's state as a tag's tint.
fn plugin_tint(plugin: &PluginOutcome) -> &'static str {
    match plugin.state.as_deref() {
        Some("produced") => "verdict-passing",
        Some("refused") => "verdict-failing",
        Some("absent") => "scan-pending",
        _ => "compliance-NO_DATA",
    }
}

/// One scan — a pure component. Its number and state, its target, branch and version, when and how long; its
/// three counts as figures; then what it found beside what it examined and what each plugin did. `side` goes
/// under those, `after` under the findings.
#[component]
pub fn ScanSheet(
    lang: Lang,
    detail: ScanDetailView,
    #[props(default)] side: Option<Element>,
    #[props(default)] after: Option<Element>,
) -> Element {
    let l = lang;
    let scan = &detail.scan;
    rsx! {
        div { class: "page-head scan-head",
            div {
                h1 { {Text::ScansScanTitle.get(l)} " #{scan.id} "
                    span { class: "visually-hidden", {Text::ScansState.get(l)} " " }
                    span { class: "tag scan-{scan.status.as_str()}", {scan_status(l, scan.status.as_str())} } }
                p { class: "subtitle",
                    match target_filter(scan) {
                        Some(filter) => rsx! { span { title: "{scan.target_name}", BacklogLink { filter, {super::targets::short_image(&scan.target_name)} } } },
                        None => rsx! { strong { title: "{scan.target_name}", {super::targets::short_image(&scan.target_name)} } },
                    }
                    if !scan.branch.is_empty() { " \u{b7} " code { "{scan.branch}" } }
                    if let Some(version) = &detail.project_version { " \u{b7} " span { class: "version", "{version}" } }
                    " \u{b7} " {minute(scan.created_at)}
                    if let Some(kind) = detail.project_type.as_deref().filter(|k| !k.is_empty()) { " \u{b7} " "{kind}" }
                }
            }
        }
        if let Some(error) = &scan.error { p { class: "error", "{error}" } }
        if let (Some(at), true) = (scan.not_before, scan.status.is(ScanStatus::Pending)) {
            p { class: "warning", {fill(Text::ScansRetryAt.get(l), &[("time", &minute(at))])} }
        }
        div { class: "kpis",
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansIssues.get(l)} }
                p { class: "kpi-value", "{scan.findings_count}" }
                p { class: "kpi-note", {Text::ScansFindingsSubtitle.get(l)} } }
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansNewIssues.get(l)} }
                p { class: if scan.new_issues_count > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{scan.new_issues_count}" } }
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansResolvedIssues.get(l)} }
                p { class: if scan.resolved_issues_count > 0 { "kpi-value ok-ink" } else { "kpi-value" }, "{scan.resolved_issues_count}" } }
            div { class: "card kpi",
                p { class: "kpi-label", {Text::ScansDuration.get(l)} }
                p { class: "kpi-value", {duration(scan.duration_ms)} } }
        }
        div { class: "issue-grid scan-grid",
            div { class: "issue-main",
                section { class: "card",
                    div { class: "card-head", h2 { {Text::ScansFindingsTitle.get(l)} } }
                    if detail.findings_truncated {
                        p { class: "notice", {fill(Text::ScansFindingsTruncated.get(l), &[("total", &detail.findings_total.to_string()), ("shown", &detail.findings.len().to_string())])} }
                    }
                    FindingTable { lang: l, rows: detail.findings.clone() }
                }
                {after}
            }
            aside { class: "issue-side",
                section { class: "card",
                    h2 { {Text::ScansExaminedTitle.get(l)} }
                    match &detail.examined_types {
                        None => rsx! { p { class: "muted", {Text::ScansExaminedUnrecorded.get(l)} } },
                        Some(types) if types.is_empty() => rsx! { p { {Text::ScansExaminedNone.get(l)} } },
                        Some(types) => rsx! {
                            p { class: "kpi-note", {Text::ScansExaminedExplain.get(l)} }
                            p { class: "examined",
                                span { class: "visually-hidden", {Text::ScansExaminedSteps.get(l)} " : " }
                                for t in types.iter() { span { key: "{t}", class: "tag", {finding_type(l, t)} } } }
                        },
                    }
                }
                if !detail.plugins.is_empty() {
                    section { class: "card",
                        h2 { {Text::ScansPluginsTitle.get(l)} }
                        p { class: "kpi-note", {Text::ScansPluginsExplain.get(l)} }
                        ul { class: "plugins",
                            for (i, plugin) in detail.plugins.iter().enumerate() {
                                li { key: "{i}", class: "{plugin_tint(plugin)}", {plugin_line(l, plugin)} }
                            }
                        }
                    }
                }
                {side}
            }
        }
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
        section { class: "scan-detail",
            p { class: "back", Link { to: Route::Scans {}, "\u{2190} " {Text::HistoryScans.get(l)} } }
            // Absent or hidden — one answer, and asking again will not change it: no retry.
            {Loaded::of(l, scan)
                .lead(Text::ScansErrorLoad.get(l))
                .refusal(|failure| (failure.status == 404).then(|| rsx! { p { class: "error", role: "alert", {Text::ScansErrorNotFound.get(l)} } }))
                .show(|found| {
                    let documents = super::reads_documents(session().map(|s| s.role())).then(|| rsx! {
                        ScanDocuments { key: "{found.scan.id}", lang: l, scan: found.scan.id, has_sbom: found.has_sbom }
                    });
                    // Asked once the scan is known to be visible: a hidden scan's provenance answers the same
                    // 404, and a second refusal under the first would say nothing new. Keyed by the scan, so a zip
                    // prepared for one scan is never offered on the next one's page.
                    let evidence = rsx! { ScanEvidence { key: "{found.scan.id}", lang: l, scan: found.scan.id } };
                    rsx! { ScanSheet { lang: l, detail: found.clone(), side: documents, after: evidence } }
                })}
        }
    }
}
