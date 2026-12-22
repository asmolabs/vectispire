//! The exploration screens: the component inventory and two scans compared, the blast radius, the attack
//! surface and the attack paths, and the triage history with each repository's dossier. Every view is the
//! server's answer within the reader's estate; the purge is offered to a security lead only.

use super::failure_text;
use super::table::{SortHeader, SortKey, TablePager, use_table};
use super::{BacklogLink, Loaded, LoadedValue, answered, use_api};
use crate::api::{Api, ApiFailure, BacklogFilter, ScanExport, history_pdf};
use crate::app::{Route, use_lang};
use crate::i18n::evidence::Words as EvidenceWords;
use crate::i18n::exploration::{self as words, Words};
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::projects::ProjectWords;
use crate::i18n::{KnownProblem, Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::api_inventory::{EndpointView, GlobalAttackSurface};
use vectispire_contracts::attack_paths::{AttackPath, AttackPathGraph, Node, NodeType};
use vectispire_contracts::blast_radius::{BlastRadiusReport, TopImpactPackage};
use vectispire_contracts::component_search::{
    InventorySummary, ListedBy, Occurrence, SearchResults, WidestComponent,
};
use vectispire_contracts::role::Role;
use vectispire_contracts::sbom_diff::SbomDiff;
use vectispire_contracts::triage_history::{
    Dossier, ObservedIssue, RepositoryHistory, ScanHistory,
};

/// Rows per page of a paged list.
const PAGE: u32 = 50;

/// A count as a sort key.
fn count(n: usize) -> SortKey {
    SortKey::number(i64::try_from(n).ok())
}

/// A yes-or-no column: yes first when ascending, as it reads in the cell.
fn yes_first(value: Option<bool>) -> SortKey {
    SortKey::number(value.map(|v| i64::from(!v)))
}

fn optional(value: Option<&str>) -> String {
    value.map_or_else(|| "—".to_owned(), str::to_owned)
}

fn refusal(l: Lang, failure: &ApiFailure) -> String {
    if failure.known() == Some(KnownProblem::SbomUnreadable) {
        return Words::DiffUnreadable.get(l).to_owned();
    }
    failure_text(l, failure)
}

// ------------------------------------------------------------------------------------------ inventory

/// Where a component was found — a pure component.
#[component]
pub fn OccurrenceTable(lang: Lang, results: SearchResults) -> Element {
    let l = lang;
    let source = |occurrence: &Occurrence| -> String {
        let listed = match occurrence.source {
            ListedBy::Scanner => Words::SourceScanner.get(l),
            ListedBy::Build => Words::SourceBuild.get(l),
            ListedBy::Both => Words::SourceBoth.get(l),
        };
        match &occurrence.scanner_version {
            Some(version) => format!(
                "{listed} ({})",
                fill(Words::ScannerSaid.get(l), &[("version", version)])
            ),
            None => listed.to_owned(),
        }
    };
    let table = use_table();
    let total = results.occurrences.len();
    let occurrences = table.arrange(&results.occurrences, |row, column| match column {
        "version" => SortKey::text(row.component_version.as_deref().unwrap_or_default()),
        "target" => SortKey::text(&row.target.name),
        "branch" => SortKey::text(row.branch.as_deref().unwrap_or_default()),
        "project" => SortKey::text(row.project_version.as_deref().unwrap_or_default()),
        "source" => SortKey::text(&source(row)),
        "direct" => yes_first(row.direct),
        "scan" => SortKey::number(Some(row.scan_id)),
        _ => SortKey::text(&row.component),
    });
    rsx! {
        if results.truncated {
            p { class: "hint", role: "status", {fill(Words::InventoryTruncated.get(l), &[("count", &results.total.to_string())])} }
        } else {
            p { {fill(Words::InventoryCount.get(l), &[("count", &results.total.to_string())])} }
        }
        if !results.occurrences.is_empty() {
            div { class: "table-scroll",
            table { class: "occurrences",
                thead { tr {
                    SortHeader { table, column: "component", label: Words::ColComponent.get(l) }
                    SortHeader { table, column: "version", label: Words::ColComponentVersion.get(l) }
                    SortHeader { table, column: "target", label: Words::ColTarget.get(l) }
                    SortHeader { table, column: "branch", label: Words::ColBranch.get(l) }
                    SortHeader { table, column: "project", label: Words::ColProjectVersion.get(l) }
                    SortHeader { table, column: "source", label: Words::ColSource.get(l) }
                    SortHeader { table, column: "direct", label: Words::ColDirect.get(l) }
                    SortHeader { table, column: "scan", label: Words::ColScan.get(l), class: "num" }
                } }
                tbody {
                    for (index, occurrence) in occurrences.iter().enumerate() {
                        tr { key: "{index}",
                            td { strong { "{occurrence.component}" } }
                            td { if let Some(v) = &occurrence.component_version { code { "{v}" } } else { span { class: "muted", "—" } } }
                            td { "{occurrence.target.name}" " "
                                span { class: "tag", {match occurrence.target.kind {
                                    vectispire_contracts::target::TargetKind::Repository => crate::i18n::Text::ComplianceKindRepository,
                                    vectispire_contracts::target::TargetKind::Container => crate::i18n::Text::ComplianceKindImage,
                                }.get(l)} } }
                            td { if let Some(b) = occurrence.branch.as_ref().filter(|b| !b.is_empty()) { code { "{b}" } } else { span { class: "muted", "—" } } }
                            td { {optional(occurrence.project_version.as_deref())} }
                            td { span { class: "tag", {source(occurrence)} } }
                            td { {match occurrence.direct {
                                Some(true) => rsx! { span { class: "tag verdict-passing", {Words::Yes.get(l)} } },
                                Some(false) => rsx! { span { class: "tag", {Words::No.get(l)} } },
                                None => rsx! { span { class: "muted", {Words::Unknown.get(l)} } },
                            }} }
                            td { class: "num", Link { to: Route::ScanDetail { id: occurrence.scan_id }, "#{occurrence.scan_id}" } }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
        }
    }
}

/// Two scans compared — a pure component.
#[component]
pub fn SbomDiffView(lang: Lang, diff: SbomDiff) -> Element {
    let l = lang;
    let component_table = use_table();
    let component_total = diff.component_deltas.len();
    let components =
        component_table.arrange(&diff.component_deltas, |delta, column| match column {
            "change" => SortKey::text(delta.change_type.wire_name()),
            "old" => SortKey::text(delta.old_version.as_deref().unwrap_or_default()),
            "new" => SortKey::text(delta.new_version.as_deref().unwrap_or_default()),
            _ => SortKey::text(&delta.name),
        });
    let cve_table = use_table();
    let cve_total = diff.cve_deltas.len();
    let cves = cve_table.arrange(&diff.cve_deltas, |delta, column| match column {
        "status" => SortKey::text(delta.status.wire_name()),
        // Worst first, as `Severity` is declared, not the alphabet's order.
        "severity" => SortKey::number(
            delta
                .severity
                .as_deref()
                .map(|s| vectispire_contracts::issue::Severity::lenient(Some(s)) as i64),
        ),
        "package" => SortKey::text(delta.package_name.as_deref().unwrap_or_default()),
        _ => SortKey::text(&delta.cve_id),
    });
    rsx! {
        p { {fill(Words::DiffFigures.get(l), &[
            ("from", &diff.from_version), ("to", &diff.to_version),
            ("added", &diff.added_count.to_string()), ("removed", &diff.removed_count.to_string()),
            ("version", &diff.version_changed_count.to_string()), ("licence", &diff.license_changed_count.to_string()),
            ("introduced", &diff.introduced_cve_count.to_string()), ("resolved", &diff.resolved_cve_count.to_string()),
        ])} }
        if !diff.component_deltas.is_empty() {
            table {
                thead { tr {
                    SortHeader { table: component_table, column: "component", label: Words::ColComponent.get(l) }
                    SortHeader { table: component_table, column: "change", label: Words::ColChange.get(l) }
                    SortHeader { table: component_table, column: "old", label: Words::ColOld.get(l) }
                    SortHeader { table: component_table, column: "new", label: Words::ColNew.get(l) }
                    th { {Words::ColLicence.get(l)} }
                } }
                tbody {
                    for (index, delta) in components.iter().enumerate() {
                        tr { key: "{index}",
                            td { "{delta.name}" }
                            td { {delta.change_type.wire_name()} }
                            td { {optional(delta.old_version.as_deref())} }
                            td { {optional(delta.new_version.as_deref())} }
                            td { {format!("{} → {}", optional(delta.old_license.as_deref()), optional(delta.new_license.as_deref()))} }
                        }
                    }
                }
            }
            TablePager { lang: l, table: component_table, total: component_total }
        }
        if !diff.cve_deltas.is_empty() {
            table {
                thead { tr {
                    SortHeader { table: cve_table, column: "identifier", label: Words::ColIdentifier.get(l) }
                    SortHeader { table: cve_table, column: "status", label: Words::ColStatus.get(l) }
                    SortHeader { table: cve_table, column: "severity", label: Words::ColSeverity.get(l) }
                    SortHeader { table: cve_table, column: "package", label: Words::ColPackage.get(l) }
                } }
                tbody {
                    for (index, delta) in cves.iter().enumerate() {
                        tr { key: "{index}",
                            td { "{delta.cve_id}" }
                            td { {delta.status.wire_name()} }
                            td { {optional(delta.severity.as_deref())} }
                            td { {optional(delta.package_name.as_deref())} }
                        }
                    }
                }
            }
            TablePager { lang: l, table: cve_table, total: cve_total }
        }
    }
}

fn number(text: &str) -> Option<i64> {
    text.trim().parse().ok()
}

#[component]
pub fn ComponentInventory() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut name = use_signal(String::new);
    let mut version = use_signal(String::new);
    let mut versions = use_signal(Vec::<String>::new);
    let mut results = use_signal(|| None::<Result<SearchResults, String>>);
    let mut repository = use_signal(String::new);
    let mut from = use_signal(String::new);
    let mut to = use_signal(String::new);
    let mut diff = use_signal(|| None::<Result<SbomDiff, String>>);

    let find = {
        let api = api.clone();
        move || {
            let api = api.clone();
            spawn(async move {
                let found = api.component_search(&token(), &name(), &version()).await;
                results.set(Some(found.map_err(|f| refusal(l, &f))));
                // A hint, not content: the versions only fill the field's `datalist`. A failed read offers
                // none, and the search's own answer above says whether the server was reached.
                versions.set(
                    api.component_versions(&token(), &name())
                        .await
                        .unwrap_or_default(),
                );
            });
        }
    };
    let search = {
        let find = find.clone();
        move |event: FormEvent| {
            event.prevent_default();
            find();
        }
    };
    // A name in the overview is a search for it: the question it raises is where it is shipped.
    let look_up = {
        let find = find.clone();
        move |component: String| {
            name.set(component);
            version.set(String::new());
            find();
        }
    };
    let summary = use_api(|api, token| async move { api.inventory_summary(&token).await });
    let latest = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            let Some(id) = number(&repository()) else {
                return;
            };
            spawn(async move {
                diff.set(Some(
                    api.sbom_diff_latest(&token(), id)
                        .await
                        .map_err(|f| refusal(l, &f)),
                ));
            });
        }
    };
    let compare = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            let (Some(a), Some(b)) = (number(&from()), number(&to())) else {
                return;
            };
            spawn(async move {
                diff.set(Some(
                    api.sbom_diff(&token(), a, b)
                        .await
                        .map_err(|f| refusal(l, &f)),
                ));
            });
        }
    };

    // The repositories by name, for the comparison: a list that fails leaves the number to type.
    let repositories = use_api(|api, token| async move { api.repositories(&token).await });
    let named: Vec<(i64, String)> = repositories
        .loaded()
        .map(|found| found.into_iter().map(|r| (r.id, r.display_name)).collect())
        .unwrap_or_default();
    rsx! {
        section { class: "inventory",
            div { class: "page-head",
                div {
                    h1 { {Words::InventoryTitle.get(l)} }
                    p { class: "subtitle", {Words::InventorySubtitle.get(l)} }
                }
            }
            {summary.loaded().map(|found| rsx! { InventoryFigures { lang: l, summary: found } })}
            section { class: "card",
                form { class: "search-bar", role: "search", onsubmit: search,
                    label { class: "grow", {Words::InventoryName.get(l)}
                        input { r#type: "search", value: "{name}", required: true, maxlength: 500, oninput: move |e| name.set(e.value()) } }
                    label { {Words::InventoryVersion.get(l)}
                        input { value: "{version}", list: "component-versions", maxlength: 500, oninput: move |e| version.set(e.value()) }
                        datalist { id: "component-versions",
                            for v in versions() { option { key: "{v}", value: "{v}" } }
                        }
                    }
                    button { r#type: "submit", {Words::Search.get(l)} }
                }
                {answered(results().as_ref(), |found| rsx! { OccurrenceTable { lang: l, results: found.clone() } })}
            }
            div { class: if diff().is_some() { "inventory-overview compared" } else { "inventory-overview" },
            {summary.loaded().map(|found| rsx! { WidestComponents { lang: l, widest: found.widest, on_pick: look_up.clone() } })}
            section { class: "card inventory-diff",
                h2 { {Words::DiffTitle.get(l)} }
                p { class: "hint", {Words::DiffHint.get(l)} }
                div { class: "search-bar",
                    label { {Words::DiffRepository.get(l)}
                        if named.is_empty() {
                            input { inputmode: "numeric", value: "{repository}", oninput: move |e| repository.set(e.value()) }
                        } else {
                            select { onchange: move |e| repository.set(e.value()),
                                option { value: "", selected: repository().is_empty(), "—" }
                                for (id, label) in named.iter() {
                                    option { key: "{id}", value: "{id}", selected: repository() == id.to_string(), "{label}" }
                                }
                            }
                        }
                    }
                    button { r#type: "button", class: "secondary", onclick: latest, {Words::DiffLatest.get(l)} }
                }
                p { class: "rule-or", {Words::DiffOrByNumber.get(l)} }
                div { class: "search-bar",
                    label { {Words::DiffFrom.get(l)} input { inputmode: "numeric", value: "{from}", oninput: move |e| from.set(e.value()) } }
                    label { {Words::DiffTo.get(l)} input { inputmode: "numeric", value: "{to}", oninput: move |e| to.set(e.value()) } }
                    button { r#type: "button", class: "secondary", onclick: compare, {Words::DiffCompare.get(l)} }
                }
                {answered(diff().as_ref(), |found| rsx! { SbomDiffView { lang: l, diff: found.clone() } })}
            }
            }
        }
    }
}

/// The estate's inventory in four figures, before anything is searched.
#[component]
fn InventoryFigures(lang: Lang, summary: InventorySummary) -> Element {
    let l = lang;
    rsx! {
        div { class: "kpis inventory-kpis",
            div { class: "card kpi",
                span { class: "kpi-label", {Words::InventoryKpiComponents.get(l)} }
                span { class: "kpi-value", "{summary.components}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::InventoryKpiTargets.get(l)} }
                span { class: "kpi-value", "{summary.targets_with_inventory}" span { class: "kpi-of", " / {summary.targets}" } }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::InventoryKpiVulnerable.get(l)} }
                span { class: if summary.vulnerable > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{summary.vulnerable}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::InventoryKpiSeveralVersions.get(l)} }
                span { class: if summary.several_versions > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{summary.several_versions}" }
            }
        }
    }
}

/// The names carried by the most targets; a click searches for one.
#[component]
fn WidestComponents(
    lang: Lang,
    widest: Vec<WidestComponent>,
    on_pick: EventHandler<String>,
) -> Element {
    let l = lang;
    rsx! {
        section { class: "card flush inventory-widest",
            h2 { {Words::InventoryWidestTitle.get(l)} }
            if widest.is_empty() {
                p { class: "muted", {Words::InventoryWidestNone.get(l)} }
            } else {
                table {
                    thead { tr {
                        th { class: "grow", {Words::InventoryColComponent.get(l)} }
                        th { class: "num", {Words::InventoryColVersions.get(l)} }
                        th { class: "num", {Words::InventoryColTargets.get(l)} }
                        th { span { class: "visually-hidden", {Words::InventoryColVulnerable.get(l)} } }
                    } }
                    tbody {
                        for row in widest {
                            tr { key: "{row.name}",
                                td { class: "grow",
                                    button { r#type: "button", class: "link",
                                        onclick: { let name = row.name.clone(); move |_| on_pick.call(name.clone()) },
                                        code { "{row.name}" } } }
                                td { class: "num", "{row.versions}" }
                                td { class: "num", "{row.targets}" }
                                td {
                                    if row.vulnerable_versions > 0 {
                                        span { class: "tag severity-high",
                                            {fill(Words::InventoryVulnerableVersions.get(l), &[("count", &row.vulnerable_versions.to_string())])} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// --------------------------------------------------------------------------------------- blast radius

/// One identifier's issues on one target of a blast radius.
fn blast_filter(
    target: &vectispire_contracts::blast_radius::TargetImpact,
    cve: &str,
) -> BacklogFilter {
    use vectispire_contracts::blast_radius::TargetType;
    let id = Some(target.target_id);
    BacklogFilter {
        identifier: Some(cve.to_owned()),
        repository_id: id.filter(|_| target.target_kind == TargetType::Repository),
        container_id: id.filter(|_| target.target_kind == TargetType::Container),
        ..BacklogFilter::default()
    }
}

/// A CVSS as a tag, tinted by its band; none when the package carries no CVE — a zero there is no score.
fn cvss_tag(cvss: f64, cves: usize) -> Element {
    if cves == 0 {
        return rsx! { span { class: "muted", "\u{2014}" } };
    }
    let band = if cvss >= 9.0 {
        0
    } else if cvss >= 7.0 {
        1
    } else if cvss >= 4.0 {
        2
    } else {
        3
    };
    rsx! { span { class: "tag tier-{band}", "{cvss:.1}" } }
}

/// A score out of a hundred, as a bar beside its number.
fn score_bar(score: i32) -> Element {
    let width = score.clamp(0, 100);
    rsx! {
        span { class: "score-cell",
            svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
                rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
                rect { class: "grow", x: "0", y: "0", width: "{width}", height: "6", rx: "3" } }
            span { class: "num", "{score}" } }
    }
}

/// A blast radius — a pure component: the query and its four figures, then one line a target reached.
#[component]
pub fn BlastReportView(
    lang: Lang,
    report: BlastRadiusReport,
    #[props(default)] on_clear: Option<EventHandler<()>>,
) -> Element {
    use vectispire_contracts::blast_radius::{QueryType, TargetType};
    let l = lang;
    let table = use_table();
    let total = report.targets.len();
    let targets = table.arrange(&report.targets, |row, column| match column {
        "package" => SortKey::text(&format!("{} {}", row.package_name, row.package_version)),
        "direct" => yes_first(Some(row.direct)),
        "cves" => count(row.cves.len()),
        "source" => SortKey::text(&row.source_file),
        _ => SortKey::text(&row.target_name),
    });
    let kind = match report.query_type {
        QueryType::Cve => Words::BlastKindCve,
        QueryType::Package => Words::BlastKindPackage,
    };
    rsx! {
        div { class: "card blast-query",
            code { "{report.query}" }
            span { class: "tag tier-2", {kind.get(l)} }
            span { class: "muted", {fill(Words::BlastScoreOf.get(l), &[("score", &report.blast_radius_score.to_string())])} }
            if let Some(clear) = on_clear {
                button { r#type: "button", class: "secondary", onclick: move |_| clear.call(()), {Words::BlastClear.get(l)} }
            }
        }
        div { class: "kpis",
            div { class: "card kpi", p { class: "kpi-label", {Words::BlastKpiTargets.get(l)} } p { class: "kpi-value", "{report.total_targets_affected}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::BlastKpiUses.get(l)} }
                p { class: "kpi-value", "{report.direct_usages}" span { class: "kpi-of", " \u{b7} {report.transitive_usages}" } } }
            div { class: "card kpi", p { class: "kpi-label", {Words::BlastKpiCves.get(l)} }
                p { class: if report.total_associated_cves > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{report.total_associated_cves}" } }
            div { class: "card kpi", p { class: "kpi-label", {Words::BlastKpiScore.get(l)} } p { class: "kpi-value", "{report.blast_radius_score}" } }
        }
        if report.truncated {
            p { class: "hint", role: "status", {fill(Words::BlastTruncated.get(l), &[("count", &vectispire_contracts::blast_radius::MAX_FINDINGS.to_string())])} }
        }
        if report.targets.is_empty() { p { class: "muted", {Words::Nothing.get(l)} } } else {
        div { class: "table-scroll",
        table { class: "reach",
            thead { tr {
                SortHeader { table, column: "target", label: Words::ColTarget.get(l), class: "grow" }
                SortHeader { table, column: "package", label: Words::ColPackageVersion.get(l), class: "package" }
                SortHeader { table, column: "direct", label: Words::ColUse.get(l), class: "use" }
                SortHeader { table, column: "cves", label: Words::ColCves.get(l), class: "cves" }
                SortHeader { table, column: "source", label: Words::ColSourceFile.get(l), class: "source" }
            } }
            tbody {
                for (index, target) in targets.iter().enumerate() {
                    tr { key: "{index}",
                        td { class: "what",
                            strong { "{target.target_name}" }
                            small { class: "muted",
                                {match target.target_kind { TargetType::Repository => Words::BlastRepository, TargetType::Container => Words::BlastImage }.get(l)}
                                if !target.target_context.is_empty() { " \u{b7} {target.target_context}" } } }
                        td { class: "package", code { "{target.package_name} {target.package_version}" } }
                        td { class: "use",
                            if target.direct { span { class: "tag tier-0", {Words::ColDirect.get(l)} } }
                            else { span { class: "tag tier-3", {Words::BlastTransitive.get(l)} } } }
                        td { class: "cves",
                            if target.cves.is_empty() { span { class: "muted", "\u{2014}" } }
                            // Each identifier opens its issues on this target, matched exactly.
                            for cve in target.cves.iter() {
                                BacklogLink { key: "{cve}", filter: blast_filter(target, cve), class: "cve-chip".to_owned(),
                                    label: FilterWords::IssuesOfIdentifier.get(l).to_owned(),
                                    "{cve}" }
                            } }
                        td { class: "source", title: "{target.source_file}", small { class: "muted", "{target.source_file}" } }
                    }
                }
            }
        }
        }
        TablePager { lang: l, table, total }
        }
    }
}

/// The packages reaching the most — a pure component. `on_explore`, when given, makes each package's name the
/// question asked of the radius.
#[component]
pub fn TopImpactTable(
    lang: Lang,
    rows: Vec<TopImpactPackage>,
    #[props(default)] on_explore: Option<EventHandler<String>>,
) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let rows = table.arrange(&rows, |row, column| match column {
        "targets" => count(row.affected_targets_count),
        "cves" => count(row.total_cves),
        "cvss" => SortKey::decimal((row.total_cves > 0).then_some(row.max_cvss)),
        "score" => SortKey::number(Some(-i64::from(row.blast_radius_score))),
        _ => SortKey::text(&row.package_name),
    });
    rsx! {
        if rows.is_empty() { p { {Words::Nothing.get(l)} } } else {
            div { class: "table-scroll",
            table { class: "top-impact",
                thead { tr {
                    SortHeader { table, column: "package", label: Words::ColPackage.get(l) }
                    SortHeader { table, column: "targets", label: Words::ColTargets.get(l), class: "num" }
                    SortHeader { table, column: "cves", label: Words::ColCves.get(l), class: "num" }
                    SortHeader { table, column: "cvss", label: Words::ColMaxCvss.get(l), class: "cvss" }
                    SortHeader { table, column: "score", label: Words::ColScore.get(l), class: "score" }
                } }
                tbody {
                    for (index, row) in rows.iter().enumerate() {
                        tr { key: "{index}",
                            td { class: "what",
                                match on_explore {
                                    Some(explore) => {
                                        let name = row.package_name.clone();
                                        rsx! { button { r#type: "button", class: "link-button", aria_describedby: "explore-hint",
                                            onclick: move |_| explore.call(name.clone()), code { "{row.package_name}" } } }
                                    }
                                    None => rsx! { code { "{row.package_name}" } },
                                }
                                " " span { class: "eco", "{row.ecosystem}" } }
                            td { class: "num", "{row.affected_targets_count}" }
                            td { class: if row.total_cves == 0 { "num muted" } else { "num" }, "{row.total_cves}" }
                            td { class: "cvss", {cvss_tag(row.max_cvss, row.total_cves)} }
                            td { class: "score", {score_bar(row.blast_radius_score)} }
                        }
                    }
                }
            }
            }
            TablePager { lang: l, table, total }
        }
    }
}

#[component]
pub fn BlastRadius() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let mut query = use_signal(String::new);
    let mut report = use_signal(|| None::<Result<BlastRadiusReport, String>>);
    let top = use_api(move |api, token| async move { api.top_impact(&token).await });
    // One way in for the form, an example and a package of the ranking: the text is put in the field, so that
    // the reader sees what was asked.
    let run = move |text: String| {
        let api = api.clone();
        query.set(text.clone());
        spawn(async move {
            report.set(Some(
                api.blast_radius(&token(), &text)
                    .await
                    .map_err(|f| failure_text(l, &f)),
            ));
        });
    };
    let examples = ["CVE-2021-44228", "log4j-core", "pkg:npm/lodash"];
    rsx! {
        section {
            h1 { {Words::BlastTitle.get(l)} }
            p { class: "subtitle", {Words::BlastSubtitle.get(l)} }
            form { class: "blast-search",
                onsubmit: { let mut run = run.clone(); move |event: FormEvent| { event.prevent_default(); run(query()); } },
                input { value: "{query}", maxlength: 500, required: true, aria_label: Words::BlastQuery.get(l),
                    placeholder: Words::BlastPlaceholder.get(l), oninput: move |e| query.set(e.value()) }
                button { r#type: "submit", {Words::BlastExplore.get(l)} }
            }
            div { class: "examples",
                span { class: "muted", {Words::BlastExamples.get(l)} }
                for example in examples {
                    button { key: "{example}", r#type: "button", class: "chip",
                        onclick: { let mut run = run.clone(); move |_| run(example.to_owned()) }, code { "{example}" } }
                }
            }
            {answered(report().as_ref(), |found| rsx! {
                BlastReportView { lang: l, report: found.clone(),
                    on_clear: move |()| { report.set(None); query.set(String::new()); } }
            })}
            h2 { {Words::TopImpactTitle.get(l)} }
            // Said once, and read after each package's own name: a title on every button would name them all alike.
            p { id: "explore-hint", class: "hint", {Words::BlastExploreThis.get(l)} }
            {Loaded::of(l, top).show(|rows| rsx! { TopImpactTable { lang: l, rows: rows.clone(), on_explore: { let mut run = run.clone(); move |name: String| run(name) } } })}
        }
    }
}

// ------------------------------------------------------------------------------------- attack surface

/// The endpoints' table. A component, not a function, so that each of the screen's two tables keeps its own
/// order and page. A repository reads by its name where the list could be read, and opens its API surface.
#[component]
fn EndpointTable(lang: Lang, rows: Vec<EndpointView>, names: Vec<(i64, String)>) -> Element {
    let l = lang;
    let table = use_table();
    let total = rows.len();
    let name = |id: Option<i64>| {
        id.map(|id| {
            names
                .iter()
                .find(|(known, _)| *known == id)
                .map_or_else(|| format!("#{id}"), |(_, name)| name.clone())
        })
        .unwrap_or_default()
    };
    let rows = table.arrange(&rows, |row, column| match column {
        "method" => SortKey::text(&row.method),
        "path" => SortKey::text(&row.path),
        "auth" => yes_first(Some(row.auth_required)),
        "visibility" => SortKey::text(&row.visibility),
        _ => SortKey::text(&name(row.repository_id)),
    });
    rsx! {
        div { class: "table-scroll",
        table { class: "endpoints surface",
            thead { tr {
                SortHeader { table, column: "repository", label: Words::ColRepository.get(l), class: "repository" }
                SortHeader { table, column: "method", label: Words::ColMethod.get(l), class: "method" }
                SortHeader { table, column: "path", label: Words::ColPath.get(l) }
                SortHeader { table, column: "auth", label: Words::ColAuth.get(l), class: "auth" }
                SortHeader { table, column: "visibility", label: Words::ColVisibility.get(l), class: "visibility" }
            } }
            tbody {
                for (index, endpoint) in rows.iter().enumerate() {
                    tr { key: "{index}",
                        td { class: "repository",
                            if let Some(id) = endpoint.repository_id {
                                super::RouteLink { to: Route::RepositoryApisPage { id }, {name(Some(id))} }
                            }
                        }
                        td { class: "method", span { class: "tag {super::repository_apis::method_tint(&endpoint.method)}", "{endpoint.method}" } }
                        td { class: "what", code { "{endpoint.path}" }
                            if let Some(file) = &endpoint.file_path {
                                small { class: "muted", "{file}" {endpoint.line_number.map(|n| format!(":{n}")).unwrap_or_default()} } } }
                        td { class: "auth",
                            if endpoint.auth_required { span { class: "tag verdict-passing", {Words::Yes.get(l)} } }
                            else { span { class: "tag verdict-failing", {Words::No.get(l)} } } }
                        td { class: "visibility", span { class: "tag", "{endpoint.visibility}" } }
                    }
                }
            }
        }
        }
        TablePager { lang: l, table, total }
    }
}

/// The estate's API surface — a pure component.
#[component]
pub fn SurfaceView(
    lang: Lang,
    surface: GlobalAttackSurface,
    /// The repositories' names, where the list could be read: a number otherwise.
    #[props(default)]
    names: Vec<(i64, String)>,
) -> Element {
    let l = lang;
    let mut filter = use_signal(super::EndpointFilter::default);
    let shown = super::filter_endpoints(&surface.all_endpoints, &filter.read());
    let s = surface.summary;
    let figure = |label: &'static str, value: usize, tint: &'static str| {
        rsx! {
            div { class: "card kpi",
                p { class: "kpi-label", "{label}" }
                p { class: if value > 0 && !tint.is_empty() { "kpi-value {tint}" } else { "kpi-value" }, "{value}" }
            }
        }
    };
    rsx! {
        p { class: "visually-hidden", {fill(Words::SurfaceFigures.get(l), &[
            ("total", &s.total_endpoints.to_string()), ("public", &s.public_endpoints.to_string()),
            ("internal", &s.internal_endpoints.to_string()), ("unauthenticated", &s.unauthenticated_endpoints.to_string()),
            ("sensitive", &s.sensitive_unprotected_endpoints.to_string()),
        ])} }
        div { class: "kpis", "aria-hidden": "true",
            {figure(Words::SurfaceKpiTotal.get(l), s.total_endpoints, "")}
            {figure(Words::SurfaceKpiPublic.get(l), s.public_endpoints, "")}
            {figure(Words::SurfaceKpiInternal.get(l), s.internal_endpoints, "")}
            {figure(Words::SurfaceKpiUnauthenticated.get(l), s.unauthenticated_endpoints, "warning-ink")}
            {figure(Words::SurfaceKpiSensitive.get(l), s.sensitive_unprotected_endpoints, "danger-ink")}
        }
        if !surface.frameworks.is_empty() {
            p { class: "surface-frameworks muted", {Words::SurfaceFrameworksLabel.get(l)} " "
                for framework in surface.frameworks.iter() { span { key: "{framework}", class: "tag", "{framework}" } " " } }
        }
        section { class: "card",
            h2 { {Words::SurfaceHighRisk.get(l)} }
            if surface.high_risk_endpoints.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } }
            else { EndpointTable { lang: l, rows: surface.high_risk_endpoints.clone(), names: names.clone() } }
        }
        // Every route, narrowed by the reader: the high-risk table above answers "what first", this one "where is
        // that route" — a search and three filters over what the server already sent, never a second request.
        section { class: "card",
            h2 { {ProjectWords::SurfaceAllTitle.get(l)} }
            super::EndpointFilterBar { lang: l, filter: filter(), shown: shown.len(), total: surface.all_endpoints.len(),
                on_change: move |f| filter.set(f) }
            if !shown.is_empty() { EndpointTable { lang: l, rows: shown, names: names.clone() } }
        }
    }
}

#[component]
pub fn AttackSurface() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let leads = session()
        .map(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let mut confirming = use_signal(|| false);
    let mut notice = use_signal(|| None::<String>);
    let mut surface = use_api(move |api, token| async move { api.attack_surface(&token).await });
    let purge = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            spawn(async move {
                match api.purge_attack_surface(&token()).await {
                    Ok(()) => notice.set(Some(Words::SurfacePurged.get(l).to_owned())),
                    Err(failure) => notice.set(Some(failure_text(l, &failure))),
                }
                confirming.set(false);
                surface.restart();
            });
        }
    };
    // The repositories' names, as the reader sees them: a list that fails leaves the numbers.
    let repositories = use_api(|api, token| async move { api.repositories(&token).await });
    let names: Vec<(i64, String)> = repositories
        .loaded()
        .map(|found| found.into_iter().map(|r| (r.id, r.display_name)).collect())
        .unwrap_or_default();
    rsx! {
        section { class: "attack-surface",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::SurfaceTitle.get(l)} }
                    p { class: "subtitle", {Words::SurfaceSubtitle.get(l)} }
                }
                if leads && !confirming() {
                    div { class: "head-actions",
                        button { r#type: "button", class: "danger", onclick: move |_| confirming.set(true), {Words::SurfacePurge.get(l)} }
                    }
                }
            }
            if leads && confirming() {
                div { class: "notice", role: "alert",
                    p { {Words::SurfacePurgeConfirm.get(l)} }
                    div { class: "actions",
                        button { r#type: "button", class: "secondary", onclick: move |_| confirming.set(false), {Words::No.get(l)} }
                        button { r#type: "button", class: "danger", onclick: purge, {Words::SurfacePurge.get(l)} }
                    }
                }
            }
            if let Some(message) = notice() { p { role: "status", "{message}" } }
            {Loaded::of(l, surface).show(|found| rsx! { SurfaceView { lang: l, surface: found.clone(), names: names.clone() } })}
        }
    }
}

// --------------------------------------------------------------------------------------- attack paths

/// The nodes a reader keeps when asking for the critical paths only: an endpoint or a component that cannot be
/// exploited is hidden, the ingress, the secrets and the data stores stay — they are what a path leads to — as in
/// Angular. The paths not directly exploitable go too, so that what remains reads as one answer.
#[must_use]
pub fn critical_nodes(
    graph: &AttackPathGraph,
    critical_only: bool,
) -> (Vec<Node>, Vec<AttackPath>) {
    if !critical_only {
        return (graph.nodes.clone(), graph.attack_paths.clone());
    }
    let nodes = graph
        .nodes
        .iter()
        .filter(|n| {
            n.exploitable
                || !matches!(
                    n.kind,
                    NodeType::ApiEndpoint | NodeType::VulnerableComponent
                )
        })
        .cloned()
        .collect();
    let paths = graph
        .attack_paths
        .iter()
        .filter(|p| p.directly_exploitable)
        .cloned()
        .collect();
    (nodes, paths)
}

fn kind_words(kind: NodeType) -> ProjectWords {
    match kind {
        NodeType::InternetIngress => ProjectWords::KindIngress,
        NodeType::ApiEndpoint => ProjectWords::KindEndpoint,
        NodeType::VulnerableComponent => ProjectWords::KindComponent,
        NodeType::Secret => ProjectWords::KindSecret,
        NodeType::Database => ProjectWords::KindDatabase,
    }
}

/// The order the screen reads a graph in: from where an attacker comes in to what they reach.
const KIND_ORDER: [NodeType; 5] = [
    NodeType::InternetIngress,
    NodeType::ApiEndpoint,
    NodeType::VulnerableComponent,
    NodeType::Secret,
    NodeType::Database,
];

/// A risk score's tint: what a reader should look at first reads red.
fn risk_tint(score: impl Into<f64>) -> &'static str {
    let score = score.into();
    if score >= 70.0 {
        "tag severity-critical"
    } else if score >= 40.0 {
        "tag severity-medium"
    } else {
        "tag verdict-passing"
    }
}

/// One repository's attack paths — a pure component. Every word of a node is the screen's, from its note.
///
/// Angular drew the graph; here **each path is drawn as the chain of nodes it crosses**, from the ingress to what
/// it reaches, its sentence under it. Its focus marks those nodes in the list beside (`aria-current`, so a
/// screen reader hears it as well as one sees it), and a node — in a chain or in the list — opens its detail:
/// the classification, the severity and the metadata the scan recorded.
#[component]
pub fn AttackPathCard(
    lang: Lang,
    graph: AttackPathGraph,
    #[props(default)] critical_only: bool,
) -> Element {
    let l = lang;
    let mut focused = use_signal(|| None::<String>);
    let mut inspected = use_signal(|| None::<String>);
    let (nodes, paths) = critical_nodes(&graph, critical_only);
    let on_path: Vec<String> = focused()
        .and_then(|id| {
            graph
                .attack_paths
                .iter()
                .find(|p| p.id == id)
                .map(|p| p.node_ids.clone())
        })
        .unwrap_or_default();
    let chip_class = |node: &Node, lit: bool| {
        let mut class = format!("node sev-{}", node.severity.to_ascii_lowercase());
        if node.exploitable {
            class.push_str(" exploitable");
        }
        if lit {
            class.push_str(" on-path");
        }
        class
    };
    let detail = inspected().and_then(|id| graph.nodes.iter().find(|n| n.id == id).cloned());
    rsx! {
        article { class: "card attack-card",
            div { class: "attack-head",
                h2 { "{graph.target_name}" }
                p {
                    span { class: risk_tint(graph.risk_score), {fill(Words::PathsRisk.get(l), &[("score", &graph.risk_score.to_string())])} }
                    " "
                    span { class: "muted", {fill(Words::PathsCriticalOf.get(l), &[
                        ("critical", &graph.critical_exploitable_paths.to_string()),
                        ("total", &graph.total_paths.to_string()),
                    ])} }
                }
            }
            p { class: "visually-hidden", {fill(Words::PathsFigures.get(l), &[
                ("score", &graph.risk_score.to_string()),
                ("critical", &graph.critical_exploitable_paths.to_string()),
                ("total", &graph.total_paths.to_string()),
            ])} }
            div { class: "attack-grid",
                div { class: "attack-paths",
                    if paths.is_empty() { p { class: "empty", {Words::Nothing.get(l)} } }
                    for path in paths.iter() {
                        div { key: "{path.id}", class: if path.directly_exploitable { "attack-path critical" } else { "attack-path" },
                            if !path.node_ids.is_empty() {
                                ol { class: "chain",
                                    for id in path.node_ids.iter() {
                                        if let Some(node) = graph.nodes.iter().find(|n| &n.id == id) {
                                            li { key: "{id}",
                                                button { r#type: "button", class: chip_class(node, false),
                                                    title: words::note(node.note).get(l),
                                                    onclick: {
                                                        let id = node.id.clone();
                                                        move |_| inspected.set(if inspected() == Some(id.clone()) { None } else { Some(id.clone()) })
                                                    },
                                                    "{node.label}" }
                                            }
                                        }
                                    }
                                }
                            }
                            p {
                                {
                                    let pairs: Vec<(&str, &str)> = path.params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                                    fill(words::scenario(path.scenario).get(l), &pairs)
                                }
                                if path.directly_exploitable { " " span { class: "tag severity-critical", {ProjectWords::DirectlyExploitable.get(l)} } }
                                if !path.node_ids.is_empty() {
                                    " "
                                    button { r#type: "button", class: "link",
                                        aria_pressed: if focused() == Some(path.id.clone()) { "true" } else { "false" },
                                        title: ProjectWords::AriaFocus.get(l),
                                        onclick: {
                                            let id = path.id.clone();
                                            move |_| focused.set(if focused() == Some(id.clone()) { None } else { Some(id.clone()) })
                                        },
                                        {if focused() == Some(path.id.clone()) { ProjectWords::Unfocus } else { ProjectWords::Focus }.get(l)}
                                    }
                                }
                            }
                        }
                    }
                }
                aside { class: "attack-nodes",
                    p { class: "hint", {fill(Words::PathsNodes.get(l), &[("count", &nodes.len().to_string())])} }
                    for kind in KIND_ORDER {
                        if nodes.iter().any(|n| n.kind == kind) {
                            h3 { key: "{kind:?}", {kind_words(kind).get(l)} }
                            ul { class: "path-nodes",
                                for node in nodes.iter().filter(|n| n.kind == kind) {
                                    li { key: "{node.id}",
                                        aria_current: if on_path.contains(&node.id) { "true" } else { "false" },
                                        button { r#type: "button", class: chip_class(node, on_path.contains(&node.id)),
                                            aria_expanded: if inspected() == Some(node.id.clone()) { "true" } else { "false" },
                                            aria_label: fill(ProjectWords::AriaInspect.get(l), &[("label", &node.label)]),
                                            onclick: {
                                                let id = node.id.clone();
                                                move |_| inspected.set(if inspected() == Some(id.clone()) { None } else { Some(id.clone()) })
                                            },
                                            "{node.label}" }
                                        small { class: "muted", {words::note(node.note).get(l)} }
                                        if on_path.contains(&node.id) { span { class: "visually-hidden", {ProjectWords::OnPath.get(l)} } }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(node) = detail {
                        div { class: "node-detail", role: "group", aria_label: ProjectWords::NodeDetails.get(l),
                            h3 { "{node.label}" }
                            dl { class: "provenance",
                                dt { {ProjectWords::NodeKind.get(l)} } dd { {kind_words(node.kind).get(l)} }
                                dt { {ProjectWords::NodeSeverity.get(l)} } dd { "{node.severity}" }
                                dt { {ProjectWords::Classification.get(l)} } dd { {words::note(node.note).get(l)} }
                                dt { {ProjectWords::DirectlyExploitable.get(l)} }
                                dd { {if node.exploitable { Words::Yes.get(l) } else { Words::No.get(l) }} }
                            }
                            p { {ProjectWords::Metadata.get(l)} }
                            if node.metadata.is_empty() {
                                p { class: "muted", {ProjectWords::NoMetadata.get(l)} }
                            } else {
                                dl { class: "provenance",
                                    for (key, value) in node.metadata.iter() {
                                        dt { key: "{key}", "{key}" } dd { "{value}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn AttackPaths() -> Element {
    let l = use_lang()();
    let mut page = use_signal(|| 0_u32);
    let mut critical_only = use_signal(|| false);
    let graphs = use_api(move |api, token| {
        let offset = page() * PAGE;
        async move { api.attack_paths(&token, PAGE, offset).await }
    });
    let full = graphs
        .read()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .is_some_and(|g| g.len() == PAGE as usize);
    rsx! {
        section { class: "attack-paths-page",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::PathsTitle.get(l)} }
                    p { class: "subtitle", {Words::PathsSubtitle.get(l)} }
                }
                label { class: "switch",
                    input { r#type: "checkbox", checked: critical_only(), onchange: move |e| critical_only.set(e.checked()) }
                    " " {ProjectWords::CriticalOnly.get(l)}
                }
            }
            {Loaded::of(l, graphs).show(|found| rsx! {
                if found.is_empty() { p { {Words::Nothing.get(l)} } }
                for graph in found.iter() { AttackPathCard { key: "{graph.target_id}", lang: l, graph: graph.clone(), critical_only: critical_only() } }
            })}
            nav { class: "pager",
                button { r#type: "button", disabled: page() == 0, onclick: move |_| page -= 1, {Words::Previous.get(l)} }
                button { r#type: "button", disabled: !full, onclick: move |_| page += 1, {Words::Next.get(l)} }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------- history

/// A repository's address without its scheme, host or `.git`: `payments/checkout-api`. The full address stays
/// in the title, for whoever needs it.
fn short_path(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest.split_once('/').map_or(rest, |(_, path)| path);
    let path = path.trim_end_matches('/');
    path.strip_suffix(".git").unwrap_or(path).to_owned()
}

/// Who or what moved a decision, in the reader's words; one this interface does not know, as sent.
fn origin_word(l: Lang, origin: Option<&str>) -> String {
    match origin {
        Some("manual") => Words::OriginManual.get(l).to_owned(),
        Some("expiry") => Words::OriginExpiry.get(l).to_owned(),
        Some("rule") => Words::OriginRule.get(l).to_owned(),
        Some("bulk") => Words::OriginBulk.get(l).to_owned(),
        Some("approval") => Words::OriginApproval.get(l).to_owned(),
        Some(other) => other.to_owned(),
        None => "—".to_owned(),
    }
}

/// The repositories' trail — a pure component: one line a repository, its counts right-aligned.
#[component]
pub fn HistoryTable(
    lang: Lang,
    rows: Vec<RepositoryHistory>,
    /// Now, for "4 h ago"; the tests give a fixed one.
    #[props(default)]
    now: Option<vectispire_kernel::instant::Instant>,
) -> Element {
    let l = lang;
    let now = now.or_else(crate::page::now);
    rsx! {
        if rows.is_empty() { p { {Words::Nothing.get(l)} } } else {
            div { class: "table-scroll",
            table { class: "trail-list",
                thead { tr {
                    th { {Words::ColRepository.get(l)} }
                    th { class: "version", {Words::ColVersion.get(l)} }
                    th { class: "num", {Words::ColScans.get(l)} }
                    th { class: "last", {Words::ColLastScan.get(l)} }
                    th { class: "num", {Words::ColOpen.get(l)} }
                    th { class: "num", {Words::ColDecisions.get(l)} }
                } }
                tbody {
                    for row in rows.iter() {
                        tr { key: "{row.id}",
                            td { class: "what",
                                Link { to: Route::HistoryDossier { id: row.id }, "{row.name}" }
                                small { class: "muted", title: "{row.url}",
                                    {short_path(&row.url)}
                                    if let Some(branch) = &row.branch { " \u{b7} {branch}" } } }
                            td { class: "version",
                                match &row.version {
                                    Some(version) => rsx! { code { "{version}" } },
                                    None => rsx! { span { class: "muted", "—" } },
                                } }
                            td { class: "num", "{row.scan_count}" }
                            td { class: "last",
                                {super::approvals::ago(l, row.last_scan_at, now)}
                                if let Some(at) = row.last_scan_at { small { class: "muted", {super::words::minute(at)} } } }
                            td { class: "num", "{row.open_issues}" }
                            td { class: if row.decisions == 0 { "num muted" } else { "num" }, "{row.decisions}" }
                        }
                    }
                }
            }
            }
        }
    }
}

/// One issue's line in the trail: its severity, what it is, where it stands, and its decisions folded beneath —
/// a line with none says so in its own column rather than in a sentence under every issue.
fn trail_issue(l: Lang, issue: &ObservedIssue, seen: Option<usize>) -> Element {
    let mut beneath = vec![super::words::finding_type(l, &issue.kind)];
    match (&issue.package_name, &issue.file_path) {
        (Some(package), _) => beneath.push(match &issue.package_version {
            Some(version) => format!("{package} {version}"),
            None => package.clone(),
        }),
        (None, Some(path)) => beneath.push(path.clone()),
        (None, None) => {}
    }
    if let Some(times) = seen.filter(|n| *n > 1) {
        beneath.push(fill(Words::SeenIn.get(l), &[("n", &times.to_string())]));
    }
    let severity = issue.severity.as_deref().unwrap_or_default();
    let triage = issue.triage_status.as_deref().unwrap_or_default();
    let line = rsx! {
        span { class: "severity", span { class: "tag severity-{severity}", {super::words::severity(l, issue.severity.as_deref())} } }
        span { class: "what",
            super::RouteLink { to: Route::IssueDetail { id: issue.id },
                code { {issue.identifier.clone().unwrap_or_else(|| format!("#{}", issue.id))} } }
            small { class: "muted", {beneath.join(" \u{b7} ")} } }
        span { class: "state", span { class: "tag state-{issue.state}", {super::words::issue_state(l, &issue.state)} } }
        span { class: "triage",
            if triage.is_empty() { span { class: "muted", "—" } } else {
                span { class: "tag triage-{triage}", {super::words::triage_status(l, triage)} } } }
    };
    let count = issue.decisions.len();
    if count == 0 {
        return rsx! {
            div { class: "trail-row", {line} span { class: "decisions muted", {Words::NoDecision.get(l)} } }
        };
    }
    rsx! {
        details { class: "trail-row",
            summary {
                {line}
                span { class: "decisions",
                    {if count == 1 { Words::OneDecision.get(l).to_owned() } else { fill(Words::Decisions.get(l), &[("n", &count.to_string())]) }} }
            }
            ol { class: "events",
                for (index, decision) in issue.decisions.iter().enumerate() {
                    li { key: "{index}",
                        span { class: "when", {super::words::minute(decision.occurred_at)} }
                        span { class: "move",
                            match decision.from_status.as_deref() {
                                Some(from) => rsx! { span { class: "tag triage-{from}", {super::words::triage_status(l, from)} } " \u{2192} " },
                                None => rsx! {},
                            }
                            span { class: "tag triage-{decision.to_status}", {super::words::triage_status(l, &decision.to_status)} } }
                        span { class: "who muted",
                            {decision.actor.clone().unwrap_or_else(|| Words::DossierNobody.get(l).to_owned())}
                            " \u{b7} " {origin_word(l, decision.origin.as_deref())}
                            if let Some(comment) = decision.comment.as_deref().filter(|c| !c.trim().is_empty()) {
                                " \u{b7} " q { "{comment}" } } }
                    }
                }
            }
        }
    }
}

/// The trail's column heads, over the lines of issues.
fn trail_head(l: Lang) -> Element {
    rsx! {
        div { class: "trail-row head", "aria-hidden": "true",
            span { class: "severity", {Words::ColSeverity.get(l)} }
            span { class: "what", {Words::ColIssue.get(l)} }
            span { class: "state", {Words::ColState.get(l)} }
            span { class: "triage", {Words::ColTriage.get(l)} }
            span { class: "decisions", {Words::ColDecisions.get(l)} }
        }
    }
}

/// One repository's dossier — a pure component: by scan, the newest open and the others folded, or by issue,
/// each issue once with every decision made on it. `documents`: each completed scan offers its OpenVEX, for a
/// reader the route serves; a pending or failed scan has no findings to state anything of.
#[component]
pub fn DossierView(lang: Lang, dossier: Dossier, #[props(default)] documents: bool) -> Element {
    let l = lang;
    let mut by_issue = use_signal(|| false);
    // Each issue once, as last observed — the scans come newest first — and how many scans saw it.
    let mut issues: Vec<(ObservedIssue, usize)> = Vec::new();
    for scan in &dossier.scans {
        for issue in &scan.issues {
            match issues.iter_mut().find(|(known, _)| known.id == issue.id) {
                Some((_, seen)) => *seen += 1,
                None => issues.push((issue.clone(), 1)),
            }
        }
    }
    let rank = |issue: &ObservedIssue| {
        issue
            .severity
            .as_deref()
            .and_then(vectispire_contracts::issue::Severity::from_wire)
            .and_then(|s| {
                vectispire_contracts::issue::Severity::ALL
                    .iter()
                    .position(|k| *k == s)
            })
            .unwrap_or(usize::MAX)
    };
    issues.sort_by_key(|(issue, _)| rank(issue));
    let tabs = [
        (false, Words::TabByScan.get(l), dossier.scans.len()),
        (true, Words::TabByIssue.get(l), issues.len()),
    ];
    // The newest scan that observed something opens: a failed scan on top would open on nothing.
    let opened = dossier
        .scans
        .iter()
        .position(|scan| !scan.issues.is_empty())
        .unwrap_or(0);
    rsx! {
        div { class: "views", role: "group", aria_label: Words::HistoryTitle.get(l),
            for (which, word, count) in tabs {
                button { key: "{word}", r#type: "button", aria_pressed: if by_issue() == which { "true" } else { "false" },
                    onclick: move |_| by_issue.set(which),
                    "{word} " span { class: "count", "{count}" } }
            }
        }
        if by_issue() {
            if issues.is_empty() { p { class: "muted", {Words::DossierNoIssue.get(l)} } } else {
                div { class: "trail",
                    {trail_head(l)}
                    for (issue, seen) in issues.iter() {
                        Fragment { key: "{issue.id}", {trail_issue(l, issue, Some(*seen))} }
                    }
                }
            }
        } else {
            for run in runs(&dossier.scans) {
                if run.len() == 1 {
                    Fragment { key: "{dossier.scans[run.start].id}",
                        {scan_trail(l, &dossier.scans[run.start], run.start == opened, documents)} }
                } else {
                    {
                        let newest = &dossier.scans[run.start];
                        let oldest = &dossier.scans[run.end - 1];
                        let reason = newest.error.as_deref().filter(|e| !e.trim().is_empty())
                            .map(|e| super::words::scan_error(l, e));
                        rsx! {
                            details { key: "{newest.id}", class: "scan-trail failures",
                                summary {
                                    span { class: "tag scan-{newest.status}", {super::words::scan_status(l, &newest.status)} }
                                    span { class: "when", {fill(Words::DossierFailures.get(l), &[
                                            ("n", &run.len().to_string()),
                                            ("from", &super::words::minute(oldest.created_at)),
                                            ("to", &super::words::minute(newest.created_at)),
                                        ])}
                                        if let Some(branch) = &newest.branch { span { class: "muted", " \u{b7} {branch}" } } }
                                    span { class: "counts muted",
                                        if let Some(reason) = reason { q { class: "error-text", "{reason}" } } }
                                }
                                ul { class: "failed-runs",
                                    for scan in dossier.scans[run.clone()].iter() {
                                        li { key: "{scan.id}",
                                            span { class: "muted", "#{scan.id}" } " " {super::words::minute(scan.created_at)} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// One scan of a repository's history: its state, when, its counts or why it failed, its documents and the
/// issues it observed.
fn scan_trail(l: Lang, scan: &ScanHistory, open: bool, documents: bool) -> Element {
    rsx! {
        details { key: "{scan.id}", class: "scan-trail", open,
            summary {
                span { class: "tag scan-{scan.status}", {super::words::scan_status(l, &scan.status)} }
                span { class: "when", {super::words::minute(scan.created_at)}
                    if let Some(branch) = &scan.branch { span { class: "muted", " \u{b7} {branch}" } } }
                span { class: "counts muted",
                    match scan.error.as_deref().filter(|e| !e.trim().is_empty()) {
                        Some(error) => rsx! { q { class: "error-text", {super::words::scan_error(l, error)} } },
                        None => rsx! { {fill(Words::ScanCounts.get(l), &[
                            ("found", &scan.findings_count.to_string()),
                            ("new", &scan.new_issues_count.to_string()),
                            ("resolved", &scan.resolved_issues_count.to_string()),
                        ])} },
                    } }
                span { class: "visually-hidden", {fill(Words::DossierScan.get(l), &[
                    ("id", &scan.id.to_string()), ("status", &scan.status), ("at", &scan.created_at.display_seconds()),
                ])} }
            }
            if documents && scan.status.is(vectispire_contracts::scan::ScanStatus::Completed) {
                div { class: "scan-documents",
                    super::Downloads { lang: l, offers: vec![
                        super::Offer::new(EvidenceWords::HistoryOpenVex.get(l), ScanExport::OpenVex.document(scan.id))
                            .named(fill(EvidenceWords::HistoryOpenVexAria.get(l), &[("id", &scan.id.to_string())])),
                    ] } }
            }
            if scan.issues.is_empty() { p { class: "muted empty-scan", {Words::DossierNoIssue.get(l)} } } else {
                div { class: "trail",
                    {trail_head(l)}
                    for issue in scan.issues.iter() {
                        Fragment { key: "{issue.id}", {trail_issue(l, issue, None)} }
                    }
                }
            }
        }
    }
}

/// The history in runs, newest first: consecutive failures of one branch for one reason are one run, the others
/// one scan each. Five identical failures stacked five lines that said the same thing and pushed the last scan
/// that found something below the fold (RC 1 review, E-5).
fn runs(scans: &[ScanHistory]) -> Vec<std::ops::Range<usize>> {
    let failed = |scan: &ScanHistory| {
        scan.status
            .is(vectispire_contracts::scan::ScanStatus::Failed)
    };
    let mut runs: Vec<std::ops::Range<usize>> = Vec::new();
    for (index, scan) in scans.iter().enumerate() {
        match runs.last_mut() {
            Some(run)
                if failed(&scans[run.start])
                    && failed(scan)
                    && scans[run.start].branch == scan.branch
                    && scans[run.start].error == scan.error =>
            {
                run.end = index + 1;
            }
            _ => runs.push(index..index + 1),
        }
    }
    runs
}

#[component]
pub fn TriageHistory() -> Element {
    let l = use_lang()();
    let mut page = use_signal(|| 0_u32);
    let rows = use_api(move |api, token| {
        let offset = page() * PAGE;
        async move { api.history(&token, PAGE, offset).await }
    });
    let full = rows
        .read()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .is_some_and(|r| r.len() == PAGE as usize);
    rsx! {
        section {
            h1 { {Words::HistoryTitle.get(l)} }
            p { class: "subtitle", {Words::HistorySubtitle.get(l)} }
            {Loaded::of(l, rows).show(|found| rsx! { HistoryTable { lang: l, rows: found.clone() } })}
            nav {
                button { r#type: "button", disabled: page() == 0, onclick: move |_| page -= 1, {Words::Previous.get(l)} }
                button { r#type: "button", disabled: !full, onclick: move |_| page += 1, {Words::Next.get(l)} }
            }
        }
    }
}

#[component]
pub fn HistoryDossier(id: i64) -> Element {
    let l = use_lang()();
    let documents = super::reads_documents(use_session()().map(|s| s.role()));
    let dossier = use_api(move |api, token| async move { api.dossier(&token, id).await });
    crate::page::use_subject(
        Route::HistoryDossier { id },
        dossier.loaded().map(|d| d.repository.name),
    );
    // The CSV is fetched with the session's token (it lives in memory, never in a link) and offered as a
    // file; nothing of it is rendered as markup.
    let csv = use_api(move |api, token| async move { api.history_csv(&token, id).await });
    rsx! {
        section {
            Link { to: Route::TriageHistory {}, {Words::DossierBack.get(l)} }
            {Loaded::of(l, dossier).show(|found| {
                let repository = &found.repository;
                let mut facts = vec![short_path(&repository.url)];
                if let Some(version) = &repository.version {
                    facts.push(fill(Words::VersionOf.get(l), &[("version", version)]));
                }
                facts.push(fill(Words::ScansCount.get(l), &[("n", &repository.scan_count.to_string())]));
                facts.push(fill(Words::Decisions.get(l), &[("n", &repository.decisions.to_string())]));
                facts.push(fill(Words::DossierGenerated.get(l), &[("at", &super::words::minute(found.generated_at))]));
                rsx! {
                    div { class: "page-head with-action",
                        div {
                            h1 { title: "{repository.url}", "{repository.name}" }
                            p { class: "subtitle", {facts.join(" \u{b7} ")} }
                        }
                        div { class: "head-actions",
                            {Loaded::of(l, csv).pending(rsx! {}).show(|text| rsx! {
                                a { class: "button secondary", href: "data:text/csv;charset=utf-8,{crate::api::encoded(text)}",
                                    download: "vectispire-history-{id}.csv", {Words::DossierCsv.get(l)} }
                            })}
                            // The PDF is drawn on the server, and only when asked: a link prepared as the page opens
                            // would render a document of two hundred scans for every reader who only came to look.
                            if documents {
                                super::Downloads { lang: l, offers: vec![super::Offer::new(EvidenceWords::HistoryPdf.get(l), history_pdf(id))] }
                            }
                        }
                    }
                    DossierView { lang: l, dossier: found.clone(), documents }
                }
            })}
        }
    }
}
