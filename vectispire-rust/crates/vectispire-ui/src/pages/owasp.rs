//! The OWASP Top 10 by rule — the grid over the reader's estate or a project or solution of it, its CSV, its
//! week-by-week record and a security lead's declaration — and a repository's report written by a model.
//!
//! **Nothing from the API is markup**: the model's report arrives parsed into blocks, and each block's text
//! is placed into an element this screen chose. A line's reason is shown in the reader's language from its
//! code and values, the same words the CSV writes.

use super::failure_text;
use super::{BacklogLink, sunday_of};
use super::{Loaded, LoadedValue, use_api};
use crate::api::{Api, BacklogFilter, OwaspScope};
use crate::app::{Route, use_lang};
use crate::i18n::issue_filters::FilterWords;
use crate::i18n::owasp::{self as words, Words};
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_contracts::advisor::AdviceLanguage;
use vectispire_contracts::compliance::soa::{
    Applicability, DeclarationRequest, EvidenceSource, Implementation,
};
use vectispire_contracts::owasp::coverage::{CATEGORIES, DeclaredGrid, State};
use vectispire_contracts::owasp::markdown::Kind;
use vectispire_contracts::owasp::review::Report;
use vectispire_contracts::owasp::weekly::WeeklyCoverage;
use vectispire_contracts::role::Role;

/// The backlog of the scope a grid was computed over.
fn scope_filter(scope: OwaspScope) -> BacklogFilter {
    BacklogFilter {
        project_id: match scope {
            OwaspScope::Project(id) => Some(id),
            _ => None,
        },
        solution_id: match scope {
            OwaspScope::Solution(id) => Some(id),
            _ => None,
        },
        ..BacklogFilter::default()
    }
}

/// The issues the grid places in `category`, settled triage left out when `unsettled` — as its figures count.
fn category_filter(category: &str, unsettled: bool) -> BacklogFilter {
    BacklogFilter {
        owasp_category: Some(category.to_owned()),
        unsettled,
        ..BacklogFilter::default()
    }
}

const fn language(lang: Lang) -> AdviceLanguage {
    match lang {
        Lang::En => AdviceLanguage::English,
        Lang::Fr => AdviceLanguage::French,
    }
}

/// The grid, each category beside its declaration — a pure component.
#[component]
pub fn OwaspGridTable(
    lang: Lang,
    grid: DeclaredGrid,
    /// What the grid was computed over: a category's figure opens the list of the same scope.
    #[props(default)]
    scope: OwaspScope,
) -> Element {
    let l = lang;
    let within = scope_filter(scope);
    let count = |state: State| grid.lines.iter().filter(|line| line.state == state).count();
    let (findings, clean, unmeasured, uncovered) = (
        count(State::Findings),
        count(State::NoFinding),
        count(State::NotMeasured),
        count(State::NotCovered),
    );
    rsx! {
        div { class: "kpis owasp-kpis",
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiFindings.get(l)} }
                span { class: if findings > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{findings}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiClean.get(l)} }
                span { class: "kpi-value ok-ink", "{clean}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiUnmeasured.get(l)} }
                span { class: if unmeasured > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{unmeasured}" }
                span { class: "kpi-note", {Words::KpiUnmeasuredNote.get(l)} }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiUncovered.get(l)} }
                span { class: "kpi-value", "{uncovered}" }
            }
        }
        p { class: "visually-hidden", {fill(Words::Figures.get(l), &[
            ("covered", &grid.covered.to_string()),
            ("findings", &grid.with_findings.to_string()),
            ("unmeasured", &grid.unmeasured.to_string()),
        ])} }
        if let Some(scope) = &grid.scope {
            if scope.partial {
                p { class: "hint", {fill(Words::ScopePartial.get(l), &[("count", &scope.target_count.to_string())])} }
            }
        }
        if uncovered > 0 {
            p { class: "hint", {Words::Feeds.get(l)} }
        }
        if grid.unplaced_code > 0 {
            p { class: "hint", {fill(Words::Unplaced.get(l), &[("count", &grid.unplaced_code.to_string())])} }
        }
        div { class: "table-scroll card flush",
        table { class: "owasp-grid",
            thead { tr {
                th { {Words::ColCategory.get(l)} }
                th { {Words::ColState.get(l)} }
                th { {Words::ColWhy.get(l)} }
                th { {Words::ColDeclaration.get(l)} }
            } }
            tbody {
                for line in grid.lines.iter() {
                    tr { key: "{line.id}",
                        td { span { class: "tag owasp-code", "{line.id}" } " " {crate::i18n::owasp::category(l, &line.id, &line.title)} }
                        td {
                            // The figure opens its list: the category as the grid places it, unsettled, as it counts.
                            if line.findings > 0 {
                                BacklogLink { filter: category_filter(&line.id, true).with_scope(&within),
                                    class: "tag {words::state_class(Some(line.state))}",
                                    label: fill(FilterWords::CategoryFindings.get(l), &[("category", &line.id), ("count", &line.findings.to_string())]),
                                    {words::state(l, Some(line.state), line.findings)} }
                            } else {
                                span { class: "tag {words::state_class(Some(line.state))}", {words::state(l, Some(line.state), line.findings)} }
                            }
                        }
                        td { class: "why", {vectispire_contracts::owasp::reason(&line.because, &line.reason, language(l))} }
                        td { class: "muted", {match &line.declaration {
                            None => Words::NotDeclared.get(l).to_owned(),
                            Some(d) => fill(Words::DeclaredBy.get(l), &[
                                ("applicability", d.applicability.wire_name()),
                                ("source", d.evidence_source.wire_name()),
                                ("by", d.decided_by.as_deref().unwrap_or("")),
                            ]),
                        }} }
                    }
                }
            }
        }
        }
    }
}

/// How warm a week's cell is drawn: none open, a few, several, many.
const fn heat(open: i64) -> &'static str {
    match open {
        ..=0 => "heat-0",
        1..=2 => "heat-1",
        3..=5 => "heat-2",
        _ => "heat-3",
    }
}

/// The weeks as a heatmap: a row per category, a column per week, each cell its state and figures — a pure
/// component.
#[component]
pub fn WeeklyHeatmap(
    lang: Lang,
    weekly: WeeklyCoverage,
    /// What the weeks were computed over: a cell's figure opens the list of the same scope.
    #[props(default)]
    scope: OwaspScope,
) -> Element {
    let l = lang;
    let within = scope_filter(scope);
    rsx! {
        p { class: "hint", {Words::WeeklyHint.get(l)} }
        div { class: "table-scroll card flush",
        table { class: "heatmap owasp-heat",
            thead { tr {
                th { {Words::ColCategory.get(l)} }
                for week in weekly.weeks.iter() {
                    {
                        // `2026-09-28` read as `28/09`: twelve columns of full dates crowded the grid.
                        let short = week.week_start.get(5..).map_or_else(
                            || week.week_start.clone(),
                            |md| md.split('-').rev().collect::<Vec<_>>().join("/"),
                        );
                        let said = if week.reconstructed {
                            format!("{} — {}", week.week_start, Words::WeekReconstructed.get(l))
                        } else {
                            week.week_start.clone()
                        };
                        rsx! {
                            th { key: "{week.week_start}", class: if week.reconstructed { "reconstructed" } else { "" }, title: "{said}",
                                "{short}"
                                if week.reconstructed { span { class: "visually-hidden", " {Words::WeekReconstructed.get(l)}" } }
                            }
                        }
                    }
                }
            } }
            tbody {
                for (index, (id, _)) in CATEGORIES.iter().enumerate() {
                    tr { key: "{id}",
                        th { span { class: "tag owasp-code", "{id}" } }
                        for week in weekly.weeks.iter() {
                            {
                                let cell = &week.categories[index];
                                // The issues of the category open on the week's Sunday — unsettled on a recorded week,
                                // whose figure leaves settled triage out; every one on a reconstructed week, whose
                                // triage of that date is not known.
                                let open_link = sunday_of(&week.week_start).map(|sunday| BacklogFilter {
                                    open_at: Some(sunday.clone()),
                                    ..category_filter(id, !week.reconstructed)
                                }.with_scope(&within));
                                let open_words = fill(Words::WeekOpen.get(l), &[("open", &cell.open.to_string())]);
                                let flows = fill(Words::WeekFlows.get(l), &[
                                    ("opened", &cell.opened.to_string()),
                                    ("resolved", &cell.resolved.to_string()),
                                ]);
                                // The figure alone in the cell; the state, the words and the week's flows in its title.
                                let title = format!("{} · {open_words} · {flows}", words::state(l, cell.state, cell.open));
                                rsx! {
                                    td { key: "{week.week_start}", class: "{words::state_class(cell.state)} {heat(cell.open)}", title: "{title}",
                                        match open_link {
                                            Some(filter) => rsx! { BacklogLink {
                                                label: fill(FilterWords::WeekOpenLink.get(l), &[("category", id), ("date", filter.open_at.as_deref().unwrap_or_default())]),
                                                filter, "{cell.open}" } },
                                            None => rsx! { "{cell.open}" },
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
    }
}

/// The scopes a reader may pick, from the solutions tree they see.
fn scopes(
    l: Lang,
    tree: &vectispire_contracts::solution_tree::SolutionTree,
) -> Vec<(String, String)> {
    let mut options = vec![("estate".to_owned(), Words::ScopeEstate.get(l).to_owned())];
    for solution in &tree.solutions {
        options.push((
            format!("solution:{}", solution.id),
            fill(Words::ScopeSolution.get(l), &[("name", &solution.name)]),
        ));
        for project in &solution.projects {
            options.push((
                format!("project:{}", project.id),
                fill(Words::ScopeProject.get(l), &[("name", &project.name)]),
            ));
        }
    }
    options
}

fn scope_of(value: &str) -> OwaspScope {
    match value.split_once(':') {
        Some(("project", id)) => id.parse().map_or(OwaspScope::Estate, OwaspScope::Project),
        Some(("solution", id)) => id.parse().map_or(OwaspScope::Estate, OwaspScope::Solution),
        _ => OwaspScope::Estate,
    }
}

#[component]
pub fn OwaspCoverage() -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let leads = session()
        .map(|s| s.role())
        .is_some_and(Role::can_write_governance);
    let mut scope = use_signal(OwaspScope::default);
    let tree = use_api(move |api, token| async move { api.solution_tree(&token).await });
    let mut grid = use_api(move |api, token| {
        let scope = scope();
        async move { api.owasp_coverage(&token, scope).await }
    });
    // Fetched with the session's token, which lives in memory and never in a link, and offered as a file.
    let csv = use_api(move |api, token| {
        let scope = scope();
        let code = language(l).wire_name();
        async move { api.owasp_csv(&token, scope, code).await }
    });
    let mut category = use_signal(|| "A04".to_owned());
    let mut applicable = use_signal(|| true);
    let mut implementation = use_signal(|| Implementation::Implemented);
    let mut source = use_signal(|| EvidenceSource::External);
    let mut external = use_signal(String::new);
    let mut justification = use_signal(String::new);
    let mut owner = use_signal(String::new);
    let mut notice = use_signal(|| None::<String>);
    let declare = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            let blank = |s: String| (!s.trim().is_empty()).then_some(s);
            let chosen = implementation();
            let request = DeclarationRequest {
                applicability: Some(if applicable() {
                    Applicability::Applicable
                } else {
                    Applicability::Excluded
                }),
                implementation: applicable().then_some(chosen),
                evidence_source: Some(source()),
                external_evidence: blank(external()),
                justification: blank(justification()),
                owner: blank(owner()),
                review_due_at: None,
            };
            spawn(async move {
                match api.declare_owasp(&token(), &category(), &request).await {
                    Ok(_) => {
                        notice.set(Some(Words::Declared.get(l).to_owned()));
                        grid.restart();
                    }
                    Err(failure) => notice.set(Some(failure_text(l, &failure))),
                }
            });
        }
    };
    let file_name = match scope() {
        OwaspScope::Estate => "vectispire-owasp-coverage.csv".to_owned(),
        OwaspScope::Project(id) => format!("vectispire-owasp-coverage-project-{id}.csv"),
        OwaspScope::Solution(id) => format!("vectispire-owasp-coverage-solution-{id}.csv"),
    };
    rsx! {
        section { class: "owasp-coverage",
            div { class: "page-head with-action",
                div {
                    h1 { {Words::Title.get(l)} }
                    p { class: "subtitle", {Words::Subtitle.get(l)} }
                }
                div { class: "head-actions",
                    // Without the tree only the estate could be chosen — said, rather than a picker gone missing.
                    {Loaded::of(l, tree).pending(rsx! {}).show(|tree| rsx! {
                        label { class: "inline-select", {Words::ScopeLabel.get(l)} " "
                            select { onchange: move |e| scope.set(scope_of(&e.value())),
                                for (value, label) in scopes(l, tree) { option { key: "{value}", value: "{value}", "{label}" } }
                            }
                        }
                    })}
                    {Loaded::of(l, csv).pending(rsx! {}).show(|text| rsx! {
                        a { class: "button secondary", href: "data:text/csv;charset=utf-8,{crate::api::encoded(text)}", download: "{file_name}", {Words::Csv.get(l)} }
                    })}
                }
            }
            if let Some(message) = notice() { p { role: "status", "{message}" } }
            {Loaded::of(l, grid).show(|found| rsx! { OwaspGridTable { lang: l, grid: found.clone(), scope: scope() } })}
            // The week by week view and the declaration folded under their headings: with them open, the page ran
            // to 4,000 px at 1280 px and the grid, what the page is for, was a tenth of it (RC 1 review, E-10).
            super::Fold { title: Words::WeeklyTitle.get(l).to_owned(), heading: 2,
                // Its own window, week and charts: keyed by the scope so that a new scope starts from the default.
                super::WeeklyPanel { key: "{scope():?}", lang: l, scope: scope() }
            }
            if leads {
                super::Fold { title: Words::DeclareTitle.get(l).to_owned(), heading: 2,
                p { class: "hint", {Words::DeclareHint.get(l)} }
                form { onsubmit: move |e| e.prevent_default(),
                    // Each choice named: a select with no label is read as "combo box" and nothing else.
                    select { aria_label: Words::ColCategory.get(l), onchange: move |e| category.set(e.value()),
                        for (id, title) in CATEGORIES { option { key: "{id}", value: "{id}", selected: category() == id, "{id} " {crate::i18n::owasp::category(l, id, title)} } }
                    }
                    select { aria_label: ProjectWords::DeclarationScope.get(l), onchange: move |e| applicable.set(e.value() == "applicable"),
                        option { value: "applicable", {Words::Applicable.get(l)} }
                        option { value: "excluded", {Words::Excluded.get(l)} }
                    }
                    if applicable() {
                        label { {Words::Implementation.get(l)} " "
                            select { onchange: move |e| implementation.set(Implementation::from_wire(&e.value()).unwrap_or(Implementation::Implemented)),
                                option { value: "IMPLEMENTED", {Words::Implemented.get(l)} }
                                option { value: "PARTIALLY_IMPLEMENTED", {Words::PartiallyImplemented.get(l)} }
                                option { value: "PLANNED", {Words::Planned.get(l)} }
                                option { value: "NOT_IMPLEMENTED", {Words::NotImplemented.get(l)} }
                            }
                        }
                    }
                    label { {Words::EvidenceSource.get(l)} " "
                        select { onchange: move |e| source.set(EvidenceSource::from_wire(&e.value()).unwrap_or(EvidenceSource::External)),
                            option { value: "EXTERNAL", {Words::SourceExternal.get(l)} }
                            option { value: "VECTISPIRE", {Words::SourceVectispire.get(l)} }
                            option { value: "BOTH", {Words::SourceBoth.get(l)} }
                        }
                    }
                    label { {Words::ExternalEvidence.get(l)} " " input { value: "{external}", oninput: move |e| external.set(e.value()) } }
                    label { {Words::Justification.get(l)} " " input { value: "{justification}", oninput: move |e| justification.set(e.value()) } }
                    label { {Words::Owner.get(l)} " " input { value: "{owner}", oninput: move |e| owner.set(e.value()) } }
                    button { r#type: "button", onclick: declare, {Words::Declare.get(l)} }
                }
                }
            }
        }
    }
}

/// A report's blocks, each text placed into an element — never interpreted — a pure component.
#[component]
pub fn ReportBlocks(
    lang: Lang,
    report: Report,
    /// The repository the report is about: a category's figure and a shared identifier open its list there.
    #[props(default)]
    repository: Option<i64>,
) -> Element {
    let l = lang;
    let here = BacklogFilter {
        repository_id: repository,
        ..BacklogFilter::default()
    };
    let links = report.issue_links.clone().unwrap_or_default();
    rsx! {
        p { class: "report-meta muted",
            span { class: "tag", "{report.model}" } " "
            {fill(Words::ReportMetaScan.get(l), &[
                ("scan", &report.scan_id.to_string()),
                ("at", &report.created_at.display_seconds()),
            ])}
        }
        match report.status.as_str() {
            "running" => rsx! { p { role: "status", {Words::ReportRunning.get(l)} } },
            "failed" => rsx! { p { class: "error", role: "alert",
                {Words::ReportFailed.get(l)} " " {report.error.clone().unwrap_or_default()} } },
            _ => rsx! {},
        }
        div { class: if links.is_empty() { "report-grid alone" } else { "report-grid" },
            section { class: "card report-body",
                for (index, block) in report.blocks.iter().enumerate() {
                    {match block.kind {
                        Kind::Heading | Kind::Category => rsx! {
                            h3 { key: "{index}", "{block.text}" }
                            if let Some((category, count)) = block.category.as_ref().and_then(|c| report.category_findings.get(c).map(|n| (c, n))) {
                                p { class: "hint",
                                    if repository.is_some() && *count > 0 {
                                        BacklogLink { filter: category_filter(category, true).with_scope(&here),
                                            label: fill(FilterWords::CategoryFindings.get(l), &[("category", category)]),
                                            {fill(Words::ReportCategoryFindings.get(l), &[("count", &count.to_string())])} }
                                    } else {
                                        {fill(Words::ReportCategoryFindings.get(l), &[("count", &count.to_string())])}
                                    }
                                }
                            }
                        },
                        Kind::Bullet => match owasp_lead(&block.text) {
                            Some((code, title, rest)) => rsx! {
                                div { key: "{index}", class: "report-item",
                                    span { class: "tag owasp-code", "{code}" }
                                    div {
                                        strong { "{title}" }
                                        if !rest.is_empty() { p { class: "muted", "{rest}" } }
                                    }
                                }
                            },
                            None => rsx! { ul { key: "{index}", li { "{block.text}" } } },
                        },
                        Kind::Numbered => rsx! { p { key: "{index}", {block.marker.clone().unwrap_or_default()} ". " "{block.text}" } },
                        Kind::Blockquote => rsx! { blockquote { key: "{index}", "{block.text}" } },
                        Kind::Table => rsx! {
                            div { key: "{index}", class: "table-scroll",
                                table {
                                    thead { tr { for cell in block.headers.clone().unwrap_or_default() { th { "{cell}" } } } }
                                    tbody { for row in block.rows.clone().unwrap_or_default() { tr { for cell in row { td { "{cell}" } } } } }
                                }
                            }
                        },
                        Kind::Paragraph => rsx! { p { key: "{index}", "{block.text}" } },
                    }}
                }
                if let Some(inputs) = &report.inputs {
                    details { class: "report-inputs", summary { {Words::ReportInputs.get(l)} } pre { "{inputs}" } }
                }
            }
            if !links.is_empty() {
                aside { class: "card report-cited",
                    h2 { {Words::ReportCited.get(l)} }
                    ul { class: "links",
                        for (identifier, link) in links.iter() {
                            li { key: "{identifier}",
                                {
                                    let words = fill(Words::ReportLinked.get(l), &[("identifier", identifier), ("count", &link.count.to_string())]);
                                    // Only the identifiers the server resolved become links: one issue opens itself, several the
                                    // list of them in this repository, matched exactly — never anything that merely reads like one.
                                    let name = rsx! { code { "{identifier}" } };
                                    let named = match (link.issue_id, repository) {
                                        (Some(issue), _) => rsx! { super::RouteLink { to: Route::IssueDetail { id: issue }, {name} } },
                                        (None, Some(_)) if link.count > 1 => rsx! {
                                            BacklogLink { filter: BacklogFilter { identifier: Some(identifier.clone()), ..here.clone() }, label: words.clone(), {name} }
                                        },
                                        _ => name,
                                    };
                                    rsx! {
                                        {named}
                                        span { class: "count", title: "{words}", {fill(Words::ReportCitedOpen.get(l), &[("count", &link.count.to_string())])} }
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

/// A finding the model leads with its OWASP category — `A06:2021 — Vulnerable components: upgrade log4j` — read
/// as the category's code, its name and what is said of it; anything else stays the line it was.
fn owasp_lead(text: &str) -> Option<(String, String, String)> {
    let bytes = text.as_bytes();
    let numbered = bytes.len() > 3
        && bytes[0] == b'A'
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit();
    if !numbered {
        return None;
    }
    let code = &text[..3];
    let mut rest = &text[3..];
    if let Some(year) = rest.strip_prefix(':')
        && year.len() >= 4
        && year.as_bytes()[..4].iter().all(u8::is_ascii_digit)
    {
        rest = &year[4..];
    }
    let rest = rest.trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, '\u{2014}' | '\u{2013}' | '-' | ':')
    });
    if rest.is_empty() {
        return None;
    }
    let (title, said) = rest.split_once(": ").unwrap_or((rest, ""));
    Some((
        code.to_owned(),
        title.trim().to_owned(),
        said.trim().to_owned(),
    ))
}

/// The review PDF a reader asked for: a gesture's outcome, not a load — offered to save, or refused with why.
#[derive(Debug, Clone, PartialEq)]
enum Pdf {
    Ready(super::DownloadHref),
    Refused(String),
}

#[component]
pub fn OwaspReport(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let acts = session()
        .map(|s| s.role())
        .is_some_and(Role::can_cause_effects);
    let mut report = use_api(move |api, token| async move { api.owasp_report(&token, id).await });
    let mut asking = use_signal(|| false);
    let mut refusal = use_signal(|| None::<String>);
    let ask = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            asking.set(true);
            spawn(async move {
                match api.request_owasp_report(&token(), id).await {
                    Ok(_) => {
                        refusal.set(None);
                        report.restart();
                    }
                    Err(failure) => refusal.set(Some(failure_text(l, &failure))),
                }
                asking.set(false);
            });
        }
    };
    // The newest report as a PDF, in the reader's language: read with the session, then offered to save.
    let mut pdf = use_signal(|| None::<Pdf>);
    let take_pdf = {
        let api = api.clone();
        move |_| {
            let api = api.clone();
            pdf.set(None);
            spawn(async move {
                match api
                    .owasp_review_pdf(&token(), id, language(l).wire_name())
                    .await
                {
                    Ok(bytes) => pdf.set(Some(Pdf::Ready(super::save_href(&bytes)))),
                    Err(refused) => pdf.set(Some(Pdf::Refused(failure_text(l, &refused.failure)))),
                }
            });
        }
    };
    let has_report = report.read().as_ref().is_some_and(Result::is_ok);
    // The repository's name, from the list the reader sees: a list that fails leaves the title without it.
    let repositories = use_api(|api, token| async move { api.repositories(&token).await });
    let name = move || {
        repositories.loaded().and_then(|found| {
            found
                .into_iter()
                .find(|r| r.id == id)
                .map(|r| r.display_name)
        })
    };
    rsx! {
        section { class: "owasp-report",
            p { class: "back", super::RouteLink { to: Route::Repositories {}, "\u{2190} " {crate::i18n::Text::MenuRepositories.get(l)} } }
            div { class: "page-head with-action",
                div {
                    h1 { {Words::ReportTitle.get(l)}
                        if let Some(name) = name() { " " span { class: "muted", "\u{2014} {name}" } } }
                    p { class: "subtitle", {Words::ReportHint.get(l)} }
                }
                div { class: "head-actions",
                    if acts {
                        button { r#type: "button", disabled: asking(), onclick: ask, {Words::ReportAsk.get(l)} }
                    }
                    if has_report {
                        button { r#type: "button", class: "secondary", onclick: take_pdf, {ProjectWords::OwaspPdf.get(l)} }
                    }
                }
            }
            match pdf() {
                None => rsx! {},
                Some(Pdf::Ready(href)) => rsx! {
                    p { class: "download", a { href: "{href}", download: "vectispire-owasp-review-{id}.pdf",
                        {fill(ProjectWords::SaveFile.get(l), &[("file", &format!("vectispire-owasp-review-{id}.pdf"))])} } }
                },
                Some(Pdf::Refused(message)) => rsx! { p { class: "error", role: "alert", {ProjectWords::OwaspPdfFailed.get(l)} " {message}" } },
            }
            if asking() { p { role: "status", {Words::ReportAsking.get(l)} } }
            if let Some(message) = refusal() { p { class: "error", role: "alert", "{message}" } }
            // No report yet is the server's 404, and an answer.
            {Loaded::of(l, report)
                .refusal(|failure| (failure.status == 404).then(|| rsx! { p { {Words::ReportNone.get(l)} } }))
                .show(|found| rsx! { ReportBlocks { lang: l, report: found.clone(), repository: Some(id) } })}
        }
    }
}

#[cfg(test)]
mod lead_tests {
    use super::owasp_lead;

    #[test]
    fn a_finding_led_by_its_category_reads_as_code_name_and_what_is_said() {
        assert_eq!(
            owasp_lead("A06:2021 \u{2014} Vulnerable and Outdated Components: upgrade log4j-core."),
            Some((
                "A06".to_owned(),
                "Vulnerable and Outdated Components".to_owned(),
                "upgrade log4j-core.".to_owned()
            ))
        );
        assert_eq!(
            owasp_lead("A03 - Injection"),
            Some(("A03".to_owned(), "Injection".to_owned(), String::new()))
        );
        // A line that only looks like one stays the line it was.
        assert_eq!(owasp_lead("Re-run the gate."), None);
        assert_eq!(owasp_lead("A06"), None);
        assert_eq!(owasp_lead("Ab1: nothing"), None);
    }
}
