//! The OWASP Top 10 by rule — the grid over the reader's estate or a project or solution of it, its CSV, its
//! week-by-week record and a security lead's declaration — and a repository's report written by a model.
//!
//! **Nothing from the API is markup**: the model's report arrives parsed into blocks, and each block's text
//! is placed into an element this screen chose. A line's reason is shown in the reader's language from its
//! code and values, the same words the CSV writes.

use super::failure_text;
use super::{Loaded, use_api};
use crate::api::{Api, OwaspScope};
use crate::app::{Route, use_lang};
use crate::i18n::owasp::{self as words, Words};
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use crate::session::use_session;
use dioxus::prelude::*;
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::compliance::soa::{
    Applicability, DeclarationRequest, EvidenceSource, Implementation,
};
use vectispire_domain::owasp::coverage::{CATEGORIES, DeclaredGrid};
use vectispire_domain::owasp::markdown::Kind;
use vectispire_domain::owasp::review::Report;
use vectispire_domain::owasp::weekly::WeeklyCoverage;
use vectispire_domain::role::Role;

const fn language(lang: Lang) -> AdviceLanguage {
    match lang {
        Lang::En => AdviceLanguage::English,
        Lang::Fr => AdviceLanguage::French,
    }
}

/// The grid, each category beside its declaration — a pure component.
#[component]
pub fn OwaspGridTable(lang: Lang, grid: DeclaredGrid) -> Element {
    let l = lang;
    rsx! {
        p { {fill(Words::Figures.get(l), &[
            ("covered", &grid.covered.to_string()),
            ("findings", &grid.with_findings.to_string()),
            ("unmeasured", &grid.unmeasured.to_string()),
        ])} }
        if let Some(scope) = &grid.scope {
            if scope.partial {
                p { class: "hint", {fill(Words::ScopePartial.get(l), &[("count", &scope.target_count.to_string())])} }
            }
        }
        if grid.unplaced_code > 0 {
            p { class: "hint", {fill(Words::Unplaced.get(l), &[("count", &grid.unplaced_code.to_string())])} }
        }
        table {
            thead { tr {
                th { {Words::ColCategory.get(l)} }
                th { {Words::ColState.get(l)} }
                th { {Words::ColWhy.get(l)} }
                th { {Words::ColDeclaration.get(l)} }
            } }
            tbody {
                for line in grid.lines.iter() {
                    tr { key: "{line.id}",
                        td { strong { "{line.id}" } " " "{line.title}" }
                        td { class: words::state_class(Some(line.state)), {words::state(l, Some(line.state), line.findings)} }
                        td { {vectispire_domain::owasp::reason(&line.because, &line.reason, language(l))} }
                        td { {match &line.declaration {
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

/// The weeks as a heatmap: a row per category, a column per week, each cell its state and figures — a pure
/// component.
#[component]
pub fn WeeklyHeatmap(lang: Lang, weekly: WeeklyCoverage) -> Element {
    let l = lang;
    rsx! {
        p { class: "hint", {Words::WeeklyHint.get(l)} }
        table { class: "heatmap",
            thead { tr {
                th { {Words::ColCategory.get(l)} }
                for week in weekly.weeks.iter() {
                    th { key: "{week.week_start}",
                        "{week.week_start}"
                        if week.reconstructed { br {} small { {Words::WeekReconstructed.get(l)} } }
                    }
                }
            } }
            tbody {
                for (index, (id, _)) in CATEGORIES.iter().enumerate() {
                    tr { key: "{id}",
                        th { "{id}" }
                        for week in weekly.weeks.iter() {
                            {
                                let cell = &week.categories[index];
                                rsx! {
                                    td { key: "{week.week_start}", class: words::state_class(cell.state),
                                        title: words::state(l, cell.state, cell.open),
                                        {fill(Words::WeekOpen.get(l), &[("open", &cell.open.to_string())])}
                                        br {}
                                        small { {fill(Words::WeekFlows.get(l), &[
                                            ("opened", &cell.opened.to_string()),
                                            ("resolved", &cell.resolved.to_string()),
                                        ])} }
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
fn scopes(l: Lang, tree: &vectispire_domain::solution_tree::SolutionTree) -> Vec<(String, String)> {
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
        section {
            h1 { {Words::Title.get(l)} }
            p { class: "subtitle", {Words::Subtitle.get(l)} }
            // Without the tree only the estate could be chosen — said, rather than a picker gone missing.
            {Loaded::of(l, tree).pending(rsx! {}).show(|tree| rsx! {
                label { {Words::ScopeLabel.get(l)} " "
                    select { onchange: move |e| scope.set(scope_of(&e.value())),
                        for (value, label) in scopes(l, tree) { option { key: "{value}", value: "{value}", "{label}" } }
                    }
                }
            })}
            {Loaded::of(l, csv).pending(rsx! {}).show(|text| rsx! {
                " "
                a { href: "data:text/csv;charset=utf-8,{crate::api::encoded(text)}", download: "{file_name}", {Words::Csv.get(l)} }
            })}
            if let Some(message) = notice() { p { role: "status", "{message}" } }
            {Loaded::of(l, grid).show(|found| rsx! { OwaspGridTable { lang: l, grid: found.clone() } })}
            h2 { {Words::WeeklyTitle.get(l)} }
            // Its own window, week and charts: keyed by the scope so that a new scope starts from the default.
            super::WeeklyPanel { key: "{scope():?}", lang: l, scope: scope() }
            if leads {
                h2 { {Words::DeclareTitle.get(l)} }
                p { class: "hint", {Words::DeclareHint.get(l)} }
                form { onsubmit: move |e| e.prevent_default(),
                    // Each choice named: a select with no label is read as "combo box" and nothing else.
                    select { aria_label: Words::ColCategory.get(l), onchange: move |e| category.set(e.value()),
                        for (id, title) in CATEGORIES { option { key: "{id}", value: "{id}", selected: category() == id, "{id} {title}" } }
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

/// A report's blocks, each text placed into an element — never interpreted — a pure component.
#[component]
pub fn ReportBlocks(lang: Lang, report: Report) -> Element {
    let l = lang;
    rsx! {
        p { class: "hint", {fill(Words::ReportMeta.get(l), &[
            ("model", &report.model),
            ("scan", &report.scan_id.to_string()),
            ("at", &report.created_at.display_seconds()),
        ])} }
        match report.status.as_str() {
            "running" => rsx! { p { role: "status", {Words::ReportRunning.get(l)} } },
            "failed" => rsx! { p { class: "error", role: "alert",
                {Words::ReportFailed.get(l)} " " {report.error.clone().unwrap_or_default()} } },
            _ => rsx! {},
        }
        for (index, block) in report.blocks.iter().enumerate() {
            {match block.kind {
                Kind::Heading | Kind::Category => rsx! {
                    h3 { key: "{index}", "{block.text}" }
                    if let Some(count) = block.category.as_ref().and_then(|c| report.category_findings.get(c)) {
                        p { class: "hint", {fill(Words::ReportCategoryFindings.get(l), &[("count", &count.to_string())])} }
                    }
                },
                Kind::Bullet => rsx! { ul { key: "{index}", li { "{block.text}" } } },
                Kind::Numbered => rsx! { p { key: "{index}", {block.marker.clone().unwrap_or_default()} ". " "{block.text}" } },
                Kind::Blockquote => rsx! { blockquote { key: "{index}", "{block.text}" } },
                Kind::Table => rsx! {
                    table { key: "{index}",
                        thead { tr { for cell in block.headers.clone().unwrap_or_default() { th { "{cell}" } } } }
                        tbody { for row in block.rows.clone().unwrap_or_default() { tr { for cell in row { td { "{cell}" } } } } }
                    }
                },
                Kind::Paragraph => rsx! { p { key: "{index}", "{block.text}" } },
            }}
        }
        if let Some(links) = &report.issue_links {
            ul { class: "links",
                for (identifier, link) in links.iter() {
                    li { key: "{identifier}", {fill(Words::ReportLinked.get(l), &[("identifier", identifier), ("count", &link.count.to_string())])} }
                }
            }
        }
        if let Some(inputs) = &report.inputs {
            details { summary { {Words::ReportInputs.get(l)} } pre { "{inputs}" } }
        }
    }
}

/// The review PDF a reader asked for: a gesture's outcome, not a load — offered to save, or refused with why.
#[derive(Debug, Clone, PartialEq)]
enum Pdf {
    Ready(String),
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
    rsx! {
        section {
            Link { to: Route::Repositories {}, {Words::ReportBack.get(l)} }
            h1 { {Words::ReportTitle.get(l)} }
            p { class: "subtitle", {Words::ReportHint.get(l)} }
            if acts {
                button { r#type: "button", disabled: asking(), onclick: ask, {Words::ReportAsk.get(l)} }
            }
            if has_report {
                " "
                button { r#type: "button", onclick: take_pdf, {ProjectWords::OwaspPdf.get(l)} }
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
                .show(|found| rsx! { ReportBlocks { lang: l, report: found.clone() } })}
        }
    }
}
