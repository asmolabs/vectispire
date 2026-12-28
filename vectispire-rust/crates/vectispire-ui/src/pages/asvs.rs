//! Dedicated OWASP ASVS 5.0 project assessment screens (`/asvs` and `/projects/:id/asvs`),
//! intentionally kept separate from `/checklist-templates` (company-specific guidelines).
//!
//! **A table and a side panel, not a card per requirement.** Level 2 alone is 253 requirements: drawn as cards
//! one under the other, the page ran to several hundred screens with three rows of buttons above it. The table
//! pages and sorts them as every other list does; a requirement's detail — its decision, its findings, its tests,
//! the tools' suggestion — opens beside it, as an issue's does; a decision is taken in a dialog.
//!
//! Pure presentation components (`AsvsOverviewTable`, `AsvsProjectBoard`) are rendered directly by
//! `tests/render_asvs.rs` without a browser.

use super::downloads::{Downloads, Offer, reads_documents};
use super::table::{PAGE_SIZES, SortHeader, SortKey, TablePager, use_table_sized};
use super::words::{minute, safe_href};
use super::{Dialog, Loaded, LoadedValue, failure_text, use_api};
use crate::api::{Api, Document};
use crate::app::{Route, use_lang};
use crate::i18n::asvs::Words;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::asvs::{
    AsvsChapterSummary, AsvsDecisionStatus, AsvsDivergence, AsvsEntryRequest, AsvsLevel,
    AsvsLevelRequest, AsvsMeasuredStatus, AsvsOverview, AsvsProjectView, AsvsRequirementView,
    AsvsSuggestionKind, AsvsSummaryCounts,
};
use vectispire_contracts::role::Role;

const fn lang_code(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Fr => "fr",
    }
}

/// Renders a router [`Link`] when mounted inside a router, or a plain `<a href>` in standalone SSR tests.
/// The requirements' page sizes: twelve as well, a page that fits beside the opened requirement without scrolling.
const ASVS_PAGE_SIZES: [usize; 4] = [12, 25, 50, 100];

#[component]
fn RouteLink(to: Route, label: String) -> Element {
    if try_consume_context::<dioxus::router::RouterContext>().is_some() {
        rsx! { Link { to, "{label}" } }
    } else {
        rsx! { a { href: "{to}", "{label}" } }
    }
}

/// Filter over requirements displayed on `/projects/:id/asvs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequirementFilter {
    #[default]
    All,
    WithFindings,
    Contradicted,
    Suggested,
    Unassessed,
}

impl RequirementFilter {
    const ALL: [Self; 5] = [
        Self::All,
        Self::WithFindings,
        Self::Contradicted,
        Self::Suggested,
        Self::Unassessed,
    ];

    const fn word(self) -> Words {
        match self {
            Self::All => Words::FilterAll,
            Self::WithFindings => Words::FilterFindings,
            Self::Contradicted => Words::FilterContradicted,
            Self::Suggested => Words::FilterSuggested,
            Self::Unassessed => Words::FilterUnassessed,
        }
    }

    fn admits(self, req: &AsvsRequirementView) -> bool {
        match self {
            Self::All => true,
            Self::WithFindings => !req.findings.is_empty(),
            Self::Contradicted => req.divergence == AsvsDivergence::Contradicted,
            Self::Suggested => req.suggestion.is_some(),
            Self::Unassessed => decided(req) == AsvsDecisionStatus::NotAssessed,
        }
    }
}

/// A requirement's decision as it stands, "not assessed" when nobody has decided.
fn decided(req: &AsvsRequirementView) -> AsvsDecisionStatus {
    req.decision
        .as_ref()
        .and_then(|d| d.status.known())
        .unwrap_or(AsvsDecisionStatus::NotAssessed)
}

#[must_use]
pub fn decision_words(lang: Lang, status: Option<AsvsDecisionStatus>) -> &'static str {
    match status {
        Some(AsvsDecisionStatus::Compliant) => Words::DecisionCompliant.get(lang),
        Some(AsvsDecisionStatus::PartiallyCompliant) => Words::DecisionPartial.get(lang),
        Some(AsvsDecisionStatus::NonCompliant) => Words::DecisionNonCompliant.get(lang),
        Some(AsvsDecisionStatus::NotApplicable) => Words::DecisionNotApplicable.get(lang),
        Some(AsvsDecisionStatus::NotAssessed) | None => Words::DecisionNotAssessed.get(lang),
    }
}

#[must_use]
pub fn measured_words(lang: Lang, status: AsvsMeasuredStatus) -> &'static str {
    match status {
        AsvsMeasuredStatus::PassByTests => Words::MeasuredPassTests.get(lang),
        AsvsMeasuredStatus::FailByFindings => Words::MeasuredFailFindings.get(lang),
        AsvsMeasuredStatus::FailByTests => Words::MeasuredFailTests.get(lang),
        AsvsMeasuredStatus::NotMeasured => Words::MeasuredNone.get(lang),
    }
}

#[must_use]
pub fn divergence_words(lang: Lang, divergence: AsvsDivergence) -> &'static str {
    match divergence {
        AsvsDivergence::Contradicted => Words::DivergenceContradicted.get(lang),
        AsvsDivergence::Consistent => Words::DivergenceConsistent.get(lang),
        AsvsDivergence::Understated => Words::DivergenceUnderstated.get(lang),
        AsvsDivergence::Unassessed => Words::DivergenceUnassessed.get(lang),
        AsvsDivergence::NotApplicable => Words::DivergenceNotApplicable.get(lang),
        AsvsDivergence::NotMeasuredHere => Words::DivergenceNotMeasured.get(lang),
    }
}

#[must_use]
pub fn suggestion_words(lang: Lang, kind: AsvsSuggestionKind) -> &'static str {
    match kind {
        AsvsSuggestionKind::No => Words::SuggestionNo.get(lang),
        AsvsSuggestionKind::Yes => Words::SuggestionYes.get(lang),
        AsvsSuggestionKind::NotApplicable => Words::SuggestionNa.get(lang),
        AsvsSuggestionKind::ReviewCode => Words::SuggestionReview.get(lang),
    }
}

/// The tints are the ones every other screen gives the same meaning: a contradiction reads as an alarm, a
/// decision that holds as a pass.
const fn divergence_tint(divergence: AsvsDivergence) -> &'static str {
    match divergence {
        AsvsDivergence::Contradicted => "tag severity-critical",
        AsvsDivergence::Understated => "tag severity-medium",
        AsvsDivergence::Consistent => "tag verdict-passing",
        _ => "tag",
    }
}

const fn decision_tint(status: AsvsDecisionStatus) -> &'static str {
    match status {
        AsvsDecisionStatus::Compliant => "tag verdict-passing",
        AsvsDecisionStatus::PartiallyCompliant => "tag severity-medium",
        AsvsDecisionStatus::NonCompliant => "tag severity-high",
        AsvsDecisionStatus::NotApplicable => "tag",
        AsvsDecisionStatus::NotAssessed => "muted",
    }
}

/// What the tools measured, short enough for a table cell; the panel says it whole.
fn measured_cell(lang: Lang, status: AsvsMeasuredStatus) -> Element {
    let (tint, word) = match status {
        AsvsMeasuredStatus::PassByTests => ("tag verdict-passing", Words::MeasuredTagPass),
        AsvsMeasuredStatus::FailByFindings => ("tag severity-high", Words::MeasuredTagFindings),
        AsvsMeasuredStatus::FailByTests => ("tag severity-high", Words::MeasuredTagFailTests),
        AsvsMeasuredStatus::NotMeasured => return rsx! { span { class: "muted", "—" } },
    };
    rsx! { span { class: tint, {word.get(lang)} } }
}

/// `V1.10.2` after `V1.2.4`: the catalogue's order, which a text sort breaks past the ninth section.
fn catalogue_key(req_id: &str) -> SortKey {
    let mut key: i64 = 0;
    for part in req_id.trim_start_matches('V').split('.').take(3) {
        key = key * 1000 + part.parse::<i64>().unwrap_or(0);
    }
    SortKey::number(Some(key))
}

/// A bar of `part` over `whole`, drawn without an inline style (the CSP refuses them).
fn bar(part: i32, whole: i32, tint: &'static str) -> Element {
    let width = if whole > 0 {
        (i64::from(part.max(0)) * 100 / i64::from(whole)).clamp(0, 100)
    } else {
        0
    };
    rsx! {
        svg { class: "bar", view_box: "0 0 100 6", preserve_aspect_ratio: "none", "aria-hidden": "true",
            rect { class: "track", x: "0", y: "0", width: "100", height: "6", rx: "3" }
            if width > 0 {
                rect { class: "grow {tint}", x: "0", y: "0", width: "{width}", height: "6", rx: "3" }
            }
        }
    }
}

/// Pure table for `/asvs` (overview across fully visible projects).
#[component]
pub fn AsvsOverviewTable(lang: Lang, overview: AsvsOverview) -> Element {
    let l = lang;
    if overview.projects.is_empty() {
        return rsx! { p { class: "empty", {Words::OverviewEmpty.get(l)} } };
    }
    rsx! {
        div { class: "table-scroll card flush", tabindex: "0", role: "region", aria_label: Words::OverviewTitle.get(l),
            table { class: "asvs-overview",
                thead {
                    tr {
                        th { class: "grow", {Words::ColProject.get(l)} }
                        th { {Words::ColSolution.get(l)} }
                        th { {Words::ColLevel.get(l)} }
                        th { class: "progress-col", {Words::ColProgress.get(l)} }
                        th { class: "num", {Words::ColCompliant.get(l)} }
                        th { class: "num", {Words::ColFindings.get(l)} }
                        th { class: "num", {Words::ColContradicted.get(l)} }
                        th { class: "row-actions", span { class: "visually-hidden", {Words::ColOpen.get(l)} } }
                    }
                }
                tbody {
                    for project in overview.projects {
                        tr { key: "{project.project_id}",
                            td { strong { "{project.project_name}" } }
                            td { {project.solution_name.as_deref().unwrap_or("—")} }
                            td { span { class: "tag", "{project.target_level.wire_name()}" } }
                            td { class: "progress-col",
                                span { class: "score-cell",
                                    {bar(project.summary.assessed, project.summary.total, "bar-ok")}
                                    span { class: "num", "{project.summary.assessed} / {project.summary.total}" }
                                }
                            }
                            td { class: "num", "{project.summary.compliant}" }
                            td { class: "num",
                                if project.summary.with_findings > 0 {
                                    span { class: "tag severity-high", "{project.summary.with_findings}" }
                                } else { span { class: "muted", "0" } }
                            }
                            td { class: "num",
                                if project.summary.contradicted > 0 {
                                    span { class: "tag severity-critical", "{project.summary.contradicted}" }
                                } else { span { class: "muted", "0" } }
                            }
                            td { class: "row-actions",
                                RouteLink { to: Route::ProjectAsvs { id: project.project_id }, label: Words::OpenProject.get(l).to_owned() }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// `/asvs`: estate overview of every fully visible project's OWASP ASVS 5.0 posture.
#[component]
pub fn AsvsOverviewPage() -> Element {
    let l = use_lang()();
    let overview =
        use_api(move |api, token| async move { api.asvs_overview(&token, lang_code(l)).await });
    rsx! {
        section { class: "asvs",
            div { class: "page-head",
                div {
                    h1 { {Words::OverviewTitle.get(l)} }
                    p { class: "subtitle", {Words::OverviewLead.get(l)} }
                }
            }
            {Loaded::of(l, overview)
                .lead(Words::ErrorLoad.get(l))
                .show(move |data| rsx! { AsvsOverviewTable { lang: l, overview: data.clone() } })}
        }
    }
}

/// Editing payload emitted by [`AsvsProjectBoard`] when saving a requirement decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionSubmit {
    pub req_id: String,
    pub request: AsvsEntryRequest,
}

/// The decision being written: which requirement, and the form's values.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Draft {
    req_id: String,
    status: AsvsDecisionStatus,
    comment: String,
    evidence: String,
}

/// The five figures over the board, each tinted by what it means.
#[component]
fn AsvsKpis(lang: Lang, summary: AsvsSummaryCounts) -> Element {
    let l = lang;
    rsx! {
        div { class: "kpis asvs-kpis",
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiAssessed.get(l)} }
                span { class: "kpi-value", "{summary.assessed}" span { class: "kpi-of", " / {summary.total}" } }
                {bar(summary.assessed, summary.total, "bar-ok")}
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiCompliant.get(l)} }
                span { class: if summary.compliant > 0 { "kpi-value ok-ink" } else { "kpi-value" }, "{summary.compliant}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiFindings.get(l)} }
                span { class: if summary.with_findings > 0 { "kpi-value warning-ink" } else { "kpi-value" }, "{summary.with_findings}" }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiContradicted.get(l)} }
                span { class: if summary.contradicted > 0 { "kpi-value danger-ink" } else { "kpi-value" }, "{summary.contradicted}" }
                span { class: "kpi-note", {Words::KpiContradictedNote.get(l)} }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {Words::KpiSuggested.get(l)} }
                span { class: "kpi-value", "{summary.suggested}" }
                span { class: "kpi-note", {Words::KpiSuggestedNote.get(l)} }
            }
        }
    }
}

/// The chapters as tiles: each its share of compliant requirements, a mark when one is contradicted. A tile
/// filters the table to its chapter; pressed again, it lets go.
#[component]
fn ChapterTiles(
    lang: Lang,
    chapters: Vec<AsvsChapterSummary>,
    selected: Option<String>,
    on_pick: EventHandler<Option<String>>,
) -> Element {
    let l = lang;
    rsx! {
        div { class: "asvs-chapters", role: "group", aria_label: Words::ChaptersLabel.get(l),
            for ch in chapters {
                {
                    let pressed = selected.as_deref() == Some(ch.chapter_id.as_str());
                    let id = ch.chapter_id.clone();
                    rsx! {
                        button { key: "{ch.chapter_id}", r#type: "button", class: "asvs-chapter",
                            aria_pressed: if pressed { "true" } else { "false" },
                            title: "{ch.chapter_id} — {ch.chapter_name}",
                            onclick: move |_| on_pick.call(if pressed { None } else { Some(id.clone()) }),
                            span { class: "chapter-head",
                                strong { "{ch.chapter_id}" }
                                if ch.contradicted > 0 {
                                    span { class: "tag severity-critical", aria_label: Words::KpiContradicted.get(l), "{ch.contradicted}" }
                                }
                            }
                            span { class: "chapter-name", "{ch.chapter_name}" }
                            {bar(ch.compliant, ch.total, "bar-ok")}
                            span { class: "chapter-figures", "{ch.compliant} / {ch.total}" }
                        }
                    }
                }
            }
        }
    }
}

/// One requirement beside the table: what it asks, what was decided and by whom, what the tools found and
/// suggest — and, for whoever may, the decision.
#[component]
fn RequirementPanel(
    lang: Lang,
    req: AsvsRequirementView,
    editable: bool,
    busy: bool,
    on_close: EventHandler<()>,
    on_decide: EventHandler<Draft>,
    on_save: EventHandler<DecisionSubmit>,
) -> Element {
    let l = lang;
    let current = decided(&req);
    let comment = req
        .decision
        .as_ref()
        .and_then(|d| d.comment.clone())
        .unwrap_or_default();
    let evidence = req
        .decision
        .as_ref()
        .and_then(|d| d.evidence_url.clone())
        .unwrap_or_default();
    let open_draft = Draft {
        req_id: req.req_id.clone(),
        status: current,
        comment,
        evidence,
    };
    rsx! {
        aside { class: "preview asvs-preview", tabindex: "-1", aria_label: Words::PreviewLabel.get(l),
            onkeydown: move |event: KeyboardEvent| {
                if event.key() == Key::Escape {
                    on_close.call(());
                }
            },
            div { class: "preview-head",
                h2 { "{req.req_id}" }
                button { r#type: "button", class: "secondary icon-only", aria_label: Words::PreviewClose.get(l),
                    onclick: move |_| on_close.call(()), "\u{00D7}" }
            }
            p { class: "preview-tags",
                span { class: "tag", "{req.level.wire_name()}" } " "
                span { class: divergence_tint(req.divergence), {divergence_words(l, req.divergence)} }
            }
            p { class: "muted", "{req.chapter_id} {req.chapter_name} · {req.section_id} {req.section_name}" }
            p { class: "preview-description", "{req.description}" }
            dl { class: "facts",
                dt { {Words::FieldStatus.get(l)} }
                dd { span { class: decision_tint(current), {decision_words(l, Some(current))} } }
                dt { {Words::ColMeasured.get(l)} }
                dd { {measured_words(l, req.measured)} }
            }
            if let Some(decision) = &req.decision {
                if let Some(comment) = &decision.comment {
                    blockquote { "{comment}" }
                }
                if let Some(url) = &decision.evidence_url {
                    // The server refuses anything but http(s) when a decision is written; a row carried over
                    // by the migration never went through it, so the link is held to the same rule here and
                    // read as plain text otherwise.
                    match safe_href(Some(url)) {
                        Some(href) => rsx! { p { a { href: "{href}", target: "_blank", rel: "noopener noreferrer", "{href}" } } },
                        None => rsx! { p { code { "{url}" } } },
                    }
                }
                p { class: "muted",
                    {fill(Words::DecidedBy.get(l), &[("who", &decision.decided_by), ("at", &minute(decision.decided_at))])}
                }
            }
            if !req.findings.is_empty() {
                h3 { {fill(Words::LinkedFindings.get(l), &[("count", &req.findings.len().to_string())])} }
                ul { class: "asvs-findings",
                    for finding in req.findings.clone() {
                        li { key: "{finding.issue_id}",
                            RouteLink {
                                to: Route::IssueDetail { id: finding.issue_id },
                                label: finding.identifier.clone().unwrap_or_else(|| fill(Words::OpenIssue.get(l), &[("id", &finding.issue_id.to_string())])),
                            }
                            " "
                            span { class: "tag severity-{finding.severity.to_lowercase()}", {super::words::severity(l, Some(&finding.severity.to_lowercase()))} }
                            small { class: "muted",
                                " {finding.tool} · {finding.matched_by}"
                                if let Some(path) = &finding.file_path {
                                    " · {path}"
                                    if let Some(line) = finding.line { ":{line}" }
                                }
                            }
                        }
                    }
                }
            }
            if !req.tests.is_empty() {
                h3 { {fill(Words::LinkedTests.get(l), &[("count", &req.tests.len().to_string())])} }
                ul {
                    for suite in req.tests.clone() {
                        li { key: "{suite.repository_id}-{suite.suite_name}",
                            "{suite.repository} · {suite.suite_name} "
                            small { class: "muted", {fill(Words::TestFigures.get(l), &[
                                ("tests", &suite.tests.to_string()),
                                ("failures", &suite.failures.to_string()),
                                ("errors", &suite.errors.to_string()),
                            ])} }
                        }
                    }
                }
            }
            if let Some(suggestion) = req.suggestion.clone() {
                {
                    let proposed = match suggestion.kind {
                        AsvsSuggestionKind::No => Some(AsvsDecisionStatus::NonCompliant),
                        AsvsSuggestionKind::Yes => Some(AsvsDecisionStatus::Compliant),
                        AsvsSuggestionKind::NotApplicable => Some(AsvsDecisionStatus::NotApplicable),
                        AsvsSuggestionKind::ReviewCode => None,
                    };
                    let req_id = req.req_id.clone();
                    rsx! {
                        aside { class: "suggestion", aria_label: Words::SuggestionTag.get(l),
                            p { span { class: "tag", {Words::SuggestionTag.get(l)} } " " strong { {suggestion_words(l, suggestion.kind)} } }
                            p { "{suggestion.rationale}" }
                            if editable {
                                if let Some(status) = proposed {
                                    div { class: "actions",
                                        if suggestion.supported {
                                            button { r#type: "button", disabled: busy,
                                                onclick: {
                                                    let req_id = req_id.clone();
                                                    let rationale = suggestion.rationale.clone();
                                                    move |_| on_save.call(DecisionSubmit {
                                                        req_id: req_id.clone(),
                                                        request: AsvsEntryRequest { status, comment: Some(rationale.clone()), evidence_url: None },
                                                    })
                                                },
                                                {Words::ApplySuggestion.get(l)} }
                                        }
                                        button { r#type: "button", class: "secondary", disabled: busy,
                                            onclick: {
                                                let req_id = req_id.clone();
                                                let rationale = suggestion.rationale.clone();
                                                move |_| on_decide.call(Draft { req_id: req_id.clone(), status, comment: rationale.clone(), evidence: String::new() })
                                            },
                                            {Words::PrefillSuggestion.get(l)} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if editable {
                div { class: "preview-actions",
                    button { r#type: "button", disabled: busy,
                        onclick: move |_| on_decide.call(open_draft.clone()),
                        {Words::EditDecision.get(l)} }
                }
            }
        }
    }
}

/// The decision's form, in its dialog.
#[component]
fn DecisionForm(
    lang: Lang,
    draft: Draft,
    busy: bool,
    on_submit: EventHandler<DecisionSubmit>,
    on_cancel: EventHandler<()>,
) -> Element {
    let l = lang;
    let mut status = use_signal(|| draft.status);
    let mut comment = use_signal(|| draft.comment.clone());
    let mut evidence = use_signal(|| draft.evidence.clone());
    let req_id = draft.req_id.clone();
    rsx! {
        form { class: "stacked",
            onsubmit: move |ev| {
                ev.prevent_default();
                let evidence = evidence().trim().to_owned();
                on_submit.call(DecisionSubmit {
                    req_id: req_id.clone(),
                    request: AsvsEntryRequest {
                        status: status(),
                        comment: Some(comment()),
                        evidence_url: (!evidence.is_empty()).then_some(evidence),
                    },
                });
            },
            h2 { {fill(Words::DecideTitle.get(l), &[("id", &draft.req_id)])} }
            label { {Words::FieldStatus.get(l)}
                select {
                    onchange: move |ev| {
                        if let Some(parsed) = AsvsDecisionStatus::from_wire(&ev.value()) {
                            status.set(parsed);
                        }
                    },
                    for choice in [
                        AsvsDecisionStatus::Compliant,
                        AsvsDecisionStatus::PartiallyCompliant,
                        AsvsDecisionStatus::NonCompliant,
                        AsvsDecisionStatus::NotApplicable,
                        AsvsDecisionStatus::NotAssessed,
                    ] {
                        option { key: "{choice.wire_name()}", value: "{choice.wire_name()}", selected: status() == choice,
                            {decision_words(l, Some(choice))} }
                    }
                }
            }
            label { {Words::FieldComment.get(l)}
                textarea { rows: "4", value: "{comment}", oninput: move |ev| comment.set(ev.value()) }
            }
            label { {Words::FieldEvidence.get(l)}
                input { r#type: "url", value: "{evidence}", oninput: move |ev| evidence.set(ev.value()) }
            }
            div { class: "actions",
                button { r#type: "submit", disabled: busy, {Words::SaveDecision.get(l)} }
                button { r#type: "button", class: "secondary", onclick: move |_| on_cancel.call(()), {Words::Cancel.get(l)} }
            }
        }
    }
}

/// Pure project ASVS board: the page's head (the target level for whoever may change it, then `children`, the
/// exports), the figures, the chapters, the requirements' table and the requirement opened beside it.
#[component]
pub fn AsvsProjectBoard(
    lang: Lang,
    view: AsvsProjectView,
    editable: bool,
    busy: bool,
    on_level: EventHandler<AsvsLevel>,
    on_save: EventHandler<DecisionSubmit>,
    /// The requirement open beside the table when the board first draws — for the tests, and a link.
    #[props(default)]
    opened: Option<String>,
    #[props(default)] children: Element,
) -> Element {
    let l = lang;
    let mut filter = use_signal(|| RequirementFilter::All);
    let mut chapter = use_signal(|| Option::<String>::None);
    let mut search = use_signal(String::new);
    let mut previewing = use_signal(|| opened.clone());
    let mut drafting = use_signal(|| Option::<Draft>::None);
    let table = use_table_sized(&ASVS_PAGE_SIZES, PAGE_SIZES[0]);

    let needle = search().trim().to_lowercase();
    let in_scope: Vec<AsvsRequirementView> = view
        .requirements
        .iter()
        .filter(|req| chapter().as_deref().is_none_or(|ch| req.chapter_id == ch))
        .filter(|req| {
            needle.is_empty()
                || req.req_id.to_lowercase().contains(&needle)
                || req.description.to_lowercase().contains(&needle)
                || req.section_name.to_lowercase().contains(&needle)
        })
        .cloned()
        .collect();
    let counts: Vec<(RequirementFilter, usize)> = RequirementFilter::ALL
        .iter()
        .map(|f| (*f, in_scope.iter().filter(|req| f.admits(req)).count()))
        .collect();
    let shown: Vec<AsvsRequirementView> = in_scope
        .into_iter()
        .filter(|req| filter().admits(req))
        .collect();
    let total = shown.len();
    let rows = table.arrange(&shown, |req, column| match column {
        "measured" => SortKey::text(measured_words(l, req.measured)),
        "decision" => SortKey::text(decision_words(l, Some(decided(req)))),
        "gap" => SortKey::text(divergence_words(l, req.divergence)),
        _ => catalogue_key(&req.req_id),
    });
    let preview =
        previewing().and_then(|id| view.requirements.iter().find(|r| r.req_id == id).cloned());
    let previewed = preview.is_some();
    let pointers: Vec<AsvsChapterSummary> = view
        .chapters
        .iter()
        .filter(|ch| {
            !ch.pointers.is_empty() && chapter().as_deref() == Some(ch.chapter_id.as_str())
        })
        .cloned()
        .collect();
    let level_word = |level: AsvsLevel| match level {
        AsvsLevel::L1 => Words::LevelL1.get(l),
        AsvsLevel::L2 => Words::LevelL2.get(l),
        AsvsLevel::L3 => Words::LevelL3.get(l),
    };

    rsx! {
        div { class: "page-head with-action",
            div {
                h1 { "{view.project_name} — OWASP ASVS {view.standard_version}" }
                p { class: "subtitle", {fill(Words::Subtitle.get(l), &[
                    ("level", view.target_level.wire_name()),
                    ("total", &view.summary.total.to_string()),
                    ("inventoried", &view.inventoried_repositories.to_string()),
                    ("repos", &view.repository_count.to_string()),
                    ("at", &minute(view.computed_at)),
                ])} }
            }
            div { class: "head-actions",
                if editable {
                    div { class: "segmented text", role: "group", aria_label: Words::TargetLevel.get(l),
                        for level in [AsvsLevel::L1, AsvsLevel::L2, AsvsLevel::L3] {
                            button { key: "{level.wire_name()}", r#type: "button", disabled: busy,
                                aria_pressed: if view.target_level == level { "true" } else { "false" },
                                title: level_word(level),
                                onclick: move |_| if view.target_level != level { on_level.call(level) },
                                "{level.wire_name()}" }
                        }
                    }
                }
                {children}
            }
        }
        p { class: "visually-hidden",
            {fill(Words::SummaryFigures.get(l), &[
                ("assessed", &view.summary.assessed.to_string()),
                ("total", &view.summary.total.to_string()),
                ("compliant", &view.summary.compliant.to_string()),
                ("findings", &view.summary.with_findings.to_string()),
                ("contradicted", &view.summary.contradicted.to_string()),
                ("suggested", &view.summary.suggested.to_string()),
            ])}
        }
        AsvsKpis { lang: l, summary: view.summary.clone() }
        ChapterTiles { lang: l, chapters: view.chapters.clone(), selected: chapter(),
            on_pick: move |picked| chapter.set(picked) }
        for ch in pointers {
            details { key: "ptr-{ch.chapter_id}", class: "card asvs-pointers",
                summary {
                    strong { "{ch.chapter_id} — {ch.chapter_name}" } " · "
                    {fill(Words::ChapterPointers.get(l), &[("count", &ch.pointers.len().to_string())])}
                }
                for ptr in ch.pointers {
                    figure { key: "{ptr.repository_id}-{ptr.path}-{ptr.start_line}",
                        figcaption { "{ptr.repository} · {ptr.path}:{ptr.start_line}-{ptr.end_line}" }
                        pre { code { "{ptr.snippet}" } }
                    }
                }
            }
        }
        div { class: "asvs-bar",
            div { class: "views", role: "group", aria_label: Words::FiltersLabel.get(l),
                for (choice, count) in counts {
                    button { key: "{choice:?}", r#type: "button",
                        aria_pressed: if filter() == choice { "true" } else { "false" },
                        onclick: move |_| filter.set(choice),
                        {choice.word().get(l)} " " span { class: "count", "{count}" } }
                }
            }
            input { r#type: "search", class: "asvs-search", aria_label: Words::SearchLabel.get(l),
                placeholder: Words::SearchPlaceholder.get(l), value: "{search}",
                oninput: move |ev| search.set(ev.value()) }
        }
        if let Some(draft) = drafting() {
            Dialog { label: fill(Words::DecideTitle.get(l), &[("id", &draft.req_id)]), class: "form-dialog",
                on_cancel: move |()| drafting.set(None),
                DecisionForm { key: "{draft.req_id}", lang: l, draft, busy,
                    on_submit: move |submit: DecisionSubmit| { drafting.set(None); on_save.call(submit); },
                    on_cancel: move |()| drafting.set(None) }
            }
        }
        div { class: if previewed { "issues-layout with-preview" } else { "issues-layout" },
            div { class: "issues-main",
                div { class: "table-scroll card flush",
                    table { class: "asvs-requirements",
                        thead { tr {
                            SortHeader { table, column: "id", label: Words::ColRequirement.get(l).to_owned(), class: "requirement" }
                            SortHeader { table, column: "measured", label: Words::ColMeasured.get(l).to_owned() }
                            SortHeader { table, column: "decision", label: Words::FieldStatus.get(l).to_owned() }
                            SortHeader { table, column: "gap", label: Words::ColGap.get(l).to_owned() }
                        } }
                        tbody {
                            if rows.is_empty() {
                                tr { td { colspan: "4", class: "empty", {Words::NoMatchingRequirements.get(l)} } }
                            }
                            for req in rows {
                                {
                                    let id = req.req_id.clone();
                                    let open = previewing().as_deref() == Some(id.as_str());
                                    let status = decided(&req);
                                    rsx! {
                                        tr { key: "{req.req_id}", class: if open { "previewed" } else { "" },
                                            onclick: { let id = id.clone(); move |_| previewing.set(Some(id.clone())) },
                                            td { class: "requirement",
                                                span { class: "requirement-name",
                                                    button { r#type: "button", class: "link-button",
                                                        aria_expanded: if open { "true" } else { "false" },
                                                        onclick: { let id = id.clone(); move |event: MouseEvent| { event.stop_propagation(); previewing.set(Some(id.clone())); } },
                                                        "{req.req_id}" }
                                                    " " span { class: "tag", "{req.level.wire_name()}" }
                                                }
                                                small { class: "cell-line", title: "{req.description}", "{req.description}" }
                                            }
                                            td { {measured_cell(l, req.measured)} }
                                            td { span { class: decision_tint(status), {decision_words(l, Some(status))} } }
                                            td { span { class: divergence_tint(req.divergence), {divergence_words(l, req.divergence)} } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                TablePager { lang: l, table, total }
            }
            if let Some(req) = preview {
                RequirementPanel { key: "{req.req_id}", lang: l, req, editable, busy,
                    on_close: move |()| previewing.set(None),
                    on_decide: move |draft| drafting.set(Some(draft)),
                    on_save }
            }
        }
    }
}

/// `/projects/:id/asvs`: dedicated OWASP ASVS 5.0 assessment screen for one project.
#[component]
pub fn ProjectAsvs(id: i64) -> Element {
    let l = use_lang()();
    let api = use_context::<Api>();
    let session = use_session();
    let role = session().map(|s| s.role());
    let editable = role.is_some_and(Role::can_cause_effects);
    let exports = reads_documents(role);
    let mut data =
        use_api(move |api, token| async move { api.project_asvs(&token, id, lang_code(l)).await });
    crate::page::use_subject(
        crate::app::Route::ProjectAsvs { id },
        data.loaded().map(|v| v.project_name),
    );
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| Option::<String>::None);
    let api_level = api.clone();
    let on_level = move |level: AsvsLevel| {
        let token = Bearer::of(&session());
        let api = api_level.clone();
        busy.set(true);
        error.set(None);
        spawn(async move {
            match api
                .set_project_asvs_level(&token, id, lang_code(l), &AsvsLevelRequest { level })
                .await
            {
                Ok(updated) => {
                    let fresh = Ok(updated);
                    data.set(Some(fresh));
                }
                Err(failed) => error.set(Some(failure_text(l, &failed))),
            }
            busy.set(false);
        });
    };
    let on_save = move |submit: DecisionSubmit| {
        let token = Bearer::of(&session());
        let api = api.clone();
        busy.set(true);
        error.set(None);
        spawn(async move {
            match api
                .save_project_asvs_entry(&token, id, &submit.req_id, lang_code(l), &submit.request)
                .await
            {
                Ok(updated) => {
                    let fresh = Ok(updated);
                    data.set(Some(fresh));
                }
                Err(failed) => error.set(Some(failure_text(l, &failed))),
            }
            busy.set(false);
        });
    };
    // Read with the session and handed to the browser to save, as every other document: one click, no link
    // to click again.
    let offers = vec![
        Offer::new(
            Words::ExportCsv.get(l),
            Document {
                path: format!(
                    "/api/v1/projects/{id}/asvs/export.csv?lang={}",
                    lang_code(l)
                ),
                file: format!("asvs-project-{id}.csv"),
            },
        ),
        Offer::new(
            Words::ExportJson.get(l),
            Document {
                path: format!(
                    "/api/v1/projects/{id}/asvs/export.json?lang={}",
                    lang_code(l)
                ),
                file: format!("asvs-project-{id}.json"),
            },
        ),
    ];
    rsx! {
        section { class: "asvs",
            p { class: "back", Link { to: Route::AsvsOverviewPage {}, "← " {Words::BackToOverview.get(l)} } }
            if let Some(msg) = error() {
                p { class: "error", role: "alert", "{msg}" }
            }
            {Loaded::of(l, data)
                .lead(Words::ErrorLoad.get(l))
                .refusal(move |failed| {
                    (failed.status == 404).then(|| rsx! {
                        h1 { {Words::OverviewTitle.get(l)} }
                        p { class: "empty", {Words::NotFound.get(l)} }
                    })
                })
                .show(move |view| rsx! {
                    AsvsProjectBoard { lang: l, view: view.clone(), editable, busy: busy(),
                        on_level, on_save,
                        if exports {
                            details { class: "row-menu head-menu exports-menu",
                                summary { {Words::Exports.get(l)} " \u{25be}" }
                                div { class: "menu-list",
                                    Downloads { lang: l, offers: offers.clone(), class: "menu-downloads" }
                                }
                            }
                        }
                    }
                })}
        }
    }
}
