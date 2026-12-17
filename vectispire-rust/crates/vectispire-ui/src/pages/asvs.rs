//! Dedicated OWASP ASVS 5.0 project assessment screens (`/asvs` and `/projects/:id/asvs`),
//! intentionally kept separate from `/checklist-templates` (company-specific guidelines).
//!
//! Pure presentation components (`AsvsOverviewTable`, `AsvsProjectBoard`) are rendered directly by
//! `tests/render_asvs.rs` without a browser.

use super::words::minute;
use super::{Loaded, failure_text, use_api};
use crate::api::Api;
use crate::app::{Route, use_lang};
use crate::i18n::asvs::Words;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::asvs::{
    AsvsChapterSummary, AsvsDecisionStatus, AsvsDivergence, AsvsEntryRequest, AsvsLevel,
    AsvsLevelRequest, AsvsMeasuredStatus, AsvsOverview, AsvsProjectView, AsvsRequirementView,
    AsvsSuggestionKind,
};
use vectispire_contracts::role::Role;

const fn lang_code(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Fr => "fr",
    }
}

/// Renders a router [`Link`] when mounted inside a router, or a plain `<a href>` in standalone SSR tests.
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

/// Pure table for `/asvs` (overview across fully visible projects).
#[component]
pub fn AsvsOverviewTable(lang: Lang, overview: AsvsOverview) -> Element {
    let l = lang;
    if overview.projects.is_empty() {
        return rsx! { p { class: "empty", {Words::OverviewEmpty.get(l)} } };
    }
    rsx! {
        div { class: "table-scroll", tabindex: "0", role: "region", aria_label: Words::OverviewTitle.get(l),
            table {
                thead {
                    tr {
                        th { {Words::ColProject.get(l)} }
                        th { {Words::ColSolution.get(l)} }
                        th { {Words::ColLevel.get(l)} }
                        th { {Words::ColProgress.get(l)} }
                        th { {Words::ColCompliant.get(l)} }
                        th { {Words::ColFindings.get(l)} }
                        th { {Words::ColContradicted.get(l)} }
                        th {}
                    }
                }
                tbody {
                    for project in overview.projects {
                        tr { key: "{project.project_id}",
                            td { strong { "{project.project_name}" } }
                            td { {project.solution_name.as_deref().unwrap_or("—")} }
                            td { span { class: "tag", "{project.target_level.wire_name()}" } }
                            td { "{project.summary.assessed} / {project.summary.total}" }
                            td { "{project.summary.compliant}" }
                            td {
                                if project.summary.with_findings > 0 {
                                    span { class: "tag warning", "{project.summary.with_findings}" }
                                } else {
                                    span { "0" }
                                }
                            }
                            td {
                                if project.summary.contradicted > 0 {
                                    span { class: "tag danger", "{project.summary.contradicted}" }
                                } else {
                                    span { "0" }
                                }
                            }
                            td {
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
        section { class: "page",
            h1 { {Words::OverviewTitle.get(l)} }
            p { class: "lead", {Words::OverviewLead.get(l)} }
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

/// Pure project ASVS board (summary, chapter filter, pointers, requirement cards, inline editor).
#[component]
pub fn AsvsProjectBoard(
    lang: Lang,
    view: AsvsProjectView,
    editable: bool,
    busy: bool,
    on_level: EventHandler<AsvsLevel>,
    on_save: EventHandler<DecisionSubmit>,
) -> Element {
    let l = lang;
    let mut filter = use_signal(|| RequirementFilter::All);
    let mut chapter_filter = use_signal(|| Option::<String>::None);
    let mut editing = use_signal(|| Option::<String>::None);
    let mut draft_status = use_signal(|| AsvsDecisionStatus::Compliant);
    let mut draft_comment = use_signal(String::new);
    let mut draft_evidence = use_signal(String::new);

    let selected_chapter = chapter_filter();
    let active_filter = filter();
    let visible_requirements: Vec<AsvsRequirementView> = view
        .requirements
        .iter()
        .filter(|req| {
            if let Some(ch) = selected_chapter.as_deref()
                && req.chapter_id != ch
            {
                return false;
            }
            match active_filter {
                RequirementFilter::All => true,
                RequirementFilter::WithFindings => !req.findings.is_empty(),
                RequirementFilter::Contradicted => req.divergence == AsvsDivergence::Contradicted,
                RequirementFilter::Suggested => req.suggestion.is_some(),
                RequirementFilter::Unassessed => req
                    .decision
                    .as_ref()
                    .and_then(|d| d.status.known())
                    .is_none_or(|s| s == AsvsDecisionStatus::NotAssessed),
            }
        })
        .cloned()
        .collect();

    let chapter_pointers: Vec<AsvsChapterSummary> = view
        .chapters
        .iter()
        .filter(|ch| {
            !ch.pointers.is_empty()
                && selected_chapter
                    .as_deref()
                    .is_none_or(|sel| sel == ch.chapter_id)
        })
        .cloned()
        .collect();

    rsx! {
        p { class: "summary",
            {fill(Words::SummaryFigures.get(l), &[
                ("assessed", &view.summary.assessed.to_string()),
                ("total", &view.summary.total.to_string()),
                ("compliant", &view.summary.compliant.to_string()),
                ("findings", &view.summary.with_findings.to_string()),
                ("contradicted", &view.summary.contradicted.to_string()),
                ("suggested", &view.summary.suggested.to_string()),
            ])}
        }
        p { class: "muted",
            {fill(Words::InventoryStatus.get(l), &[
                ("inventoried", &view.inventoried_repositories.to_string()),
                ("repos", &view.repository_count.to_string()),
            ])}
        }

        if editable {
            div { class: "toolbar",
                span { {Words::TargetLevel.get(l)} ": " }
                for (lvl, label) in [
                    (AsvsLevel::L1, Words::LevelL1.get(l)),
                    (AsvsLevel::L2, Words::LevelL2.get(l)),
                    (AsvsLevel::L3, Words::LevelL3.get(l)),
                ] {
                    button {
                        r#type: "button",
                        class: if view.target_level == lvl { "primary" } else { "secondary" },
                        disabled: busy || view.target_level == lvl,
                        onclick: move |_| on_level.call(lvl),
                        "{label}"
                    }
                }
            }
        }

        div { class: "toolbar",
            for (kind, label) in [
                (RequirementFilter::All, Words::FilterAll.get(l)),
                (RequirementFilter::WithFindings, Words::FilterFindings.get(l)),
                (RequirementFilter::Contradicted, Words::FilterContradicted.get(l)),
                (RequirementFilter::Suggested, Words::FilterSuggested.get(l)),
                (RequirementFilter::Unassessed, Words::FilterUnassessed.get(l)),
            ] {
                button {
                    r#type: "button",
                    class: if active_filter == kind { "primary" } else { "secondary" },
                    onclick: move |_| filter.set(kind),
                    "{label}"
                }
            }
        }

        div { class: "toolbar",
            button {
                r#type: "button",
                class: if selected_chapter.is_none() { "primary" } else { "secondary" },
                onclick: move |_| chapter_filter.set(None),
                {Words::FilterChapterAll.get(l)}
            }
            for ch in view.chapters.clone() {
                button {
                    key: "{ch.chapter_id}",
                    r#type: "button",
                    class: if selected_chapter.as_deref() == Some(ch.chapter_id.as_str()) { "primary" } else { "secondary" },
                    onclick: move |_| chapter_filter.set(Some(ch.chapter_id.clone())),
                    "{ch.chapter_id} ({ch.compliant}/{ch.total})"
                }
            }
        }

        if !chapter_pointers.is_empty() {
            for ch in chapter_pointers {
                details { key: "ptr-{ch.chapter_id}", class: "panel",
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
        }

        if visible_requirements.is_empty() {
            p { class: "empty", {Words::NoMatchingRequirements.get(l)} }
        } else {
            for req in visible_requirements {
                {
                    let req_id = req.req_id.clone();
                    let is_editing = editing().as_deref() == Some(req_id.as_str());
                    let current_status = req
                        .decision
                        .as_ref()
                        .and_then(|d| d.status.known())
                        .unwrap_or(AsvsDecisionStatus::NotAssessed);
                    let current_comment = req
                        .decision
                        .as_ref()
                        .and_then(|d| d.comment.clone())
                        .unwrap_or_default();
                    let current_evidence = req
                        .decision
                        .as_ref()
                        .and_then(|d| d.evidence_url.clone())
                        .unwrap_or_default();
                    let req_id_edit = req_id.clone();
                    let req_id_save = req_id.clone();
                    let suggestion_opt = req.suggestion.clone();
                    let divergence_class = match req.divergence {
                        AsvsDivergence::Contradicted => "tag danger",
                        AsvsDivergence::Consistent => "tag ok",
                        AsvsDivergence::Understated => "tag warning",
                        _ => "tag",
                    };
                    rsx! {
                        article { key: "{req.req_id}", class: "card",
                            header {
                                strong { "{req.req_id}" } " "
                                span { class: "tag", "{req.level.wire_name()}" } " "
                                span { class: "muted", "{req.chapter_id} · {req.section_name}" } " "
                                span { class: "{divergence_class}", {divergence_words(l, req.divergence)} }
                            }
                            p { "{req.description}" }
                            p { class: "muted",
                                strong { {decision_words(l, Some(current_status))} }
                                " · "
                                {measured_words(l, req.measured)}
                            }
                            if let Some(decision) = &req.decision {
                                if let Some(comment) = &decision.comment {
                                    blockquote { "{comment}" }
                                }
                                if let Some(url) = &decision.evidence_url {
                                    p { a { href: "{url}", target: "_blank", rel: "noopener noreferrer", "{url}" } }
                                }
                                p { class: "muted",
                                    {fill(Words::DecidedBy.get(l), &[
                                        ("who", &decision.decided_by),
                                        ("at", &minute(decision.decided_at)),
                                    ])}
                                }
                            }

                            if !req.findings.is_empty() {
                                details {
                                    summary { {fill(Words::LinkedFindings.get(l), &[("count", &req.findings.len().to_string())])} }
                                    ul {
                                        for finding in req.findings.clone() {
                                            li { key: "{finding.issue_id}",
                                                RouteLink {
                                                    to: Route::IssueDetail { id: finding.issue_id },
                                                    label: fill(Words::OpenIssue.get(l), &[("id", &finding.issue_id.to_string())]),
                                                }
                                                " · [{finding.severity}] · {finding.tool} · {finding.matched_by}"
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
                                details {
                                    summary { {fill(Words::LinkedTests.get(l), &[("count", &req.tests.len().to_string())])} }
                                    ul {
                                        for suite in req.tests.clone() {
                                            li { key: "{suite.repository_id}-{suite.suite_name}",
                                                "{suite.repository} · {suite.suite_name} ({suite.tests} tests, {suite.failures} fail, {suite.errors} err)"
                                            }
                                        }
                                    }
                                }
                            }

                            if let Some(suggestion) = suggestion_opt {
                                {
                                    let s_kind = suggestion.kind;
                                    let s_rationale = suggestion.rationale.clone();
                                    let s_rationale_prefill = suggestion.rationale.clone();
                                    let s_supported = suggestion.supported;
                                    let req_id_apply = req_id.clone();
                                    let req_id_prefill = req_id.clone();
                                    let proposed_status = match s_kind {
                                        AsvsSuggestionKind::No => Some(AsvsDecisionStatus::NonCompliant),
                                        AsvsSuggestionKind::Yes => Some(AsvsDecisionStatus::Compliant),
                                        AsvsSuggestionKind::NotApplicable => Some(AsvsDecisionStatus::NotApplicable),
                                        AsvsSuggestionKind::ReviewCode => None,
                                    };
                                    rsx! {
                                        aside { class: "suggestion", aria_label: Words::SuggestionTag.get(l),
                                            p {
                                                span { class: "tag", {Words::SuggestionTag.get(l)} } " "
                                                strong { {suggestion_words(l, s_kind)} }
                                            }
                                            p { "{suggestion.rationale}" }
                                            if editable {
                                                if let Some(target_status) = proposed_status {
                                                    div { class: "actions",
                                                        if s_supported {
                                                            button {
                                                                r#type: "button",
                                                                disabled: busy,
                                                                onclick: move |_| on_save.call(DecisionSubmit {
                                                                    req_id: req_id_apply.clone(),
                                                                    request: AsvsEntryRequest {
                                                                        status: target_status,
                                                                        comment: Some(s_rationale.clone()),
                                                                        evidence_url: None,
                                                                    },
                                                                }),
                                                                {Words::ApplySuggestion.get(l)}
                                                            }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "secondary",
                                                            disabled: busy,
                                                            onclick: move |_| {
                                                                draft_status.set(target_status);
                                                                draft_comment.set(s_rationale_prefill.clone());
                                                                draft_evidence.set(String::new());
                                                                editing.set(Some(req_id_prefill.clone()));
                                                            },
                                                            {Words::PrefillSuggestion.get(l)}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if editable && !is_editing {
                                div { class: "actions",
                                    button {
                                        r#type: "button",
                                        class: "secondary",
                                        disabled: busy,
                                        onclick: move |_| {
                                            draft_status.set(current_status);
                                            draft_comment.set(current_comment.clone());
                                            draft_evidence.set(current_evidence.clone());
                                            editing.set(Some(req_id_edit.clone()));
                                        },
                                        {Words::EditDecision.get(l)}
                                    }
                                }
                            }

                            if editable && is_editing {
                                form {
                                    onsubmit: move |ev| {
                                        ev.prevent_default();
                                        let req_payload = AsvsEntryRequest {
                                            status: draft_status(),
                                            comment: Some(draft_comment()),
                                            evidence_url: Some(draft_evidence()),
                                        };
                                        editing.set(None);
                                        on_save.call(DecisionSubmit {
                                            req_id: req_id_save.clone(),
                                            request: req_payload,
                                        });
                                    },
                                    label { {Words::FieldStatus.get(l)}
                                        select {
                                            value: "{draft_status().wire_name()}",
                                            onchange: move |ev| {
                                                if let Some(parsed) = AsvsDecisionStatus::from_wire(&ev.value()) {
                                                    draft_status.set(parsed);
                                                }
                                            },
                                            option { value: "COMPLIANT", {Words::DecisionCompliant.get(l)} }
                                            option { value: "PARTIALLY_COMPLIANT", {Words::DecisionPartial.get(l)} }
                                            option { value: "NON_COMPLIANT", {Words::DecisionNonCompliant.get(l)} }
                                            option { value: "NOT_APPLICABLE", {Words::DecisionNotApplicable.get(l)} }
                                            option { value: "NOT_ASSESSED", {Words::DecisionNotAssessed.get(l)} }
                                        }
                                    }
                                    label { {Words::FieldComment.get(l)}
                                        textarea {
                                            rows: "3",
                                            value: "{draft_comment()}",
                                            oninput: move |ev| draft_comment.set(ev.value()),
                                        }
                                    }
                                    label { {Words::FieldEvidence.get(l)}
                                        input {
                                            r#type: "url",
                                            value: "{draft_evidence()}",
                                            oninput: move |ev| draft_evidence.set(ev.value()),
                                        }
                                    }
                                    div { class: "actions",
                                        button { r#type: "submit", disabled: busy, {Words::SaveDecision.get(l)} }
                                        button {
                                            r#type: "button",
                                            class: "secondary",
                                            onclick: move |_| editing.set(None),
                                            {Words::Cancel.get(l)}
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

/// `/projects/:id/asvs`: dedicated OWASP ASVS 5.0 assessment screen for one project.
#[component]
pub fn ProjectAsvs(id: i64) -> Element {
    let l = use_lang()();
    let api = use_context::<Api>();
    let session = use_session();
    let editable = session()
        .map(|s| s.role())
        .is_some_and(Role::can_cause_effects);

    let mut data =
        use_api(move |api, token| async move { api.project_asvs(&token, id, lang_code(l)).await });
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| Option::<String>::None);
    let mut csv_export = use_signal(|| Option::<String>::None);
    let mut json_export = use_signal(|| Option::<String>::None);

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
                    data.set(Some(Ok(updated)));
                    csv_export.set(None);
                    json_export.set(None);
                }
                Err(failed) => error.set(Some(failure_text(l, &failed))),
            }
            busy.set(false);
        });
    };

    let api_save = api.clone();
    let on_save = move |submit: DecisionSubmit| {
        let token = Bearer::of(&session());
        let api = api_save.clone();
        busy.set(true);
        error.set(None);
        spawn(async move {
            match api
                .save_project_asvs_entry(&token, id, &submit.req_id, lang_code(l), &submit.request)
                .await
            {
                Ok(updated) => {
                    data.set(Some(Ok(updated)));
                    csv_export.set(None);
                    json_export.set(None);
                }
                Err(failed) => error.set(Some(failure_text(l, &failed))),
            }
            busy.set(false);
        });
    };

    let api_csv = api.clone();
    let export_csv = move |_| {
        let token = Bearer::of(&session());
        let api = api_csv.clone();
        busy.set(true);
        error.set(None);
        spawn(async move {
            match api.export_project_asvs_csv(&token, id, lang_code(l)).await {
                Ok(text) => csv_export.set(Some(text)),
                Err(failed) => error.set(Some(failure_text(l, &failed))),
            }
            busy.set(false);
        });
    };

    let api_json = api;
    let export_json = move |_| {
        let token = Bearer::of(&session());
        let api = api_json.clone();
        busy.set(true);
        error.set(None);
        spawn(async move {
            match api.export_project_asvs_json(&token, id, lang_code(l)).await {
                Ok(text) => json_export.set(Some(text)),
                Err(failed) => error.set(Some(failure_text(l, &failed))),
            }
            busy.set(false);
        });
    };

    rsx! {
        section { class: "page",
            p {
                Link { to: Route::AsvsOverviewPage {}, {Words::BackToOverview.get(l)} }
            }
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
                .show(move |view| {
                    let project_name = view.project_name.clone();
                    rsx! {
                        h1 { "{project_name} — OWASP ASVS {view.standard_version}" }
                        div { class: "toolbar",
                            button { r#type: "button", class: "secondary", disabled: busy(), onclick: export_csv, {Words::ExportCsv.get(l)} }
                            if let Some(csv) = csv_export() {
                                a { href: "data:text/csv;charset=utf-8,{crate::api::encoded(&csv)}", download: "asvs-project-{id}.csv", {Words::ExportCsv.get(l)} }
                            }
                            button { r#type: "button", class: "secondary", disabled: busy(), onclick: export_json, {Words::ExportJson.get(l)} }
                            if let Some(json) = json_export() {
                                a { href: "data:application/json;charset=utf-8,{crate::api::encoded(&json)}", download: "asvs-project-{id}.json", {Words::ExportJson.get(l)} }
                            }
                        }
                        AsvsProjectBoard {
                            lang: l,
                            view: view.clone(),
                            editable,
                            busy: busy(),
                            on_level,
                            on_save,
                        }
                    }
                })}
        }
    }
}
