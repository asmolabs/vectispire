//! Decision 0051 on a project's checklist: a model's suggestions, the progress across revisions — pure
//! components, rendered without a browser by `tests/render_checklists.rs`.
//!
//! **A suggestion never looks like an answer.** Every card says it is a model's and not an answer, names
//! the model, shows the code it quotes — or says it quotes none — and offers what a person may do with it:
//! answer as suggested (only a *yes* or a *no* resting on a quote that was checked), write an answer from it
//! (the answer form, filled in, the person free to change all of it), or dismiss it. The screen sends; the
//! server decides, and the answer it records is the person's.

use super::words::minute;
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::checklists::progress::{ChangeKind, ProgressView, Split};
use vectispire_contracts::checklists::suggestions::{
    ChapterOutcome, LineSuggestion, ProposedValue, RequestStatus, RequestView, SuggestionsView,
    Support,
};

/// What a person does with a suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuggestionAct {
    /// Answered as suggested: the value and the rationale, the person the author.
    Accept,
    /// The answer form, filled in from the suggestion.
    Edit,
    Dismiss,
}

#[must_use]
pub fn proposed_words(lang: Lang, value: Option<ProposedValue>) -> &'static str {
    match value {
        Some(ProposedValue::Yes) => Words::SValueYes.get(lang),
        Some(ProposedValue::No) => Words::SValueNo.get(lang),
        Some(ProposedValue::NotApplicable) => Words::SValueNotApplicable.get(lang),
        Some(ProposedValue::Undetermined) | None => Words::SValueUndetermined.get(lang),
    }
}

/// Whether a person may take a suggestion as it is, in one act: a supported *yes* or *no*, not dismissed —
/// the server's own rule (`SuggestionRow::one_click`), said here so the button is not offered in vain.
#[must_use]
pub fn one_click(suggestion: &LineSuggestion) -> bool {
    suggestion.support.is(Support::Supported)
        && suggestion.dismissed_at.is_none()
        && matches!(
            suggestion.value.known(),
            Some(ProposedValue::Yes | ProposedValue::No)
        )
}

/// One line's suggestion, under the line.
#[component]
pub fn SuggestionCard(
    lang: Lang,
    suggestion: LineSuggestion,
    editable: bool,
    busy: bool,
    on_act: EventHandler<SuggestionAct>,
) -> Element {
    let l = lang;
    let s = suggestion;
    let dropped = s.citations_offered - s.citations_kept;
    let open = s.dismissed_at.is_none() && !s.bound;
    let answerable = editable && open && s.value.known().and_then(ProposedValue::answer).is_some();
    rsx! {
        aside { class: "suggestion", aria_label: Words::SMarker.get(l),
            p { span { class: "tag", {Words::SMarker.get(l)} } " "
                span { class: "muted", {fill(Words::SBy.get(l), &[("model", &s.model), ("at", &minute(s.created_at))])} } }
            p { strong { {proposed_words(l, s.value.known())} } " — "
                if s.support.is(Support::Supported) {
                    span { {Words::SSupported.get(l)} }
                } else {
                    span { class: "tag warning", {Words::SUnsupported.get(l)} }
                }
            }
            if !s.rationale.is_empty() { blockquote { "{s.rationale}" } }
            for citation in s.citations.clone() {
                figure { key: "{citation.path}-{citation.start_line}",
                    figcaption { {fill(Words::SCitation.get(l), &[
                        ("repository", &citation.repository), ("path", &citation.path),
                        ("start", &citation.start_line.to_string()), ("end", &citation.end_line.to_string()),
                    ])} }
                    pre { code { "{citation.quote}" } }
                }
            }
            if dropped > 0 {
                p { class: "muted", {fill(Words::SCitationsDropped.get(l), &[
                    ("dropped", &dropped.to_string()), ("offered", &s.citations_offered.to_string()),
                ])} }
            }
            if s.accepted { p { class: "muted", {Words::SAccepted.get(l)} } }
            if let (Some(who), Some(at)) = (&s.dismissed_by, s.dismissed_at) {
                p { class: "muted", {fill(Words::SDismissed.get(l), &[("who", who), ("at", &minute(at))])} }
            }
            if editable && open {
                div { class: "actions",
                    if one_click(&s) && !s.accepted {
                        button { r#type: "button", disabled: busy, onclick: move |_| on_act.call(SuggestionAct::Accept), {Words::SAcceptBtn.get(l)} }
                    }
                    if answerable {
                        button { r#type: "button", disabled: busy, onclick: move |_| on_act.call(SuggestionAct::Edit), {Words::SEditBtn.get(l)} }
                    }
                    button { r#type: "button", class: "secondary", disabled: busy, onclick: move |_| on_act.call(SuggestionAct::Dismiss), {Words::SDismissBtn.get(l)} }
                }
            }
        }
    }
}

fn status_words(lang: Lang, request: &RequestView) -> &'static str {
    match request.status.known() {
        Some(RequestStatus::Running) => Words::SStatusRunning.get(lang),
        Some(RequestStatus::Completed) => Words::SStatusCompleted.get(lang),
        Some(RequestStatus::Interrupted) | None => Words::SStatusInterrupted.get(lang),
    }
}

/// One chapter's outcome of a request, in the reader's words.
#[must_use]
pub fn outcome_words(lang: Lang, chapter: &str, request: &RequestView) -> String {
    let Some(result) = request.outcomes.get(chapter) else {
        return format!("{chapter}: {}", Words::SStatusRunning.get(lang));
    };
    match result.outcome {
        ChapterOutcome::Suggested => fill(
            Words::SOutcomeSuggested.get(lang),
            &[
                ("chapter", chapter),
                ("count", &result.suggestions.to_string()),
            ],
        ),
        ChapterOutcome::Failed => fill(
            Words::SOutcomeFailed.get(lang),
            &[
                ("chapter", chapter),
                ("error", result.error.as_deref().unwrap_or("")),
            ],
        ),
        ChapterOutcome::NoExcerpts => {
            fill(Words::SOutcomeNoExcerpts.get(lang), &[("chapter", chapter)])
        }
        ChapterOutcome::NothingToSuggest => {
            fill(Words::SOutcomeNothing.get(lang), &[("chapter", chapter)])
        }
    }
}

/// The panel above the lines: whether a model may be asked, the chapters, the requests and their outcomes.
#[component]
pub fn SuggestionsPanel(
    lang: Lang,
    view: SuggestionsView,
    /// A writer on a draft that is its template's newest revision.
    asks: bool,
    busy: bool,
    on_ask: EventHandler<Vec<String>>,
    on_excerpts: EventHandler<bool>,
    on_exchange: EventHandler<i64>,
) -> Element {
    let l = lang;
    let mut chosen = use_signal(Vec::<String>::new);
    let excerpts_on = view.excerpts_requested;
    rsx! {
        section { class: "suggestions",
            h3 { {Words::STitle.get(l)} }
            p { class: "muted", {Words::SIntro.get(l)} }
            if !view.available {
                p { class: "muted", {Words::SOff.get(l)} }
            }
            p { {if excerpts_on { Words::SExcerptsOn.get(l) } else { Words::SExcerptsOff.get(l) }} }
            if asks {
                button { r#type: "button", class: "secondary", disabled: busy, onclick: move |_| on_excerpts.call(!excerpts_on),
                    {if excerpts_on { Words::SExcerptsDisable.get(l) } else { Words::SExcerptsEnable.get(l) }} }
            }
            if asks && view.available && !view.chapters.is_empty() {
                form { onsubmit: move |e: FormEvent| { e.prevent_default(); if !chosen().is_empty() { on_ask.call(chosen()); } },
                    fieldset {
                        legend { {Words::SChapters.get(l)} }
                        for chapter in view.chapters.clone() {
                            label { key: "{chapter.chapter}",
                                input { r#type: "checkbox", checked: chosen().contains(&chapter.chapter),
                                    onchange: {
                                        let name = chapter.chapter.clone();
                                        move |_| chosen.with_mut(|c| if let Some(at) = c.iter().position(|n| *n == name) { c.remove(at); } else { c.push(name.clone()); })
                                    } }
                                {fill(if chapter.excerpts { Words::SChapter.get(l) } else { Words::SChapterNoExcerpts.get(l) },
                                    &[("chapter", &chapter.chapter), ("lines", &chapter.lines.to_string())])}
                            }
                        }
                    }
                    button { r#type: "submit", disabled: busy || chosen().is_empty(), {Words::SAskBtn.get(l)} }
                }
            }
            if !view.requests.is_empty() {
                h4 { {Words::SRequests.get(l)} }
                ul {
                    for request in view.requests.clone() {
                        li { key: "{request.id}",
                            {fill(Words::SRequest.get(l), &[
                                ("id", &request.id.to_string()), ("who", &request.requested_by),
                                ("at", &minute(request.requested_at)), ("model", &request.model),
                                ("prompt", request.prompt_version.get(..12).unwrap_or(&request.prompt_version)),
                            ])}
                            " " span { class: "tag", {status_words(l, &request)} }
                            ul {
                                for chapter in request.chapters.clone() {
                                    li { key: "{chapter}", {outcome_words(l, &chapter, &request)} }
                                }
                            }
                            if request.outcomes.values().any(|o| o.exchange_sha256.is_some()) {
                                button { r#type: "button", class: "secondary", onclick: {
                                        let id = request.id;
                                        move |_| on_exchange.call(id)
                                    }, {Words::SExchangeBtn.get(l)} }
                            }
                        }
                    }
                }
            }
            if view.lines.is_empty() { p { class: "muted", {Words::SNone.get(l)} } }
        }
    }
}

fn split(s: Split) -> String {
    format!(
        "{} ({} / {} / {})",
        s.total(),
        s.person,
        s.measurement,
        s.suggestion
    )
}

fn change_words(lang: Lang, kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Regression => Words::GRegression.get(lang),
        ChangeKind::Improvement => Words::GImprovement.get(lang),
        ChangeKind::NewlyNotApplicable => Words::GNewlyNotApplicable.get(lang),
        ChangeKind::TextChanged => Words::GTextChanged.get(lang),
    }
}

/// A template's revisions, chapter by chapter, and what changed from one to the next.
#[component]
pub fn ProgressPanel(lang: Lang, progress: ProgressView) -> Element {
    let l = lang;
    rsx! {
        section { class: "progress",
            h3 { {Words::GTitle.get(l)} " — " span { class: "muted", "{progress.template_name}" } }
            p { class: "muted", {Words::GIntro.get(l)} }
            for revision in progress.revisions.clone() {
                section { key: "{revision.revision}",
                    h4 { {fill(Words::GRevision.get(l), &[
                        ("revision", &revision.revision.to_string()), ("status", &revision.status),
                        ("version", &revision.version.to_string()),
                    ])} }
                    if let Some(carried) = &revision.carried_from {
                        p { class: "muted", {fill(Words::GCarried.get(l), &[
                            ("revision", &carried.revision.to_string()), ("template", &carried.template_slug),
                        ])} }
                    }
                    table {
                        thead { tr {
                            th { {Words::GDomain.get(l)} }
                            th { {Words::GLines.get(l)} }
                            th { {Words::GYes.get(l)} }
                            th { {Words::GNo.get(l)} }
                            th { {Words::GNotApplicable.get(l)} }
                            th { {Words::GUnanswered.get(l)} }
                            th { {Words::GAgreement.get(l)} }
                        } }
                        tbody {
                            for domain in revision.domains.clone() {
                                tr { key: "{domain.domain}",
                                    td { "{domain.domain}" }
                                    td { "{domain.lines}" }
                                    td { {split(domain.yes)} }
                                    td { {split(domain.no)} }
                                    td { {split(domain.not_applicable)} }
                                    td { "{domain.unanswered}" }
                                    td { {format!("{} / {} / {} / {}", domain.agreement.suggested, domain.agreement.accepted_unchanged,
                                        domain.agreement.accepted_with_other_comment, domain.agreement.answered_otherwise)} }
                                }
                            }
                        }
                    }
                    if revision.carried_from.is_none() && progress.revisions.first().map(|r| r.revision) != Some(revision.revision) {
                        h5 { {Words::GChanges.get(l)} }
                        if revision.changes.is_empty() {
                            p { class: "muted", {Words::GNoChange.get(l)} }
                        } else {
                            ul {
                                for change in revision.changes.clone() {
                                    li { key: "{change.item_key}",
                                        span { class: if change.kind == ChangeKind::Regression { "tag danger" } else { "tag" }, {change_words(l, change.kind)} }
                                        " " {fill(Words::GChange.get(l), &[
                                            ("key", &change.item_key),
                                            ("from", change.from.as_deref().unwrap_or("—")),
                                            ("to", change.to.as_deref().unwrap_or("—")),
                                        ])}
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
