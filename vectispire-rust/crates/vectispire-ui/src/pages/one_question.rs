//! "One question at a time": the lines of a project's checklist asked of the reader, one card after the other.
//!
//! **A route through the same checklist, not a second one**: it answers and confirms through the table's own writes
//! (`answer_line`, `confirm_line`) with the revision's edition, so four-eyes, sign-off, the history and the signed
//! export see nothing new; a refusal reads as the table's. The questions are the weekly reminder's — the lines
//! naming a profile linked to the reader, unanswered or carried and waiting for confirmation — so "5 questions"
//! on "My work" opens on five cards.

use super::{
    Loaded, LoadedValue, answer_words, checklist_refusal, my_profiles, use_api, use_api_when,
};
use crate::api::Refused;
use crate::app::{Route, use_lang};
use crate::i18n::project_glance::Words;
use crate::i18n::{Lang, fill};
use crate::session::Bearer;
use dioxus::prelude::*;
use vectispire_contracts::checklists::answers::{ChecklistAnswer, ChecklistStatus, LineProblem};
use vectispire_contracts::checklists::items::EvidenceKind;
use vectispire_contracts::checklists::requests::AnswerRequest;
use vectispire_contracts::checklists::views::{ChecklistView, LineView};
use vectispire_kernel::lenient::Lenient;

/// Still waits on someone: no answer, or one carried from the previous revision and not yet confirmed — what the
/// reminder counts.
#[must_use]
pub fn waits(line: &LineView) -> bool {
    line.problems.iter().any(|p| {
        matches!(
            p,
            LineProblem::Unanswered | LineProblem::AwaitingConfirmation
        )
    })
}

/// The cards, in the checklist's order: the lines asked of `mine` that still wait, and those answered during this
/// visit — kept, so that "Previous" goes back to an answer just given and the count does not shrink under the
/// reader's eyes.
#[must_use]
pub fn sequence(view: &ChecklistView, mine: &[String], answered_here: &[i64]) -> Vec<LineView> {
    let mut lines: Vec<LineView> = view
        .lines
        .iter()
        .filter(|line| line.profiles.iter().any(|p| mine.contains(p)))
        .filter(|line| waits(line) || answered_here.contains(&line.item_id))
        .cloned()
        .collect();
    lines.sort_by_key(|line| line.position);
    lines
}

/// What the card's buttons ask for.
#[derive(Debug, Clone, PartialEq)]
pub enum CardAct {
    Answer(ChecklistAnswer),
    Confirm,
    Comment(String),
    Previous,
    Next,
}

/// One question — a pure component: the page holds the comment and sends the writes.
#[component]
pub fn QuestionCard(
    lang: Lang,
    line: LineView,
    view: ChecklistView,
    at: usize,
    total: usize,
    comment: String,
    busy: bool,
    refusal: Option<String>,
    on_act: EventHandler<CardAct>,
) -> Element {
    let l = lang;
    let words = view.answer_words.clone();
    let awaiting = line.problems.contains(&LineProblem::AwaitingConfirmation);
    let saved = line
        .answer
        .as_ref()
        .filter(|a| !a.withdrawn && !a.needs_confirmation);
    let proof = EvidenceKind::from_wire(&line.evidence_kind).unwrap_or(EvidenceKind::None)
        != EvidenceKind::None;
    let argued = !comment.trim().is_empty();
    let mut choices = vec![
        (ChecklistAnswer::Yes, words.yes.clone()),
        (ChecklistAnswer::No, words.no.clone()),
    ];
    if view.offers_not_applicable {
        let said = words
            .not_applicable
            .clone()
            .unwrap_or_else(|| answer_words(l, &Lenient::read("not_applicable"), &words));
        choices.push((ChecklistAnswer::NotApplicable, said));
    }
    rsx! {
        article { class: "card question",
            p { class: "muted", {fill(Words::QuestionOf.get(l), &[("at", &(at + 1).to_string()), ("total", &total.to_string())])}
                if !line.domain.is_empty() { " \u{b7} " {line.domain.clone()} } }
            h2 { {line.control.clone()} }
            if !line.objective.is_empty() {
                p { class: "explain", {line.objective.clone()} }
            }
            if awaiting {
                if let Some(carried) = line.answer.as_ref() {
                    p { class: "carried",
                        {fill(Words::Carried.get(l), &[("value", &answer_words(l, &carried.value, &words))])} " "
                        button { r#type: "button", class: "button", disabled: busy, onclick: move |_| on_act.call(CardAct::Confirm),
                            {Words::StillTrue.get(l)} }
                    }
                }
            }
            if let Some(given) = saved {
                p { class: "saved", role: "status",
                    "\u{2713} " {fill(Words::Saved.get(l), &[("value", &answer_words(l, &given.value, &words))])} }
            }
            label { class: "field",
                span { {Words::Comment.get(l)} }
                textarea { rows: 2, value: "{comment}", disabled: busy,
                    oninput: move |e| on_act.call(CardAct::Comment(e.value())) }
            }
            div { class: "answers", role: "group",
                for (value, said) in choices {
                    button { r#type: "button",
                        class: if saved.is_some_and(|g| g.value.is(value)) { "button primary" } else { "button" },
                        // A "no" or "not applicable" without its reason is refused by the server; said here first.
                        disabled: busy || (value.requires_comment() && !argued),
                        onclick: move |_| on_act.call(CardAct::Answer(value)),
                        {said} }
                }
            }
            if !argued {
                p { class: "hint", {Words::CommentFirst.get(l)} }
            }
            if proof {
                p { class: "hint", {Words::ProofAsked.get(l)} }
            }
            if let Some(refused) = refusal {
                p { class: "error", role: "alert", {fill(Words::Refused.get(l), &[("detail", &refused)])} }
            }
            div { class: "actions",
                button { r#type: "button", class: "button", disabled: at == 0, onclick: move |_| on_act.call(CardAct::Previous),
                    {Words::Previous.get(l)} }
                button { r#type: "button", class: "button", onclick: move |_| on_act.call(CardAct::Next),
                    {Words::Next.get(l)} }
            }
        }
    }
}

/// What is said past the last card, or instead of any — a pure component. `remaining` counts the cards still
/// waiting: a reader who pressed "Next" through the questions is told they wait, never that they are done.
#[component]
pub fn QuestionsState(
    lang: Lang,
    open: bool,
    asked: bool,
    cards: usize,
    remaining: usize,
    on_restart: EventHandler<()>,
) -> Element {
    let l = lang;
    if !open {
        return rsx! { p { class: "empty", {Words::Closed.get(l)} } };
    }
    if !asked {
        return rsx! { p { class: "empty", {Words::NotYours.get(l)} } };
    }
    if remaining > 0 {
        return rsx! {
            p { class: "empty",
                {if remaining == 1 { Words::SkippedOne.get(l).to_owned() } else { fill(Words::Skipped.get(l), &[("count", &remaining.to_string())]) }}
                " "
                button { r#type: "button", class: "button", onclick: move |_| on_restart.call(()), {Words::BackToFirst.get(l)} }
            }
        };
    }
    if cards > 0 {
        rsx! { p { class: "done", role: "status", "\u{2713} " {Words::AllDone.get(l)} } }
    } else {
        rsx! { p { class: "empty", {Words::NothingLeft.get(l)} } }
    }
}

#[component]
pub fn OneQuestion(id: i64) -> Element {
    let l = use_lang()();
    let session = crate::session::use_session();
    let api = use_context::<crate::api::Api>();
    let contacts =
        use_api(move |api, token| async move { api.checklist_contacts(&token, id).await });
    let revision = move || contacts.loaded().and_then(|c| c.revision);
    let mut view = use_api_when(move |api, token| {
        revision().map(|revision| async move { api.checklist(&token, id, revision).await })
    });
    crate::page::use_subject(
        Route::OneQuestion { id },
        view.loaded().map(|v| v.project_name),
    );
    let mut at = use_signal(|| 0_usize);
    let mut answered_here = use_signal(Vec::<i64>::new);
    let mut comment = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut refusal = use_signal(|| None::<String>);

    let body = Loaded::of(l, contacts).lead(Words::QuestionsLoadFailed.get(l)).show(|contacts| {
        if contacts.revision.is_none() {
            return rsx! { p { class: "empty", {Words::NoChecklist.get(l)} } };
        }
        let contacts = contacts.clone();
        Loaded::asked(l, view).lead(Words::QuestionsLoadFailed.get(l)).unasked(rsx! {}).show(|checklist| {
            let mine = my_profiles(&checklist.lines, Some(&contacts));
            let open = checklist.checklist.status.is(ChecklistStatus::Draft);
            let cards = if open { sequence(checklist, &mine, &answered_here()) } else { Vec::new() };
            let labels: Vec<String> = contacts.profiles.iter().filter(|p| p.mine).map(|p| p.label.clone()).collect();
            let head = rsx! {
                if !labels.is_empty() {
                    p { class: "subtitle", {fill(Words::AskedOfYou.get(l), &[("profiles", &labels.join(", ")), ("project", &checklist.project_name)])} }
                }
            };
            let Some(line) = cards.get(at()).cloned() else {
                let remaining = cards.iter().filter(|line| waits(line)).count();
                return rsx! {
                    {head}
                    QuestionsState { lang: l, open, asked: !mine.is_empty(), cards: cards.len(), remaining,
                        on_restart: move |()| at.set(0) }
                };
            };
            let (revision, edition, item) = (checklist.checklist.revision, checklist.checklist.edition, line.item_id);
            let authors = checklist.authors.clone();
            let api = api.clone();
            let mut send = move |write: std::pin::Pin<Box<dyn Future<Output = Result<ChecklistView, Box<Refused>>>>>| {
                let authors = authors.clone();
                busy.set(true);
                spawn(async move {
                    match write.await {
                        Ok(_) => {
                            refusal.set(None);
                            comment.set(String::new());
                            if !answered_here.peek().contains(&item) {
                                answered_here.write().push(item);
                            }
                            *at.write() += 1;
                            view.restart();
                        }
                        Err(refused) => refusal.set(Some(
                            checklist_refusal(l, &refused, &authors)
                                .map_or_else(|| refused.failure.detail.clone(), |(said, _)| said),
                        )),
                    }
                    busy.set(false);
                });
            };
            let total = cards.len();
            rsx! {
                {head}
                QuestionCard { lang: l, line, view: checklist.clone(), at: at(), total, comment: comment(), busy: busy(), refusal: refusal(),
                    on_act: move |act: CardAct| match act {
                        CardAct::Comment(text) => comment.set(text),
                        CardAct::Previous => { refusal.set(None); comment.set(String::new()); at.set(at().saturating_sub(1)); }
                        CardAct::Next => { refusal.set(None); comment.set(String::new()); at.set(at() + 1); }
                        CardAct::Confirm => {
                            let (api, token) = (api.clone(), Bearer::of(&session.peek()));
                            send(Box::pin(async move { api.confirm_line(&token, id, revision, item, edition).await }));
                        }
                        CardAct::Answer(value) => {
                            let (api, token) = (api.clone(), Bearer::of(&session.peek()));
                            let request = AnswerRequest {
                                value: Some(value.wire_name().to_owned()),
                                comment: Some(comment.peek().trim().to_owned()).filter(|c| !c.is_empty()),
                                measurement_digest: None,
                                edition: Some(edition),
                                suggestion_id: None,
                            };
                            send(Box::pin(async move { api.answer_line(&token, id, revision, item, &request).await }));
                        }
                    }
                }
            }
        })
    });
    rsx! {
        section { class: "one-question",
            div { class: "page-head",
                h1 { {Words::QuestionsTitle.get(l)} }
            }
            {body}
            p { super::RouteLink { to: Route::ProjectChecklist { id }, class: "more-link".to_owned(), {Words::SeeAll.get(l)} " \u{2192}" } }
        }
    }
}
