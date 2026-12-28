//! `/projects/:id/checklist` — a project's security checklist, answered line by line by the people who build
//! it, then signed off by an approver (decision 0032 §4–§8).
//!
//! **The whole project, or nothing**: a project the reader sees only part of is "not found", as the server
//! answers. Everybody who sees it reads; `Role::can_fill_checklists` writes — open, answer, prove, confirm,
//! submit, return, reopen, move —; `Role::can_approve_triage` signs off, and under four-eyes only somebody
//! who wrote none of the revision: the button says why it is withheld, and the server has the last word.
//!
//! **What a person read is what is changed.** Every write names the edition shown; a refusal is told by its
//! `code` in the reader's language — the line it concerns marked, a reload offered where reading again is
//! the remedy. A measured line shows its measurement beside its answer; an answer resting on it names the
//! evidence read, and a measurement that moved since is the 409 explained, the measurements read again.
//!
//! **Files never open in the page**: a proof's file and the document are fetched, then offered to save as an
//! attachment (`application/octet-stream`); a link proof is shown as a link only when it is http or https.

mod contacts;
mod lines;
mod proofs;
mod revisions;
mod words;

pub use crate::download::{DownloadHref, save_href};
pub use contacts::{ContactsPanel, my_profiles, profile_options};
pub use lines::{
    AnswerDraft, AnswerForm, AsMeasuredSummary, ChapterSummary, HistoryView, LineAct, LineCard,
    LineFilter, LineFilterBar, LineRow, MeasurementBox, MeasurementsLine, Resting, Shortcut,
    by_domain, changed_since_submission, chapter_progress, filter_lines, next_to_fill, row_state,
    shown_line, step, still_to_fill,
};
pub use proofs::{Proof, ProofForm, ProofItem, performed_day};
pub use revisions::{
    RevisionHeader, RevisionsTable, SignOffBlock, VersionChoice, sign_off_block, version_option,
};
pub use words::{
    answer_words, checklist_refusal, checklist_status_words, problem_words, reason_words,
};

use contacts::ChecklistContacts;
use lines::ChecklistLines;
use words::{counted, positions};

use super::checklist_suggestions::{ProgressPanel, SuggestionsPanel};
use super::failure_text;
use super::{Asked, Load, Loaded, LoadedValue, use_api, use_api_when};
use crate::api::{Api, Checked, Refused, Step};
use crate::app::{Route, use_lang};
use crate::i18n::checklists::Words;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, SessionSignal, use_session};
use dioxus::prelude::*;
use std::future::Future;
use vectispire_contracts::checklists::Cause;
use vectispire_contracts::checklists::answers::ChecklistStatus;
use vectispire_contracts::checklists::contacts::ContactsView;
use vectispire_contracts::checklists::requests::{OpenRequest, ReturnRequest};
use vectispire_contracts::checklists::suggestions::SuggestionsView;
use vectispire_contracts::checklists::views::{
    ChecklistView, MeasurementsView, OfferedVersion, ProjectContext, RevisionSummary,
};

/// What the line's form is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Open {
    Answer(AnswerDraft),
    Proof(i64),
    History(i64),
}

/// What the screen's parts share: the project, the reads a write refreshes, and what the last write answered.
/// Each part keeps its own drafts — the return's reason, the proof being typed, the as-measured summary —; the
/// desk is what one part's write changes for the others.
#[derive(Clone, Copy)]
struct Desk {
    id: i64,
    session: SessionSignal,
    chosen: Signal<Option<i64>>,
    notice: Signal<Option<String>>,
    refusal: Signal<Option<(Refused, Option<i64>)>>,
    busy: Signal<bool>,
    /// The line the last accepted write was on: its card says "Saved", until the next write is sent.
    written: Signal<Option<i64>>,
    saved: Signal<Option<(String, DownloadHref)>>,
    open: Signal<Option<Open>>,
    context: Load<ProjectContext, Box<Refused>>,
    view: Asked<ChecklistView, Box<Refused>>,
    measurements: Asked<MeasurementsView, Box<Refused>>,
    revisions: Load<Vec<RevisionSummary>, Box<Refused>>,
    contacts: Load<ContactsView, Box<Refused>>,
    /// The revision's suggestions (decision 0051): a model's, never answers.
    suggestions: Asked<SuggestionsView, Box<Refused>>,
    /// Which lines are shown — a view: the header and the acts still weigh every line.
    filter: Signal<LineFilter>,
    /// The line the detail shows, as chosen; `lines::shown_line` falls back when the filter hides it.
    line: Signal<Option<i64>>,
    /// Whether the last choice was made in the lines (a row, a chapter, J, K): only then does the focus follow it —
    /// never at the page's first drawing, nor from the header's button.
    keyed: Signal<bool>,
}

impl Desk {
    fn token(self) -> Bearer {
        Bearer::of(&self.session.peek())
    }

    /// The revision shown: the one chosen, or the latest. Read inside a resource, it is followed.
    fn revision(self) -> Option<i64> {
        (self.chosen)().or_else(|| self.context.loaded().and_then(|c| c.latest_revision))
    }

    /// Everything read again: after a write, or what a refusal asks for.
    fn reread(self) {
        let (mut context, mut view, mut measurements) =
            (self.context, self.view, self.measurements);
        let (mut revisions, mut contacts, mut open) = (self.revisions, self.contacts, self.open);
        let mut suggestions = self.suggestions;
        suggestions.restart();
        context.restart();
        view.restart();
        measurements.restart();
        revisions.restart();
        contacts.restart();
        open.set(None);
    }

    /// A write answered with the checklist: shown, everything else read again; or explained.
    fn settle(self, result: Checked<ChecklistView>, said: Option<String>, item: Option<i64>) {
        let (mut busy, mut notice, mut refusal, mut chosen) =
            (self.busy, self.notice, self.refusal, self.chosen);
        busy.set(false);
        let mut saved_line = self.written;
        match result {
            Ok(written) => {
                saved_line.set(item);
                refusal.set(None);
                notice.set(said);
                // A move or a reopen answers a new revision: it is the one shown.
                chosen.set(Some(written.checklist.revision));
                self.reread();
            }
            Err(refused) => {
                if refused.cause == Some(Cause::MeasurementChanged) {
                    let mut measurements = self.measurements;
                    measurements.restart();
                }
                notice.set(None);
                refusal.set(Some((*refused, item)));
            }
        }
    }

    /// A write sent: busy until `settle` hears its answer.
    fn send(
        self,
        write: impl Future<Output = (Checked<ChecklistView>, Option<String>)> + 'static,
        item: Option<i64>,
    ) {
        let (mut busy, mut written) = (self.busy, self.written);
        busy.set(true);
        written.set(None);
        spawn(async move {
            let (result, said) = write.await;
            self.settle(result, said, item);
        });
    }

    /// A proof's file (`evidence`) or the revision's document, handed to the browser to save.
    fn download(self, api: &Api, evidence: Option<i64>, revision: i64, name: String) {
        let api = api.clone();
        let token = self.token();
        let (id, mut saved, mut refusal) = (self.id, self.saved, self.refusal);
        spawn(async move {
            let bytes = match evidence {
                Some(evidence) => api.evidence_file(&token, id, revision, evidence).await,
                None => api.checklist_document(&token, id, revision).await,
            };
            match bytes {
                Ok(bytes) => saved.set(Some((name, save_href(&bytes)))),
                Err(refused) => refusal.set(Some((*refused, None))),
            }
        });
    }

    /// The checklist opened on a version, or moved to another (`edition` of the revision shown).
    fn open_on(
        self,
        api: &Api,
        lang: Lang,
        edition: Option<i64>,
        (template, version): (String, i64),
        carry_from: Option<String>,
    ) {
        let api = api.clone();
        let token = self.token();
        let id = self.id;
        let request = OpenRequest {
            template: Some(template),
            version: Some(version),
            edition,
            carry_from,
        };
        self.send(
            async move {
                let result = api.open_checklist(&token, id, &request).await;
                let said = result.as_ref().ok().map(|v| {
                    let n = v.checklist.revision.to_string();
                    if edition.is_some() {
                        fill(
                            Words::PMovedNotice.get(lang),
                            &[
                                ("revision", &n),
                                ("ordinal", &v.checklist.version.to_string()),
                            ],
                        )
                    } else {
                        fill(Words::POpenedNotice.get(lang), &[("revision", &n)])
                    }
                });
                (result, said)
            },
            None,
        );
    }
}

/// A refusal as the screen says it: its sentence, whether reading again helps, and the line it is about.
#[derive(Clone)]
struct Explained {
    text: String,
    reload: bool,
    item: Option<i64>,
    refused: Refused,
}

fn explain(
    lang: Lang,
    refusal: Option<(Refused, Option<i64>)>,
    authors: &[String],
) -> Option<Explained> {
    refusal.map(|(refused, item)| {
        let (text, reload) = checklist_refusal(lang, &refused, authors)
            .unwrap_or_else(|| (failure_text(lang, &refused.failure), false));
        Explained {
            text,
            reload,
            item,
            refused,
        }
    })
}

/// The project's checklist: its context, then the revision shown — or the opening, when there is none yet.
#[component]
pub fn ProjectChecklist(id: i64) -> Element {
    let l = use_lang()();
    let session = use_session();
    let chosen = use_signal(|| None::<i64>);
    let notice = use_signal(|| None::<String>);
    let refusal = use_signal(|| None::<(Refused, Option<i64>)>);
    let busy = use_signal(|| false);
    let written = use_signal(|| None::<i64>);
    let open = use_signal(|| None::<Open>);
    let filter = use_signal(LineFilter::default);
    let line = use_signal(|| None::<i64>);
    let keyed = use_signal(|| false);
    let mut saved = use_signal(|| None::<(String, DownloadHref)>);
    let context = use_api(move |api, token| async move { api.checklist_context(&token, id).await });
    crate::page::use_subject(
        Route::ProjectChecklist { id },
        context.loaded().map(|c| c.project_name),
    );
    // The revision chosen, or the latest: the same rule `Desk::revision` holds, before the desk exists.
    let revision = move || chosen().or_else(|| context.loaded().and_then(|c| c.latest_revision));
    let view = use_api_when(move |api, token| {
        revision().map(|revision| async move { api.checklist(&token, id, revision).await })
    });
    let measurements = use_api_when(move |api, token| {
        revision()
            .map(|revision| async move { api.checklist_measurements(&token, id, revision).await })
    });
    let revisions = use_api(move |api, token| {
        let _ = context.read();
        async move { api.checklist_revisions(&token, id).await }
    });
    let contacts = use_api(move |api, token| {
        let _ = view.read();
        async move { api.checklist_contacts(&token, id).await }
    });
    let suggestions = use_api_when(move |api, token| {
        revision()
            .map(|revision| async move { api.checklist_suggestions(&token, id, revision).await })
    });
    let desk = use_context_provider(|| Desk {
        id,
        session,
        chosen,
        notice,
        refusal,
        busy,
        written,
        saved,
        open,
        context,
        view,
        measurements,
        revisions,
        contacts,
        suggestions,
        filter,
        line,
        keyed,
    });

    let current = view.loaded();
    let authors = current
        .as_ref()
        .map(|v| v.authors.clone())
        .unwrap_or_default();
    // A refusal about a line is said on the line; any other, above the page.
    let page_refusal = explain(l, refusal(), &authors).filter(|explained| {
        explained.item.is_none()
            || !current.as_ref().is_some_and(|v| {
                v.lines
                    .iter()
                    .any(|line| Some(line.item_id) == explained.item)
            })
    });
    let body = Loaded::of(l, context)
        .lead(Words::PErrorLoad.get(l))
        .refusal(|refused| {
            (refused.failure.status == 404)
                .then(|| rsx! { p { class: "empty", {Words::PNotFound.get(l)} } })
        })
        .show(|_| {
            Loaded::asked(l, view)
                .lead(Words::PErrorLoad.get(l))
                .unasked(rsx! { ChecklistOpening {} })
                .show(|checklist| rsx! { ChecklistRevision { checklist: checklist.clone() } })
        });

    rsx! {
        section { class: "project-checklist",
            p { class: "back", Link { to: Route::ProjectPage { id }, "\u{2190} " {Words::PBack.get(l)} } }
            div { class: "page-head",
                div {
                    h1 { {Words::PTitle.get(l)}
                        if let Some(c) = context.loaded() { " \u{2014} " span { class: "muted", "{c.project_name}" } }
                        if let Some(v) = current.as_ref() {
                            " " span { class: "tag checklist-{v.checklist.status}", {words::checklist_status_words(l, &v.checklist.status)} }
                        } }
                    p { class: "subtitle", {Words::PSubtitle.get(l)} }
                }
            }
            if let Some(said) = notice() { p { class: "notice", role: "status", "{said}" } }
            if let Some(Explained { text, reload, .. }) = page_refusal {
                div { class: "error", role: "alert", p { "{text}" }
                    if reload { button { r#type: "button", onclick: move |_| desk.reread(), {Words::PReloadBtn.get(l)} } } }
            }
            if let Some((name, href)) = saved() {
                p { class: "download", a { href: "{href}", download: "{name}", {fill(Words::SaveFile.get(l), &[("name", &name)])} }
                    " " button { r#type: "button", onclick: move |_| saved.set(None), "×" } }
            }
            {body}
        }
    }
}

/// No checklist yet: a reader is told so; a writer opens one on a version offered.
#[component]
fn ChecklistOpening() -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let api = use_context::<Api>();
    let writes = use_session()().is_some_and(|s| s.can_fill_checklists());
    let offered =
        use_api(move |api, token| async move { api.offered_versions(&token, desk.id).await });
    if !writes {
        return rsx! { p { class: "empty", {Words::PNoneReader.get(l)} } };
    }
    Loaded::of(l, offered).show(|offered| {
        if offered.is_empty() {
            return rsx! { p { class: "empty", {Words::PNone.get(l)} " " {Words::PNoOffered.get(l)} } };
        }
        rsx! {
            p { {Words::PNone.get(l)} }
            p { class: "muted", {Words::POpenExplain.get(l)} }
            VersionChoice { lang: l, offered: offered.clone(), label: Words::POpenField.get(l).to_owned(),
                action: Words::POpenBtn.get(l).to_owned(), busy: (desk.busy)(),
                on_choose: move |chosen| desk.open_on(&api, l, None, chosen, None) }
        }
    })
}

/// The revision shown: its header and document, the acts on it, its contacts, a model's suggestions, its
/// lines, the progress across revisions, the revisions.
#[component]
fn ChecklistRevision(checklist: ChecklistView) -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let api = use_context::<Api>();
    let writes = use_session()().is_some_and(|s| s.can_fill_checklists());
    let context = desk.context.loaded();
    let (id, revision) = (desk.id, checklist.checklist.revision);
    // Decision 0051 §2: one open revision per template — the newest of its own template is the one acted on,
    // whatever another template opened since.
    let is_latest = context.as_ref().is_some_and(|c| {
        c.templates.iter().any(|t| t.revision == revision) || c.latest_revision == Some(revision)
    });
    let signed = checklist.checklist.status.is(ChecklistStatus::SignedOff);
    let draft = checklist.checklist.status.is(ChecklistStatus::Draft);
    let (mut chosen, mut open) = (desk.chosen, desk.open);
    let mut progress_shown = use_signal(|| false);
    let slug = checklist.checklist.template_slug.clone();
    let progress = use_api_when(move |api, token| {
        let slug = slug.clone();
        progress_shown().then_some(async move { api.checklist_progress(&token, id, &slug).await })
    });
    let ask = {
        let api = api.clone();
        move |chapters: Vec<String>| {
            let api = api.clone();
            let token = desk.token();
            let (mut suggestions, mut refusal, mut notice) =
                (desk.suggestions, desk.refusal, desk.notice);
            spawn(async move {
                match api
                    .request_suggestions(&token, id, revision, chapters)
                    .await
                {
                    Ok(_) => {
                        refusal.set(None);
                        notice.set(Some(Words::SAsked.get(l).to_owned()));
                        suggestions.restart();
                    }
                    Err(refused) => refusal.set(Some((*refused, None))),
                }
            });
        }
    };
    let excerpts = {
        let api = api.clone();
        move |enabled: bool| {
            let api = api.clone();
            let token = desk.token();
            let (mut suggestions, mut refusal) = (desk.suggestions, desk.refusal);
            spawn(async move {
                match api.set_checklist_excerpts(&token, id, enabled).await {
                    Ok(_) => suggestions.restart(),
                    Err(refused) => refusal.set(Some((*refused, None))),
                }
            });
        }
    };
    let exchange = {
        let api = api.clone();
        move |request: i64| {
            let api = api.clone();
            let token = desk.token();
            let (mut saved, mut refusal) = (desk.saved, desk.refusal);
            spawn(async move {
                match api.suggestion_exchange(&token, id, revision, request).await {
                    Ok(bytes) => saved.set(Some((
                        format!("checklist-{id}-{revision}-suggestions-{request}.zip"),
                        save_href(&bytes),
                    ))),
                    Err(refused) => refusal.set(Some((*refused, None))),
                }
            });
        }
    };
    let bundle = {
        let api = api.clone();
        move |exchanges: bool| {
            let api = api.clone();
            let token = desk.token();
            let (mut saved, mut refusal) = (desk.saved, desk.refusal);
            spawn(async move {
                match api.checklist_bundle(&token, id, revision, exchanges).await {
                    Ok(bytes) => saved.set(Some((
                        format!("checklist-{id}-{revision}-bundle.zip"),
                        save_href(&bytes),
                    ))),
                    Err(refused) => refusal.set(Some((*refused, None))),
                }
            });
        }
    };
    let templates = context
        .as_ref()
        .map(|c| c.templates.clone())
        .unwrap_or_default();
    rsx! {
        if templates.len() > 1 {
            section { class: "templates",
                h3 { {Words::OTemplates.get(l)} }
                ul {
                    for t in templates.clone() {
                        li { key: "{t.template_slug}",
                            {fill(Words::OTemplate.get(l), &[("name", &t.template_name), ("revision", &t.revision.to_string()), ("status", &t.status)])}
                            if t.revision != revision {
                                " " button { r#type: "button", class: "secondary", onclick: move |_| { chosen.set(Some(t.revision)); open.set(None); },
                                    {Words::OShowBtn.get(l)} }
                            }
                        }
                    }
                }
            }
        }
        ChecklistProgress { lang: l, checklist: checklist.clone(), current: (desk.line)(),
            on_next: {
                let lines = checklist.lines.clone();
                move |item: i64| {
                let (mut line, mut filter, mut keyed) = (desk.line, desk.filter, desk.keyed);
                // The next line to fill may be one the filter hides: the filter gives way, not the button.
                if !filter_lines(&lines, &filter()).iter().any(|shown| shown.item_id == item) {
                    filter.set(LineFilter::default());
                }
                keyed.set(false);
                line.set(Some(item));
                open.set(None);
                }
            },
            // The rarer acts, out of the way of the lines: submit or sign off, move, the documents.
            details { class: "more-actions",
                summary { aria_label: Words::PMoreActions.get(l), title: Words::PMoreActions.get(l), "\u{22EF}" }
                div { class: "more-actions-panel",
                    if writes && is_latest {
                        ChecklistActs { checklist: checklist.clone() }
                    }
                    div { class: "actions stacked-actions",
                        button { r#type: "button", onclick: {
                                let api = api.clone();
                                let name = format!("checklist-{id}-revision-{revision}.zip");
                                move |_| desk.download(&api, None, revision, name.clone())
                            },
                            {if signed { Words::PDocumentSignedBtn } else { Words::PDocumentUnsignedBtn }.get(l)} }
                        button { r#type: "button", class: "secondary", onclick: { let bundle = bundle.clone(); move |_| bundle(false) }, {Words::BBundleBtn.get(l)} }
                        button { r#type: "button", class: "secondary", onclick: move |_| bundle(true), {Words::BBundleExchangesBtn.get(l)} }
                        button { r#type: "button", class: "secondary", aria_pressed: if progress_shown() { "true" } else { "false" },
                            onclick: move |_| progress_shown.toggle(), {Words::GShowBtn.get(l)} }
                    }
                }
            }
        }
        ChecklistLines { checklist: checklist.clone(), is_latest }
        div { class: "checklist-more",
            section { class: "card revision-card",
                RevisionHeader { lang: l, view: checklist.clone(), latest: is_latest, writes }
            }
            ChecklistContacts { writes: writes && is_latest }
            {Loaded::asked(l, desk.suggestions).pending(rsx! {}).show(|view| rsx! {
                SuggestionsPanel { lang: l, view: view.clone(), asks: writes && is_latest && draft, busy: (desk.busy)(),
                    on_ask: ask.clone(), on_excerpts: excerpts.clone(), on_exchange: exchange.clone() }
            })}
            if writes {
                AnotherTemplate { open_templates: templates.iter().map(|t| t.template_slug.clone()).collect::<Vec<_>>() }
            }
        }
        if progress_shown() {
            {Loaded::asked(l, progress).show(|found| rsx! { ProgressPanel { lang: l, progress: found.clone() } })}
        }
        // Every revision as a table: six columns, under the rest.
        {Loaded::of(l, desk.revisions).show(|revisions| rsx! {
            section { class: "card revisions-card",
                RevisionsTable { lang: l, revisions: revisions.clone(), shown: revision,
                    on_show: move |n| { chosen.set(Some(n)); open.set(None); },
                    on_document: {
                        let api = api.clone();
                        move |n: i64| desk.download(&api, None, n, format!("checklist-{id}-revision-{n}.zip"))
                    } }
            }
        })}
    }
}

/// The revision's progress in one bar — its lines that have their answer, of all —, the way to the next line
/// still to fill in, and the menu of rarer acts as its `children` — a pure component.
#[component]
pub fn ChecklistProgress(
    lang: Lang,
    checklist: ChecklistView,
    current: Option<i64>,
    on_next: EventHandler<i64>,
    children: Element,
) -> Element {
    let l = lang;
    let lines = &checklist.lines;
    let total = lines.len();
    let done = lines.iter().filter(|line| !still_to_fill(line)).count();
    let next = next_to_fill(lines, current);
    let said = fill(
        Words::PProgressAnswered.get(l),
        &[("done", &done.to_string()), ("total", &total.to_string())],
    );
    rsx! {
        div { class: "checklist-progress",
            progress { class: "checklist-bar", max: "{total}", value: "{done}", aria_label: "{said}" }
            span { class: "muted checklist-count", "{said}" }
            match next {
                Some(item) => rsx! {
                    button { r#type: "button", class: "primary next-to-fill", onclick: move |_| on_next.call(item),
                        {Words::PNextToFillBtn.get(l)} }
                },
                None => rsx! { span { class: "tag ready", {Words::PNothingToFill.get(l)} } },
            }
            {children}
        }
    }
}

/// Another template opened beside the ones the project holds (decision 0051 §2), from scratch or carrying
/// the answers of one of them.
#[component]
fn AnotherTemplate(open_templates: Vec<String>) -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let api = use_context::<Api>();
    let mut carry = use_signal(|| None::<String>);
    let offered =
        use_api(move |api, token| async move { api.offered_versions(&token, desk.id).await });
    Loaded::of(l, offered).pending(rsx! {}).show(|offered| {
        let others: Vec<OfferedVersion> = offered
            .iter()
            .filter(|v| !open_templates.contains(&v.template_slug))
            .cloned()
            .collect();
        if others.is_empty() {
            return rsx! {};
        }
        let api = api.clone();
        rsx! {
            section { class: "another-template",
                h3 { {Words::OAnotherTitle.get(l)} }
                p { class: "muted", {Words::OAnotherExplain.get(l)} }
                label { {Words::OCarryFrom.get(l)}
                    select { onchange: move |e: FormEvent| carry.set(Some(e.value()).filter(|v| !v.is_empty())),
                        option { value: "", selected: carry().is_none(), {Words::OCarryNone.get(l)} }
                        for slug in open_templates.clone() {
                            option { key: "{slug}", value: "{slug}", selected: carry().as_deref() == Some(slug.as_str()), "{slug}" }
                        }
                    }
                }
                VersionChoice { lang: l, offered: others, label: Words::POpenField.get(l).to_owned(),
                    action: Words::POpenBtn.get(l).to_owned(), busy: (desk.busy)(),
                    on_choose: move |chosen| desk.open_on(&api, l, None, chosen, carry()) }
            }
        }
    })
}

/// What a writer may do with the latest revision: submit, sign off or return, reopen, move to another version.
/// Owns the return's reason while it is typed.
#[component]
fn ChecklistActs(checklist: ChecklistView) -> Element {
    let l = use_lang()();
    let desk = use_context::<Desk>();
    let api = use_context::<Api>();
    let session = use_session();
    let approves = session().is_some_and(|s| s.can_approve_triage());
    let me = session().map(|s| s.user.username).unwrap_or_default();
    let mut returning = use_signal(|| None::<String>);
    let offered =
        use_api(move |api, token| async move { api.offered_versions(&token, desk.id).await });
    let (id, revision, edition) = (
        desk.id,
        checklist.checklist.revision,
        checklist.checklist.edition,
    );
    let status = checklist.checklist.status.known();
    let busy = (desk.busy)();
    let unready: Vec<i64> = checklist
        .lines
        .iter()
        .filter(|line| !line.problems.is_empty())
        .map(|line| line.position)
        .collect();
    let changed = desk
        .measurements
        .loaded()
        .as_ref()
        .map(changed_since_submission)
        .unwrap_or_default();
    let block = sign_off_block(&checklist, approves, &me);

    let transition = {
        let api = api.clone();
        move |step: Step| {
            let api = api.clone();
            let token = desk.token();
            desk.send(
                async move {
                    let result = api
                        .move_checklist(&token, id, revision, step, edition)
                        .await;
                    let said = result.as_ref().ok().map(|v| {
                        let n = v.checklist.revision.to_string();
                        fill(
                            match step {
                                Step::Submit => Words::PSubmittedNotice,
                                Step::SignOff => Words::PSignedNotice,
                                Step::Reopen => Words::PReopenedNotice,
                            }
                            .get(l),
                            &[("revision", &n)],
                        )
                    });
                    (result, said)
                },
                None,
            );
        }
    };
    let send_return = {
        let api = api.clone();
        move |_| {
            let Some(reason) = returning() else { return };
            if reason.trim().is_empty() {
                return;
            }
            let api = api.clone();
            let token = desk.token();
            returning.set(None);
            let request = ReturnRequest {
                reason: Some(reason.trim().to_owned()),
                edition: Some(edition),
            };
            desk.send(
                async move {
                    let result = api.return_checklist(&token, id, revision, &request).await;
                    let said = result.as_ref().ok().map(|v| {
                        fill(
                            Words::PReturnedNotice.get(l),
                            &[("revision", &v.checklist.revision.to_string())],
                        )
                    });
                    (result, said)
                },
                None,
            );
        }
    };

    rsx! {
        section { class: "card acts",
            h3 { {Words::PActionsTitle.get(l)} }
            match status {
                Some(ChecklistStatus::Draft) => rsx! {
                    button { r#type: "button", disabled: busy || !unready.is_empty() || !checklist.ready_to_submit,
                        onclick: { let transition = transition.clone(); move |_| transition(Step::Submit) },
                        {Words::PSubmitBtn.get(l)} }
                    if !unready.is_empty() {
                        {
                            let (lines, count) = positions(unready.iter().filter_map(|p| u32::try_from(*p).ok()));
                            let mut filter = desk.filter;
                            // Past a handful, the numbers stop being read: the count, and the way to see them alone.
                            let said = if count > 6 {
                                fill(Words::PSubmitBlockedMany.get(l), &[("count", &count.to_string())])
                            } else {
                                counted(l, Words::PSubmitBlockedOne, Words::PSubmitBlockedOther, &lines, count)
                            };
                            rsx! { p { class: "warning",
                                "{said}"
                                if !filter().to_fill {
                                    " " button { r#type: "button", class: "link-button",
                                        onclick: move |_| filter.write().to_fill = true, {Words::PShowThoseOnly.get(l)} }
                                } } }
                        }
                    }
                },
                Some(ChecklistStatus::Submitted) => rsx! {
                    button { r#type: "button", disabled: busy || block.is_some() || !changed.is_empty(),
                        onclick: { let transition = transition.clone(); move |_| transition(Step::SignOff) },
                        {Words::PSignOffBtn.get(l)} }
                    if !changed.is_empty() {
                        {
                            let (lines, count) = positions(changed.iter().filter_map(|p| u32::try_from(*p).ok()));
                            rsx! { p { class: "warning", {counted(l, Words::PSignOffBlockedMeasuredOne, Words::PSignOffBlockedMeasuredOther, &lines, count)} } }
                        }
                    }
                    match block {
                        Some(SignOffBlock::NotApprover) => rsx! { p { class: "muted", {Words::PSignOffNotApprover.get(l)} } },
                        Some(SignOffBlock::FourEyes) => rsx! { p { class: "muted", {Words::PSignOffFourEyes.get(l)} } },
                        None => rsx! {},
                    }
                    button { r#type: "button", disabled: busy, onclick: move |_| returning.set(Some(String::new())), {Words::PReturnBtn.get(l)} }
                    if let Some(reason) = returning() {
                        form { onsubmit: move |e: FormEvent| { e.prevent_default(); },
                            label { {Words::PFieldReturn.get(l)}
                                textarea { rows: "3", maxlength: "4000", value: "{reason}", oninput: move |e| returning.set(Some(e.value())) } }
                            if reason.trim().is_empty() { small { class: "muted", {Words::PProblemReason.get(l)} } }
                            button { r#type: "button", disabled: busy || reason.trim().is_empty(), onclick: send_return.clone(), {Words::PConfirmReturnBtn.get(l)} }
                            button { r#type: "button", onclick: move |_| returning.set(None), {Words::CommonCancel.get(l)} }
                        }
                    }
                },
                Some(ChecklistStatus::SignedOff) => rsx! {
                    button { r#type: "button", disabled: busy, onclick: { let transition = transition.clone(); move |_| transition(Step::Reopen) }, {Words::PReopenBtn.get(l)} }
                    crate::pages::Explained { lang: l, class: "muted", text: Words::PReopenExplain.get(l).to_owned() }
                },
                _ => rsx! {},
            }
            h4 { {Words::PMoveTitle.get(l)} }
            crate::pages::Explained { lang: l, class: "muted", text: Words::PMoveExplain.get(l).to_owned() }
            {Loaded::of(l, offered).show(|offered| {
                let move_to: Vec<OfferedVersion> = offered
                    .iter()
                    .filter(|v| {
                        !(v.template_slug == checklist.checklist.template_slug
                            && v.version == checklist.checklist.version)
                    })
                    .cloned()
                    .collect();
                if move_to.is_empty() {
                    return rsx! { p { class: "muted", {Words::PMoveNone.get(l)} } };
                }
                let api = api.clone();
                rsx! {
                    VersionChoice { lang: l, offered: move_to, label: Words::PMoveField.get(l).to_owned(),
                        action: Words::PMoveBtn.get(l).to_owned(), busy,
                        on_choose: move |chosen| desk.open_on(&api, l, Some(edition), chosen, None) }
                }
            })}
        }
    }
}
