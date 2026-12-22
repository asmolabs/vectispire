//! Decision 0051's parts of a project's checklist, rendered in both languages with no browser
//! (`dioxus-ssr`): a model's suggestion never reads as an answer — it says whose it is, shows the code it
//! quotes or says it quotes none, and offers the one-act acceptance only for a supported *yes* or *no*; the
//! panel says when a model may not be asked; the progress view counts answers by who gave them.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use std::collections::BTreeMap;
use vectispire_domain::checklists::progress::{
    AgreementCounts, ChangeKind, DomainProgress, LineChange, ProgressView, RevisionProgress, Split,
};
use vectispire_domain::checklists::suggestions::{
    ChapterAvailability, ChapterOutcome, ChapterResult, Citation, LineSuggestion, RequestView,
    SuggestionsView,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{ProgressPanel, SuggestionCard, SuggestionsPanel, one_click};

fn at() -> Instant {
    Instant::utc(2026, 12, 14, 9, 30, 0).expect("instant")
}

fn suggestion(value: &str, support: &str) -> LineSuggestion {
    LineSuggestion {
        id: 7,
        request_id: 3,
        item_id: 11,
        item_key: "id:V8.2.1".into(),
        chapter: "V8".into(),
        value: Lenient::read(value),
        rationale: "Every read checks <the> visibility.".into(),
        citations: if support == "supported" {
            vec![Citation {
                repository_id: 1,
                repository: "ledger".into(),
                path: "src/routes.rs".into(),
                start_line: 11,
                end_line: 11,
                quote: "require_visible(&user, target)?;".into(),
            }]
        } else {
            Vec::new()
        },
        citations_offered: 2,
        citations_kept: i64::from(support == "supported"),
        support: Lenient::read(support),
        provider: "ollama".into(),
        model: "local-model".into(),
        model_identity: None,
        prompt_version: "a".repeat(64),
        created_at: at(),
        dismissed_by: None,
        dismissed_at: None,
        accepted: false,
        bound: false,
    }
}

#[component]
fn CardHost(lang: Lang, suggestion: LineSuggestion, editable: bool) -> Element {
    rsx! { SuggestionCard { lang, suggestion, editable, busy: false, on_act: |_| {} } }
}

fn card(lang: Lang, suggestion: LineSuggestion, editable: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        CardHost,
        CardHostProps {
            lang,
            suggestion,
            editable,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn a_suggestion_says_it_is_a_models_and_not_an_answer() {
    let supported = card(Lang::En, suggestion("YES", "supported"), true);
    assert!(
        supported.contains("Model&#39;s suggestion — not an answer"),
        "{supported}"
    );
    assert!(supported.contains("local-model"), "{supported}");
    assert!(supported.contains("suggests: yes"), "{supported}");
    assert!(supported.contains("src/routes.rs"), "{supported}");
    assert!(supported.contains("Answer as suggested"), "{supported}");
    assert!(supported.contains("Write an answer from it"), "{supported}");
    assert!(supported.contains("Dismiss"), "{supported}");
    assert!(
        supported.contains("1 citation(s) of 2 dropped"),
        "{supported}"
    );
    assert!(
        !supported.contains("<the>"),
        "the rationale is escaped: {supported}"
    );
    let french = card(Lang::Fr, suggestion("YES", "supported"), true);
    assert!(
        french.contains("Suggestion d&#39;un modèle — pas une réponse"),
        "{french}"
    );
    assert!(french.contains("Répondre comme suggéré"), "{french}");
}

#[test]
fn only_a_supported_yes_or_no_is_taken_in_one_act() {
    let unsupported = card(Lang::En, suggestion("NO", "unsupported"), true);
    assert!(unsupported.contains("unsupported"), "{unsupported}");
    assert!(
        !unsupported.contains("Answer as suggested"),
        "{unsupported}"
    );
    assert!(
        unsupported.contains("Write an answer from it"),
        "{unsupported}"
    );
    let undetermined = card(Lang::En, suggestion("UNDETERMINED", "unsupported"), true);
    assert!(undetermined.contains("cannot tell"), "{undetermined}");
    assert!(
        !undetermined.contains("Write an answer from it"),
        "{undetermined}"
    );
    assert!(undetermined.contains("Dismiss"), "{undetermined}");
    assert!(!one_click(&suggestion("NOT_APPLICABLE", "supported")));
    assert!(one_click(&suggestion("NO", "supported")));
    let reader = card(Lang::En, suggestion("YES", "supported"), false);
    assert!(
        !reader.contains("<button"),
        "a reader acts on nothing: {reader}"
    );
    let mut dismissed = suggestion("YES", "supported");
    dismissed.dismissed_by = Some("dev".into());
    dismissed.dismissed_at = Some(at());
    assert!(!one_click(&dismissed));
    let gone = card(Lang::En, dismissed, true);
    assert!(gone.contains("Dismissed by dev"), "{gone}");
    assert!(!gone.contains("<button"), "{gone}");
}

#[component]
fn PanelHost(lang: Lang, view: SuggestionsView, asks: bool) -> Element {
    rsx! { SuggestionsPanel { lang, view, asks, busy: false, on_ask: |_| {}, on_excerpts: |_| {}, on_exchange: |_| {} } }
}

fn panel(lang: Lang, view: SuggestionsView, asks: bool) -> String {
    let mut dom = VirtualDom::new_with_props(PanelHost, PanelHostProps { lang, view, asks });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn view(available: bool) -> SuggestionsView {
    let mut outcomes = BTreeMap::new();
    outcomes.insert(
        "V8".to_owned(),
        ChapterResult {
            outcome: ChapterOutcome::Failed,
            suggestions: 0,
            error: Some("HTTP 500".into()),
            exchange_sha256: Some("b".repeat(64)),
        },
    );
    outcomes.insert(
        "V1".to_owned(),
        ChapterResult {
            outcome: ChapterOutcome::NoExcerpts,
            suggestions: 0,
            error: None,
            exchange_sha256: None,
        },
    );
    SuggestionsView {
        available,
        excerpts_requested: true,
        chapters: vec![
            ChapterAvailability {
                chapter: "V1".into(),
                lines: 8,
                excerpts: false,
            },
            ChapterAvailability {
                chapter: "V8".into(),
                lines: 4,
                excerpts: true,
            },
        ],
        requests: vec![RequestView {
            id: 3,
            chapters: vec!["V1".into(), "V8".into()],
            sources: Vec::new(),
            provider: "ollama".into(),
            model: "local-model".into(),
            model_identity: None,
            prompt_version: "c".repeat(64),
            parameters: "temperature=0;seed=51;format=json".into(),
            input_sha256: None,
            status: Lenient::read("completed"),
            outcomes,
            requested_by: "dev".into(),
            requested_at: at(),
            completed_at: Some(at()),
        }],
        lines: Vec::new(),
    }
}

#[test]
fn a_failed_chapter_is_said_failed_never_empty_and_asking_is_offered_only_when_on() {
    let on = panel(Lang::En, view(true), true);
    assert!(on.contains("Ask the model"), "{on}");
    assert!(
        on.contains("V8: no suggestion — the model failed (HTTP 500)"),
        "{on}"
    );
    assert!(on.contains("V1: not sent, no excerpt read"), "{on}");
    assert!(
        on.contains("V1 — 8 line(s), no excerpt read: not sent"),
        "{on}"
    );
    assert!(on.contains("Download what was sent and answered"), "{on}");
    let off = panel(Lang::En, view(false), true);
    assert!(
        off.contains("Suggestions are off on this installation"),
        "{off}"
    );
    assert!(!off.contains("Ask the model"), "{off}");
    let reader = panel(Lang::Fr, view(true), false);
    assert!(!reader.contains("Interroger le modèle"), "{reader}");
    assert!(
        reader.contains("aucune suggestion — le modèle a échoué"),
        "{reader}"
    );
}

#[component]
fn ProgressHost(lang: Lang, progress: ProgressView) -> Element {
    rsx! { ProgressPanel { lang, progress } }
}

#[test]
fn the_progress_counts_answers_by_who_gave_them_and_names_a_regression() {
    let domain = |yes: Split| DomainProgress {
        domain: "V8 Authorization".into(),
        lines: 4,
        yes,
        no: Split::default(),
        not_applicable: Split::default(),
        unanswered: 4 - yes.total(),
        agreement: AgreementCounts {
            suggested: 2,
            accepted_unchanged: 1,
            accepted_with_other_comment: 0,
            answered_otherwise: 1,
        },
    };
    let progress = ProgressView {
        template_slug: "asvs-5-l1".into(),
        template_name: "ASVS L1".into(),
        revisions: vec![
            RevisionProgress {
                revision: 1,
                status: "signed_off".into(),
                version: 1,
                opened_at: at(),
                signed_off_at: Some(at()),
                carried_from: None,
                domains: vec![domain(Split {
                    person: 1,
                    measurement: 1,
                    suggestion: 1,
                })],
                changes: Vec::new(),
            },
            RevisionProgress {
                revision: 2,
                status: "draft".into(),
                version: 1,
                opened_at: at(),
                signed_off_at: None,
                carried_from: None,
                domains: vec![domain(Split {
                    person: 1,
                    measurement: 0,
                    suggestion: 1,
                })],
                changes: vec![LineChange {
                    item_key: "id:V8.2.1".into(),
                    domain: "V8 Authorization".into(),
                    control: "Function-level access".into(),
                    kind: ChangeKind::Regression,
                    from: Some("yes".into()),
                    to: Some("no".into()),
                }],
            },
        ],
    };
    let mut dom = VirtualDom::new_with_props(
        ProgressHost,
        ProgressHostProps {
            lang: Lang::En,
            progress,
        },
    );
    dom.rebuild_in_place();
    let html = dioxus_ssr::render(&dom);
    assert!(html.contains("3 (1 / 1 / 1)"), "{html}");
    assert!(html.contains("2 / 1 / 0 / 1"), "{html}");
    assert!(html.contains("regression"), "{html}");
    assert!(html.contains("id:V8.2.1: yes → no"), "{html}");
}
