//! The simplified view's checklist pages render in both languages with no browser (`dioxus-ssr`): "One question at
//! a time" asks the reminder's lines — the reader's, still waiting — and refuses a "no" without its reason before
//! the server does; "My project in one page" says whether each target can be released and **nothing more** — no
//! finding, count or reason reaches a reader who does not fix — how far each profile is, and which proof lapses.

#![expect(clippy::expect_used)]
#![recursion_limit = "256"]

use dioxus::prelude::*;
use serde_json::json;
use vectispire_domain::checklists::answers::LineProblem;
use vectispire_domain::checklists::contacts::{ContactView, ContactsView};
use vectispire_domain::checklists::views::{
    AnswerView, AnswerWordsView, ChecklistView, EvidenceView, LineView, RevisionSummary,
};
use vectispire_domain::posture::security::TargetView;
use vectispire_domain::solution_tree::ProjectDetail;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    ChecklistCard, Due, DueCard, GlanceTarget, QuestionCard, QuestionsState, ReleaseCard,
    ReleaseState, due, glance_targets, progress, release_state, sequence,
};

fn at() -> Instant {
    Instant::utc(2026, 12, 1, 9, 0, 0).expect("instant")
}

fn revision(status: &str) -> RevisionSummary {
    serde_json::from_value(json!({
        "projectId": 9, "revision": 3, "status": status, "edition": 11, "templateSlug": "release",
        "templateName": "Release checklist", "version": 2, "versionLabel": null, "author": "lead",
        "openedAt": at(), "openedBy": "lead", "supersedesRevision": null, "submittedAt": null, "submittedBy": null,
        "returnedAt": null, "returnedBy": null, "returnReason": null, "signedOffAt": null, "signedOffBy": null,
        "signOffFourEyes": null, "supersededAt": null, "supersededBy": null
    }))
    .expect("a revision")
}

fn answer(value: &str, carried: bool) -> AnswerView {
    AnswerView {
        id: 1,
        item_id: 0,
        value: Lenient::read(value),
        comment: None,
        answered_by: "po".into(),
        answered_by_kind: Lenient::read("person"),
        answered_at: at(),
        measurement_id: None,
        carried_from_id: carried.then_some(7),
        carried_by: None,
        carried_at: None,
        needs_confirmation: carried,
        withdrawn: false,
        edition: 2,
        suggestion_id: None,
    }
}

fn proof(until: &str, withdrawn: bool) -> EvidenceView {
    EvidenceView {
        id: 1,
        item_id: 0,
        kind: "link".into(),
        link: Some("https://wiki.example/proof".into()),
        file_name: None,
        media_type: None,
        file_size: None,
        file_sha256: None,
        performed_on: "2026-01-01".into(),
        valid_until: Some(until.into()),
        added_by: "po".into(),
        added_at: at(),
        carried_from_id: None,
        edition: 2,
        withdrawn_by: withdrawn.then(|| "po".into()),
        withdrawn_at: withdrawn.then(at),
        in_date: !withdrawn,
    }
}

fn line(
    item: i64,
    position: i64,
    profile: &str,
    problems: Vec<LineProblem>,
    given: Option<AnswerView>,
) -> LineView {
    LineView {
        item_id: item,
        item_key: format!("id:{item}"),
        position,
        domain: "Data".into(),
        objective: "Names, addresses or anything that identifies a person.".into(),
        control: format!("Question {item}"),
        contact: profile.into(),
        kpi: String::new(),
        evidence_kind: "none".into(),
        evidence_validity_months: None,
        rule: None,
        answer: given,
        evidence: Vec::new(),
        edition: 2,
        problems,
        profiles: vec![profile.into()],
    }
}

fn checklist(status: &str, lines: Vec<LineView>) -> ChecklistView {
    ChecklistView {
        checklist: revision(status),
        project_name: "Portal".into(),
        offers_not_applicable: true,
        answer_words: AnswerWordsView {
            yes: "Yes".into(),
            no: "No".into(),
            not_applicable: Some("N/A".into()),
        },
        authors: Vec::new(),
        four_eyes: false,
        ready_to_submit: false,
        lines,
    }
}

fn contact(profile: &str, label: &str, left: usize, name: Option<&str>, mine: bool) -> ContactView {
    ContactView {
        profile: profile.into(),
        label: label.into(),
        open_lines: left,
        account_id: name.map(|_| 1),
        account_name: name.map(Into::into),
        warning: None,
        mine,
    }
}

fn contacts() -> ContactsView {
    ContactsView {
        project_id: 9,
        revision: Some(3),
        draft: true,
        profiles: vec![
            contact("PO", "Product owner", 2, Some("pat"), true),
            contact("ARCH", "Architect", 0, None, false),
        ],
    }
}

/// Four lines: two of the reader's waiting (one unanswered, one carried), one of theirs answered, one of another
/// profile's — given out of order.
fn mixed() -> ChecklistView {
    checklist(
        "draft",
        vec![
            line(4, 4, "PO", vec![LineProblem::Unanswered], None),
            line(
                1,
                1,
                "PO",
                vec![LineProblem::AwaitingConfirmation],
                Some(answer("yes", true)),
            ),
            line(2, 2, "PO", Vec::new(), Some(answer("yes", false))),
            line(3, 3, "ARCH", vec![LineProblem::Unanswered], None),
        ],
    )
}

#[test]
fn the_questions_are_the_readers_lines_still_waiting_and_those_answered_here() {
    let view = mixed();
    let mine = vec!["PO".to_owned()];
    let ids = |lines: Vec<LineView>| lines.iter().map(|l| l.item_id).collect::<Vec<_>>();
    assert_eq!(ids(sequence(&view, &mine, &[])), vec![1, 4]);
    // Answered during the visit: kept in place, so "Previous" goes back to it.
    assert_eq!(ids(sequence(&view, &mine, &[2])), vec![1, 2, 4]);
    assert!(sequence(&view, &[], &[]).is_empty());
}

#[derive(Props, Clone, PartialEq)]
struct CardProps {
    lang: Lang,
    line: LineView,
    comment: String,
}

#[expect(non_snake_case)]
fn Card(props: CardProps) -> Element {
    rsx! {
        QuestionCard { lang: props.lang, line: props.line, view: mixed(), at: 1, total: 5, comment: props.comment,
            busy: false, refusal: Some("the checklist changed".to_owned()), on_act: |_| {} }
    }
}

fn card(lang: Lang, line: LineView, comment: &str) -> String {
    let mut dom = VirtualDom::new_with_props(
        Card,
        CardProps {
            lang,
            line,
            comment: comment.into(),
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

/// The button of `label`, as rendered.
fn button<'a>(html: &'a str, label: &str) -> &'a str {
    let end = html.find(&format!(">{label}</button>")).expect(label);
    &html[html[..end].rfind("<button").expect("a button")..end]
}

#[test]
fn a_card_asks_one_question_and_wants_the_reason_before_a_no() {
    let open = line(4, 4, "PO", vec![LineProblem::Unanswered], None);
    let en = card(Lang::En, open.clone(), "");
    for expected in [
        "Question 2 of 5",
        "Question 4",
        "Names, addresses",
        "Say why first",
        "Not saved: the checklist changed",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    assert!(!button(&en, "Yes").contains("disabled"), "{en}");
    assert!(
        button(&en, "No").contains("disabled") && button(&en, "N/A").contains("disabled"),
        "{en}"
    );
    let argued = card(Lang::En, open, "No personal data is kept");
    assert!(!button(&argued, "No").contains("disabled"), "{argued}");
    assert!(!argued.contains("Say why first"), "{argued}");

    let carried = card(
        Lang::Fr,
        line(
            1,
            1,
            "PO",
            vec![LineProblem::AwaitingConfirmation],
            Some(answer("yes", true)),
        ),
        "",
    );
    assert!(
        carried.contains("Répondu « Oui")
            && carried.contains("sur la checklist précédente")
            && carried.contains("Toujours vrai"),
        "{carried}"
    );
    assert!(!carried.contains("Enregistré"), "{carried}");
    let saved = card(
        Lang::En,
        line(2, 2, "PO", Vec::new(), Some(answer("yes", false))),
        "",
    );
    assert!(
        saved.contains("Saved: Yes") && !saved.contains("Still true"),
        "{saved}"
    );
}

#[derive(Props, Clone, PartialEq)]
struct StateProps {
    open: bool,
    asked: bool,
    cards: usize,
    remaining: usize,
}

#[expect(non_snake_case)]
fn State(props: StateProps) -> Element {
    rsx! { QuestionsState { lang: Lang::En, open: props.open, asked: props.asked, cards: props.cards, remaining: props.remaining, on_restart: |()| {} } }
}

fn state(open: bool, asked: bool, cards: usize, remaining: usize) -> String {
    let mut dom = VirtualDom::new_with_props(
        State,
        StateProps {
            open,
            asked,
            cards,
            remaining,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

/// Past the last card, a question skipped is said to wait — "done" only once none does.
#[test]
fn the_end_says_done_only_when_nothing_waits() {
    assert!(state(true, true, 3, 0).contains("Done: your answers are saved."));
    let skipped = state(true, true, 3, 2);
    assert!(
        skipped.contains("2 questions still wait for you.") && !skipped.contains("Done"),
        "{skipped}"
    );
    assert!(state(true, true, 0, 0).contains("Nothing waits for you"));
    assert!(state(true, false, 0, 0).contains("No line of this checklist is asked of you"));
    assert!(state(false, true, 3, 2).contains("was submitted"));
}

fn target(kind: &str, id: i64, passed: bool, observation: &str) -> TargetView {
    serde_json::from_value(json!({
        "kind": kind, "targetId": id, "name": format!("t{id}"),
        "verdict": {"passed": passed, "evaluated": 3, "countsBySeverity": {"CRITICAL": 4},
            "violations": [{"rule": "severity", "issueId": 1, "identifier": "CVE-2026-0001", "severity": "critical",
                "package": "spring-web", "fixVersions": "6.1.14", "reason": "severity CRITICAL >= threshold HIGH"}]},
        "policy": {"source": "built-in", "version": null}, "observation": observation,
        "lastScanAt": null, "lastScanId": null, "passed": passed, "observed": true
    }))
    .expect("a target")
}

fn project() -> ProjectDetail {
    serde_json::from_value(json!({
        "id": 9, "solutionId": 1, "solution": {"id": 1, "name": "Citizen"}, "name": "Portal", "description": null,
        "createdAt": at(), "partial": false, "checklistsVisible": true, "repositoryCount": 3,
        "openIssues": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0},
        "repositories": [{"id": 1, "name": "billing-api"}, {"id": 2, "name": "web-portal"}, {"id": 3, "name": "new-thing"}],
        "detectedLanguages": [], "languagesUnknownFor": [], "containerCount": 1,
        "containers": [{"id": 1, "name": "registry.example/web:1.4"}]
    }))
    .expect("a project")
}

#[test]
fn each_target_is_ready_not_yet_or_not_checked_by_its_own_kind_and_id() {
    let verdicts = vec![
        target("repository", 1, true, "ok"),
        target("repository", 2, false, "ok"),
        target("repository", 3, false, "never_scanned"),
        // Same id, other kind: never mistaken for repository 1.
        target("container", 1, false, "last_scan_failed"),
    ];
    let states: Vec<(String, ReleaseState)> = glance_targets(&project(), &verdicts)
        .into_iter()
        .map(|t| (t.name, t.state))
        .collect();
    assert_eq!(
        states,
        vec![
            ("billing-api".into(), ReleaseState::Ready),
            ("web-portal".into(), ReleaseState::NotYet),
            ("new-thing".into(), ReleaseState::NotChecked),
            ("registry.example/web:1.4".into(), ReleaseState::NotYet),
        ]
    );
    assert_eq!(release_state(None), ReleaseState::NotChecked);
}

#[derive(Props, Clone, PartialEq)]
struct ReleaseProps {
    lang: Lang,
    links: bool,
}

#[expect(non_snake_case)]
fn Release(props: ReleaseProps) -> Element {
    let verdicts = vec![
        target("repository", 1, true, "ok"),
        target("repository", 2, false, "ok"),
    ];
    let targets: Vec<GlanceTarget> = glance_targets(&project(), &verdicts);
    rsx! { ReleaseCard { lang: props.lang, targets, links: props.links } }
}

fn release(lang: Lang, links: bool) -> String {
    let mut dom = VirtualDom::new_with_props(Release, ReleaseProps { lang, links });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

/// The verdict alone: what the overview carries beside it — the flaw, its package, its counts — is not drawn.
#[test]
fn a_product_owner_reads_the_verdict_and_nothing_behind_it() {
    let en = release(Lang::En, false);
    for expected in [
        "1 of 4 can be released.",
        "Can be released",
        "Not yet",
        "Not checked yet",
        "billing-api",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    for hidden in [
        "CVE-2026-0001",
        "spring-web",
        "CRITICAL",
        "critical",
        "threshold",
        "/release/",
        "Why",
    ] {
        assert!(!en.contains(hidden), "{hidden}: {en}");
    }
    let fixer = release(Lang::Fr, true);
    assert!(
        fixer.contains("1 sur 4 peuvent être livrés.") && fixer.contains("/release/repository/2"),
        "{fixer}"
    );
    assert!(
        !fixer.contains("/release/repository/1\""),
        "a ready target needs no why: {fixer}"
    );
    assert!(!fixer.contains("CVE-2026-0001"), "{fixer}");
}

#[test]
fn the_progress_counts_the_lines_answered_and_each_profiles_own() {
    let (answered, total, profiles) = progress(&mixed(), &contacts());
    assert_eq!((answered, total), (1, 4));
    assert_eq!(profiles.len(), 2);
    assert!(profiles[0].mine && profiles[0].left == 2);
    assert!(profiles[1].linked.is_none());
}

#[derive(Props, Clone, PartialEq)]
struct ChecklistProps {
    status: &'static str,
}

#[expect(non_snake_case)]
fn Checklist(props: ChecklistProps) -> Element {
    let mut view = mixed();
    view.checklist = revision(props.status);
    rsx! { ChecklistCard { lang: Lang::En, project: 9, view, contacts: contacts() } }
}

fn checklist_card(status: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Checklist, ChecklistProps { status });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_checklist_card_says_who_has_what_left_and_opens_the_questions() {
    let draft = checklist_card("draft");
    for expected in [
        "Release checklist",
        "Being answered",
        "1 of 4 lines answered",
        "Product owner",
        "you",
        "2 left",
        "Architect",
        "nobody linked",
        "all answered",
        "Answer my 2 questions",
        "/projects/9/questions",
        "/projects/9/checklist",
    ] {
        assert!(draft.contains(expected), "{expected}: {draft}");
    }
    let submitted = checklist_card("submitted");
    assert!(
        submitted.contains("Submitted, waiting for sign-off")
            && !submitted.contains("/projects/9/questions"),
        "{submitted}"
    );
}

#[test]
fn a_proof_is_due_when_its_newest_in_force_lapses_by_the_horizon() {
    let mut lapsed = line(1, 1, "PO", vec![LineProblem::EvidenceExpired], None);
    lapsed.control = "Pentest".into();
    let mut soon = line(2, 2, "PO", Vec::new(), None);
    soon.control = "Backup test".into();
    soon.evidence = vec![proof("2027-01-10", false), proof("2026-12-20", false)];
    let mut renewed = line(3, 3, "PO", Vec::new(), None);
    renewed.control = "Restore drill".into();
    // An old proof lapsing beside a fresh one asks nothing; a withdrawn one counts for nothing.
    renewed.evidence = vec![
        proof("2026-12-25", false),
        proof("2027-12-25", false),
        proof("2026-12-22", true),
    ];
    let mut withdrawn = line(4, 4, "PO", Vec::new(), None);
    withdrawn.control = "Audit review".into();
    withdrawn.evidence = vec![proof("2026-12-22", true)];
    let view = checklist("draft", vec![soon, renewed, lapsed, withdrawn]);
    assert_eq!(
        due(&view, "2027-01-18"),
        vec![
            Due {
                line: "Pentest".into(),
                until: None
            },
            Due {
                line: "Backup test".into(),
                until: Some("2027-01-10".into())
            },
        ]
    );
    assert!(due(&view, "2027-01-01").iter().all(|d| d.until.is_none()));
}

#[derive(Props, Clone, PartialEq)]
struct DueProps {
    lang: Lang,
    due: Vec<Due>,
}

#[expect(non_snake_case)]
fn DueHost(props: DueProps) -> Element {
    rsx! { DueCard { lang: props.lang, due: props.due } }
}

#[test]
fn a_due_proof_is_said_with_its_date() {
    let render = |lang, due| {
        let mut dom = VirtualDom::new_with_props(DueHost, DueProps { lang, due });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    };
    let fr = render(
        Lang::Fr,
        vec![
            Due {
                line: "Pentest".into(),
                until: None,
            },
            Due {
                line: "Backup".into(),
                until: Some("2027-01-10".into()),
            },
        ],
    );
    assert!(
        fr.contains("La preuve de « Pentest » a expiré.") && fr.contains("expire le 2027-01-10"),
        "{fr}"
    );
    assert!(render(Lang::En, Vec::new()).contains("No proof expires in the next 30 days."));
}
