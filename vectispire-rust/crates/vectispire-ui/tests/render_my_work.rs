//! The simplified view's home ("My work"), the glossary and "Who to ask" render in both languages with no
//! browser (`dioxus-ssr`): a blocked release with the gate's first reason and what is left unshown counted, the
//! checklist questions with the profile they are asked of and a link to answer, the reader's own requests
//! waiting — someone else's never counted —, a glossary term that opens in place, and whom to ask with a
//! sentence for each part left empty, a person without a name shown said as such and never as an address.

#![expect(clippy::expect_used)]
#![recursion_limit = "256"]

use dioxus::prelude::*;
use vectispire_domain::api::ViolationView;
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::exceptions::{ExceptedIssue, ExceptionEntry, PendingApprovals};
use vectispire_domain::my_work::{
    ChecklistLinesForYou, Person, ProjectContact, TeamChampions, WhoToAsk,
};
use vectispire_domain::posture::dashboard::FailingTarget;
use vectispire_domain::target::TargetKind;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    BlockedList, GlossaryList, LinesForYou, TermButton, WaitingOnOthers, WhoToAskView, in_sentence,
    waiting_of,
};

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn requested_by(who: Option<&str>) -> ExceptionEntry {
    ExceptionEntry::of(
        ExceptedIssue {
            id: 4,
            identifier: Some("CVE-2021-44228".into()),
            severity: Some("critical".into()),
            repository_id: Some(1),
            container_id: None,
            target_name: Some("payments".into()),
            triage_status: "pending_approval".into(),
            requested_status: Some("not_affected".into()),
            justification: Some("component_not_present".into()),
            comment: None,
            triaged_by: who.map(Into::into),
            triaged_at: Some(at("2026-01-01T00:00:00Z")),
            expires_at: None,
            rule_id: None,
            requested_by: who.map(Into::into),
            requested_at: who.map(|_| at("2026-01-01T00:00:00Z")),
            approved_by: None,
            approved_at: None,
            approval: None,
        },
        &[],
        at("2026-06-01T00:00:00Z"),
    )
}

fn failing(name: &str) -> FailingTarget {
    FailingTarget {
        kind: TargetKind::Repository,
        target_id: 7,
        name: name.into(),
        observed: true,
        violations: vec![ViolationView {
            rule: "kev".into(),
            issue_id: Some(1),
            identifier: Some("CVE-2021-44228".into()),
            severity: Some("critical".into()),
            package_name: None,
            fix_versions: None,
            reason: "actively exploited vulnerability (CISA KEV catalog)".into(),
        }],
        violation_count: 1,
    }
}

fn named(name: &str) -> Person {
    Person {
        name: Some(name.into()),
    }
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    screen: &'static str,
}

#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    let l = props.lang;
    match props.screen {
        "blocked" => rsx! { BlockedList { lang: l, rows: vec![failing("api")], total: 3 } },
        "nothing-blocked" => rsx! { BlockedList { lang: l, rows: Vec::new(), total: 0 } },
        "lines" => rsx! {
            LinesForYou { lang: l, rows: vec![
                ChecklistLinesForYou {
                    project_id: 12,
                    project_name: "Payments".into(),
                    profiles: vec!["Security officer".into()],
                    open_lines: 2,
                },
                ChecklistLinesForYou {
                    project_id: 13,
                    project_name: "Ledger".into(),
                    profiles: vec!["Development lead".into()],
                    open_lines: 1,
                },
            ] }
        },
        "no-lines" => rsx! { LinesForYou { lang: l, rows: Vec::new() } },
        "waiting" => rsx! { WaitingOnOthers { lang: l, count: 2, truncated: false } },
        "waiting-truncated" => rsx! { WaitingOnOthers { lang: l, count: 3, truncated: true } },
        "not-waiting" => rsx! { WaitingOnOthers { lang: l, count: 0, truncated: false } },
        "term" => rsx! { TermButton { lang: l, term: vectispire_ui::i18n::glossary::Term::Gate } },
        "glossary" => rsx! { GlossaryList { lang: l } },
        "who" => rsx! {
            WhoToAskView { lang: l, who: WhoToAsk {
                teams: vec![
                    TeamChampions { team: "Payments".into(), champions: vec![named("Chloé Martin"), Person { name: None }] },
                    TeamChampions { team: "Ledger".into(), champions: Vec::new() },
                ],
                cisos: vec![named("Carla Ruiz")],
                checklist_contacts: vec![ProjectContact {
                    project_id: 12,
                    project_name: "Payments".into(),
                    profile: "Development lead".into(),
                    person: named("Dan Ode"),
                }],
            } }
        },
        _ => rsx! { WhoToAskView { lang: l, who: WhoToAsk::default() } },
    }
}

fn render(lang: Lang, screen: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, screen });
    dom.rebuild_in_place();
    // Apostrophes come back as the page writes them, so the sentences below read as written.
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

#[test]
fn a_blocked_release_says_why_and_counts_what_it_does_not_show() {
    let en = render(Lang::En, "blocked");
    assert!(en.contains("api"), "{en}");
    assert!(en.contains("CVE-2021-44228"), "{en}");
    assert!(en.contains("2 more on the security screen"), "{en}");
    assert!(en.contains("href=\"/security\""), "{en}");
    let fr = render(Lang::Fr, "blocked");
    assert!(fr.contains("2 de plus sur l'écran sécurité"), "{fr}");
    assert!(fr.contains("Pourquoi : KEV"), "{fr}");
    let none = render(Lang::En, "nothing-blocked");
    assert!(none.contains("every gate passes"), "{none}");
    assert!(!none.contains("more on the security screen"), "{none}");
}

#[test]
fn the_questions_name_the_project_the_profile_and_lead_to_the_checklist() {
    let en = render(Lang::En, "lines");
    assert!(
        en.contains("2 questions on Payments, as Security officer"),
        "{en}"
    );
    assert!(
        en.contains("1 question on Ledger, as Development lead"),
        "{en}"
    );
    assert!(en.contains("href=\"/projects/12/questions\""), "{en}");
    assert!(en.contains("href=\"/projects/13/questions\""), "{en}");
    let fr = render(Lang::Fr, "lines");
    assert!(
        fr.contains("2 questions sur Payments, en tant que Security officer"),
        "{fr}"
    );
    assert!(render(Lang::En, "no-lines").contains("No checklist question waits for you."));
}

#[test]
fn the_waiting_count_is_said_and_a_cut_page_says_so() {
    let en = render(Lang::En, "waiting");
    assert!(en.contains("2 of your requests are waiting."), "{en}");
    assert!(en.contains("href=\"/approvals\""), "{en}");
    let cut = render(Lang::En, "waiting-truncated");
    assert!(cut.contains("3+ of your requests are waiting."), "{cut}");
    let none = render(Lang::Fr, "not-waiting");
    assert!(
        none.contains("Aucune de vos demandes n'est en attente."),
        "{none}"
    );
    assert!(!none.contains("href=\"/approvals\""), "{none}");
}

/// The count is the reader's own requests only: an approver's queue holds everyone's, and counting them would
/// tell a developer that twenty of *their* requests wait.
#[test]
fn only_the_readers_own_requests_are_counted_as_waiting() {
    let pending = PendingApprovals {
        issues: vec![
            requested_by(Some("alice")),
            requested_by(Some("bob")),
            requested_by(None),
        ],
        truncated: true,
        ..PendingApprovals::default()
    };
    assert_eq!(waiting_of(&pending, "alice"), (1, true));
    assert_eq!(waiting_of(&pending, "carol"), (0, true));
    assert_eq!(
        waiting_of(&PendingApprovals::default(), "alice"),
        (0, false)
    );
}

#[test]
fn a_term_is_a_closed_button_named_for_the_question_it_answers() {
    let en = render(Lang::En, "term");
    assert!(en.contains("<button"), "{en}");
    assert!(en.contains("aria-expanded=\"false\""), "{en}");
    assert!(en.contains("What does “gate” mean?"), "{en}");
    // Closed, the definition is not in the page: opening it is the reader's gesture.
    assert!(!en.contains("term-definition"), "{en}");
    assert_eq!(in_sentence("Gate"), "gate");
    assert_eq!(in_sentence("SBOM"), "SBOM");
    assert_eq!(in_sentence("CISO"), "CISO");
}

#[test]
fn the_glossary_lists_every_term_with_its_anchor_in_both_languages() {
    use vectispire_ui::i18n::glossary::Term;
    for lang in [Lang::En, Lang::Fr] {
        let html = render(lang, "glossary");
        for term in Term::ALL {
            assert!(
                html.contains(&format!("id=\"{}\"", term.key())),
                "{lang:?} {}",
                term.key()
            );
            assert!(
                html.contains(term.definition(lang)),
                "{lang:?} {}",
                term.key()
            );
        }
    }
    assert!(render(Lang::Fr, "glossary").contains("RSSI"));
}

#[test]
fn who_to_ask_names_people_and_never_leaves_a_part_blank() {
    let en = render(Lang::En, "who");
    for expected in [
        "Team Payments",
        "Chloé Martin",
        "Somebody without a name shown",
        "No security champion in this team: ask a CISO.",
        "Carla Ruiz",
        "Dan Ode",
        "Development lead on Payments",
        "href=\"/projects/12/checklist\"",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    assert!(!en.contains('@'), "an address is never shown: {en}");
    let empty = render(Lang::Fr, "empty");
    for expected in [
        "Vous n'appartenez à aucune équipe.",
        "Aucun compte RSSI n'est actif.",
        "Personne d'autre n'est désigné",
    ] {
        assert!(empty.contains(expected), "{expected}: {empty}");
    }
}
