//! The four-eyes queue and the audit dossier's form render in both languages with no browser (`dioxus-ssr`):
//! the author of a request is offered to withdraw it and never to approve it, an approver who did not ask is
//! offered both gestures, a reader who neither asked nor approves is offered nothing, and an acceptance from
//! before 2.1 says it has no second person rather than passing for a four-eyes one (lot I §4).

#![expect(clippy::expect_used)]
#![recursion_limit = "256"]

use dioxus::prelude::*;
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::exceptions::{ExceptedIssue, ExceptionEntry, PendingApprovals};
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    DossierDownload, EvidenceSave, PendingTable, acceptance_line, same_person, takes_dossier,
};

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn excepted(status: &str, requested: Option<&str>, approval: Option<&str>) -> ExceptionEntry {
    ExceptionEntry::of(
        ExceptedIssue {
            id: 4,
            identifier: Some("CVE-2021-44228".into()),
            severity: Some("critical".into()),
            repository_id: Some(1),
            container_id: None,
            target_name: Some("payments".into()),
            triage_status: status.into(),
            requested_status: (status == "pending_approval").then(|| "not_affected".into()),
            justification: Some("component_not_present".into()),
            comment: None,
            triaged_by: Some("alice".into()),
            triaged_at: Some(at("2026-01-01T00:00:00Z")),
            expires_at: Some(at("2026-09-01T00:00:00Z")),
            rule_id: None,
            requested_by: requested.map(Into::into),
            requested_at: requested.map(|_| at("2026-01-01T00:00:00Z")),
            approved_by: approval.filter(|a| *a == "four_eyes").map(|_| "bob".into()),
            approved_at: approval
                .filter(|a| *a == "four_eyes")
                .map(|_| at("2026-01-02T00:00:00Z")),
            approval: approval.map(Into::into),
        },
        &[],
        at("2026-06-01T00:00:00Z"),
    )
}

#[derive(Props, Clone, PartialEq)]
struct QueueProps {
    lang: Lang,
    me: String,
    approves: bool,
    #[props(default)]
    reserved: bool,
    /// The reader only endorses (`developers_endorsed`), and who endorsed the request already.
    #[props(default)]
    endorses: bool,
    #[props(default)]
    endorsed_by: Option<String>,
}

#[expect(non_snake_case)]
fn QueueHost(props: QueueProps) -> Element {
    let mut issue = excepted("pending_approval", Some("alice"), None);
    issue.endorsed_by = props.endorsed_by.clone();
    let pending = PendingApprovals {
        endorses: props.endorses,
        reserved_issues: if props.reserved {
            vec![issue.issue_id]
        } else {
            Vec::new()
        },
        issues: vec![issue],
        ..PendingApprovals::default()
    };
    rsx! {
        PendingTable { lang: props.lang, pending, me: props.me, approves: props.approves,
            on_approve: |_| {}, on_refuse: |_| {}, now: at("2026-01-01T04:00:00Z") }
    }
}

fn queue(lang: Lang, me: &str, approves: bool) -> String {
    queue_with(lang, me, approves, false)
}

fn queue_with(lang: Lang, me: &str, approves: bool, reserved: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        QueueHost,
        QueueProps {
            lang,
            me: me.to_owned(),
            approves,
            reserved,
            endorses: false,
            endorsed_by: None,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn endorsing(lang: Lang, reserved: bool, endorsed_by: Option<&str>) -> String {
    let mut dom = VirtualDom::new_with_props(
        QueueHost,
        QueueProps {
            lang,
            me: "bob".to_owned(),
            approves: true,
            reserved,
            endorses: true,
            endorsed_by: endorsed_by.map(str::to_owned),
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn a_champion_who_endorses_is_offered_endorse_and_told_when_somebody_has() {
    // Not endorsed yet: the gesture is named for what it does — the exception will still wait.
    let fresh = endorsing(Lang::En, false, None);
    assert!(
        fresh.contains(">Endorse<") && !fresh.contains(">Approve<"),
        "{fresh}"
    );
    assert!(endorsing(Lang::Fr, false, None).contains(">Viser<"));
    // Endorsed by another champion: no second endorsement, the reason, the name — and still a turn-down.
    let done = endorsing(Lang::En, true, Some("carol"));
    assert!(!done.contains(">Endorse<"), "{done}");
    assert!(
        done.contains("Endorsed already: a CISO or an administrator grants it."),
        "{done}"
    );
    assert!(done.contains("endorsed by carol"), "{done}");
    assert!(done.contains("Turn down"), "{done}");
    let fait = endorsing(Lang::Fr, true, Some("carol"));
    assert!(
        fait.contains("Déjà visée") && fait.contains("visée par carol"),
        "{fait}"
    );
}

#[test]
fn a_request_reserved_to_a_ciso_says_why_and_offers_no_approval() {
    // What the server reserves from this reader: no button that would answer 409, the reason instead, and
    // the refusal still offered — turning a request down approves nothing.
    let champion = queue_with(Lang::En, "bob", true, true);
    assert!(!champion.contains(">Approve<"), "{champion}");
    assert!(
        champion.contains("Reserved to a CISO or an administrator"),
        "{champion}"
    );
    assert!(champion.contains("Turn down"), "{champion}");
    let en_francais = queue_with(Lang::Fr, "bob", true, true);
    assert!(!en_francais.contains(">Approuver<"), "{en_francais}");
    assert!(
        en_francais.contains("Réservée à un RSSI ou à un administrateur"),
        "{en_francais}"
    );
    // Not reserved: the button, and no such sentence.
    let free = queue_with(Lang::En, "bob", true, false);
    assert!(
        free.contains(">Approve<") && !free.contains("Reserved to"),
        "{free}"
    );
    // The author finds it under their own requests, to withdraw, and is told nothing of a reservation that
    // does not concern them; a reader who approves nothing reads neither.
    let own = queue_with(Lang::En, "alice", true, true);
    assert!(
        own.contains(r#"aria-pressed="true">My requests"#)
            && own.contains("Withdraw")
            && !own.contains("Reserved to"),
        "{own}"
    );
    let reader = queue_with(Lang::En, "carol", false, true);
    assert!(
        !reader.contains("Reserved to") && !reader.contains(">Approve<"),
        "{reader}"
    );
}

#[test]
fn the_author_of_a_request_may_withdraw_it_and_never_approve_it() {
    // Even when the author's role approves: four eyes are two people.
    let own = queue(Lang::En, " Alice ", true);
    assert!(own.contains("Withdraw"), "{own}");
    // The author's request is under their own tab, which opens first when nothing else waits for them.
    assert!(own.contains(r#"aria-pressed="true">My requests"#), "{own}");
    assert!(!own.contains(">Approve<"), "{own}");
    let other = queue(Lang::En, "bob", true);
    assert!(other.contains(">Approve<"), "{other}");
    assert!(other.contains("Turn down…"), "{other}");
    assert!(!other.contains("Withdraw"), "{other}");
    // The decision and the justification in words, how long ago, and how far off the lapse.
    for expected in [
        "Not affected",
        "Component not present",
        "alice",
        "4 h ago",
        "in 242 d",
        "Critical",
    ] {
        assert!(other.contains(expected), "{expected} missing from {other}");
    }
    assert!(
        !other.contains("not_affected") || other.contains("triage-not_affected"),
        "{other}"
    );
    let reader = queue(Lang::Fr, "carol", false);
    assert!(!reader.contains("Approuver"), "{reader}");
    assert!(!reader.contains("Refuser"), "{reader}");
    assert!(reader.contains("CVE-2021-44228"), "{reader}");
}

#[test]
fn an_empty_queue_says_so_in_both_languages() {
    let mut dom = VirtualDom::new(|| {
        rsx! {
            PendingTable { lang: Lang::Fr, pending: PendingApprovals::default(),
                me: "bob", approves: true, on_approve: |_| {}, on_refuse: |_| {} }
        }
    });
    dom.rebuild_in_place();
    assert!(dioxus_ssr::render(&dom).contains("Rien n’attend d’approbation."));
}

#[test]
fn an_acceptance_names_its_two_people_and_a_legacy_one_says_it_has_one() {
    let four_eyes = excepted("not_affected", Some("alice"), Some("four_eyes"));
    assert_eq!(
        acceptance_line(Lang::En, &four_eyes).as_deref(),
        Some("alice asked, bob approved")
    );
    let legacy = excepted("will_not_fix", None, Some("legacy"));
    let line = acceptance_line(Lang::Fr, &legacy).expect("a line");
    assert!(line.contains("sans seconde personne"), "{line}");
    assert!(!line.contains("a approuvé"), "{line}");
    let waiting = excepted("pending_approval", Some("alice"), None);
    assert_eq!(
        acceptance_line(Lang::En, &waiting).as_deref(),
        Some("asked by alice, waiting for a second person")
    );
}

#[test]
fn the_same_person_is_compared_as_the_server_compares_them() {
    assert!(same_person("Alice", " alice "));
    assert!(!same_person("alice", "bob"));
}

#[test]
fn the_dossier_is_offered_to_the_governance_readers_and_the_audit_reader_only() {
    assert!(takes_dossier(Some(Role::AuditReader)));
    assert!(takes_dossier(Some(Role::Ciso)));
    assert!(!takes_dossier(Some(Role::User)));
    assert!(!takes_dossier(None));
}

#[test]
fn the_dossier_form_offers_the_period_and_then_the_file() {
    let mut idle = VirtualDom::new(|| {
        rsx! { DossierDownload { lang: Lang::En, save: EvidenceSave::Idle, on_take: |_| {} } }
    });
    idle.rebuild_in_place();
    let html = dioxus_ssr::render(&idle);
    assert!(html.contains("Audit dossier"), "{html}");
    assert!(
        html.contains(r#"type="date""#) && html.contains("To, included"),
        "{html}"
    );
    let mut ready = VirtualDom::new(|| {
        rsx! { DossierDownload { lang: Lang::Fr, on_take: |_| {}, save: EvidenceSave::Ready {
        file: "vectispire-audit-dossier-2026-01-01-2026-03-31.zip".into(), href: "blob:x".into() } } }
    });
    ready.rebuild_in_place();
    let html = dioxus_ssr::render(&ready);
    assert!(html.contains("Dossier d’audit"), "{html}");
    assert!(
        html.contains("download=\"vectispire-audit-dossier-2026-01-01-2026-03-31.zip\""),
        "{html}"
    );
}
