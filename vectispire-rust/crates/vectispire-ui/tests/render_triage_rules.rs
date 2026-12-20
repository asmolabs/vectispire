//! The standing triage rules' pure components render in both languages with no browser (`dioxus-ssr`): the
//! list in the reader's words, a rule's page with only the gestures the server would grant, a lapse said as
//! nobody's decision, the matches capped and said so, the proposal read from what was typed, and the
//! exceptions register naming the rule where it would name a person (decision 0050).

#![allow(clippy::expect_used, clippy::too_many_lines)]
#![recursion_limit = "256"]

use dioxus::prelude::*;
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::exceptions::{
    ExceptedIssue, ExceptionEntry, Register, RegisterCounts, RuleException,
};
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::triage_rules::{TriageRuleMatches, TriageRuleView};
use vectispire_kernel::instant::Instant;
use vectispire_ui::api::RuleGesture;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{ExceptionTable, RuleDraft, RuleSheet, RuleTable, ScopeNames, gestures};

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn rule(state: &str) -> TriageRuleView {
    TriageRuleView {
        id: 42,
        state: state.to_owned().into(),
        finding_type: "secret".to_owned(),
        identifier: Some("generic-api-key".to_owned()),
        path_glob: "src/test/**".to_owned(),
        tool: None,
        repository_id: Some(3),
        project_id: None,
        status: "not_affected".to_owned().into(),
        justification: Some("component_not_present".to_owned()),
        comment: "Fixtures only.".to_owned(),
        expires_at: at("2026-09-01T00:00:00Z"),
        proposed_by: "dev".to_owned(),
        proposed_at: at("2026-06-01T09:00:00Z"),
        approved_by: None,
        approved_at: None,
        ended_by: None,
        ended_at: None,
        ended_reason: None,
        approval: None,
    }
}

fn issue(id: i64) -> IssueView {
    serde_json::from_value(serde_json::json!({
        "id": id, "repoId": 3, "containerId": null, "fingerprint": "f", "type": "secret",
        "identifier": "generic-api-key", "packageName": null, "packageVersion": null, "purl": null,
        "filePath": format!("src/test/{id}.env"), "owaspCategory": null, "source": "gitleaks", "tool": null,
        "toolName": null, "toolVersion": null, "importSource": null, "severity": "high", "epssScore": null,
        "isKev": false, "cvssScore": null, "cvssVector": null, "fixState": null, "fixVersions": null, "link": null,
        "description": null, "state": "open", "firstSeenAt": "2026-05-01T08:00:00Z",
        "lastSeenAt": "2026-06-01T08:00:00Z", "resolvedAt": null, "resolutionSeconds": null,
        "firstSeenScanId": 1, "lastSeenScanId": 2, "timesSeen": 1, "triageStatus": "under_review",
        "triageJustification": null, "triageComment": null, "triagedBy": null, "triagedAt": null,
        "triageExpiresAt": null, "triageRequestedStatus": null, "isDirectDependency": null, "line": null,
        "ticketRef": null, "ticketAttachedBy": null, "ticketUrl": null
    }))
    .expect("an issue")
}

fn table(lang: Lang, rules: Vec<TriageRuleView>) -> String {
    let names = ScopeNames {
        repositories: vec![(3, "payments".to_owned())],
        projects: Vec::new(),
    };
    dioxus_ssr::render_element(
        rsx! { RuleTable { lang, rules, names, me: "alice", now: at("2026-06-01T00:00:00Z") } },
    )
}

#[derive(Props, Clone, PartialEq)]
struct SheetProps {
    lang: Lang,
    rule: TriageRuleView,
    matches: Option<TriageRuleMatches>,
    gestures: Vec<RuleGesture>,
    proposer: bool,
}

/// A handler needs a runtime: the sheet is rendered in a `VirtualDom` of its own.
#[allow(non_snake_case)]
fn SheetHost(props: SheetProps) -> Element {
    rsx! {
        RuleSheet { lang: props.lang, rule: props.rule, matches: props.matches, gestures: props.gestures,
            proposer: props.proposer, on_gesture: |_| {} }
    }
}

fn sheet(
    lang: Lang,
    rule: TriageRuleView,
    matches: Option<TriageRuleMatches>,
    gestures: Vec<RuleGesture>,
    proposer: bool,
) -> String {
    let mut dom = VirtualDom::new_with_props(
        SheetHost,
        SheetProps {
            lang,
            rule,
            matches,
            gestures,
            proposer,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[derive(Props, Clone, PartialEq)]
struct RegisterProps {
    lang: Lang,
    register: Register,
}

#[allow(non_snake_case)]
fn RegisterHost(props: RegisterProps) -> Element {
    rsx! { ExceptionTable { lang: props.lang, register: props.register, reviews: false, on_review: |_| {} } }
}

fn register_page(lang: Lang, register: Register) -> String {
    let mut dom = VirtualDom::new_with_props(RegisterHost, RegisterProps { lang, register });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_list_reads_each_rule_in_the_readers_words() {
    let any = TriageRuleView {
        id: 7,
        identifier: None,
        finding_type: "vulnerability".to_owned(),
        path_glob: "**".to_owned(),
        repository_id: None,
        project_id: Some(5),
        status: "will_not_fix".to_owned().into(),
        justification: None,
        ..rule("active")
    };
    // No rule in force: every rule shows, each tab with its count.
    let en = table(Lang::En, vec![rule("pending_approval")]);
    for expected in [
        r#"aria-pressed="true">All <span class="count">1</span>"#,
        "Waiting for approval <span class=\"count\">1</span>",
        "href=\"/triage-rules/42\"",
        "Rule #42",
        "Exposed secret",
        "<code>generic-api-key</code>",
        "<code>src/test/**</code>",
        // The scope by its name, a number only when no name is known.
        "payments<small class=\"muted\">repository</small>",
        "Not affected",
        "Component not present",
        "2026-09-01",
        "in 92 d",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // With a rule in force, the page opens on it.
    let both = table(Lang::En, vec![rule("pending_approval"), any.clone()]);
    assert!(
        both.contains(r#"aria-pressed="true">Active <span class="count">1</span>"#),
        "{both}"
    );
    assert!(
        both.contains("any identifier of this type")
            && both.contains("#5<small class=\"muted\">project</small>"),
        "{both}"
    );
    assert!(!both.contains("generic-api-key"), "{both}");
    let fr = table(Lang::Fr, vec![any]);
    assert!(
        fr.contains("Règle n° 7")
            && fr.contains("tout identifiant de ce type")
            && fr.contains("projet"),
        "{fr}"
    );
    assert!(table(Lang::En, Vec::new()).contains("No standing rule."));
    // A state this interface does not know is shown as sent, never as a reassuring word.
    // Under "All", the only tab that holds a state it does not know.
    assert!(table(Lang::En, vec![rule("suspended")]).contains("suspended"));
}

#[test]
fn the_gestures_are_those_the_server_grants() {
    let waiting = rule("pending_approval");
    // An approver who did not propose: approve and refuse.
    assert_eq!(
        gestures(&waiting, "champion", true, true),
        vec![RuleGesture::Approve, RuleGesture::Refuse]
    );
    // The proposer, even one who approves: never approve, may withdraw.
    assert_eq!(
        gestures(&waiting, "dev", true, true),
        vec![RuleGesture::Refuse]
    );
    assert_eq!(
        gestures(&waiting, "dev", true, false),
        vec![RuleGesture::Refuse]
    );
    // Somebody else who approves nothing: nothing to do on a waiting rule.
    assert!(gestures(&waiting, "other", true, false).is_empty());
    // An active rule: retire or revoke, for whoever may triage; a retired one: revoke.
    assert_eq!(
        gestures(&rule("active"), "other", true, false),
        vec![RuleGesture::Retire, RuleGesture::Revoke]
    );
    assert_eq!(
        gestures(&rule("retired"), "other", true, false),
        vec![RuleGesture::Revoke]
    );
    // A reader who observes and decides nothing, and a rule that ended: nothing.
    assert!(gestures(&rule("active"), "auditor", false, false).is_empty());
    for ended in ["revoked", "lapsed", "refused"] {
        assert!(
            gestures(&rule(ended), "champion", true, true).is_empty(),
            "{ended}"
        );
    }
}

#[test]
fn a_rules_page_says_who_decided_it_and_what_it_would_match() {
    let approved = TriageRuleView {
        approved_by: Some("champion".to_owned()),
        approved_at: Some(at("2026-06-02T10:00:00Z")),
        ..rule("active")
    };
    let matches = TriageRuleMatches {
        rule_id: 42,
        issues: vec![issue(11), issue(12)],
        truncated: true,
    };
    let en = sheet(
        Lang::En,
        approved,
        Some(matches),
        vec![RuleGesture::Retire, RuleGesture::Revoke],
        false,
    );
    for expected in [
        "Rule #42",
        ">Active<",
        "<code>src/test/**</code>",
        "Fixtures only.",
        "dev · 2026-06-01 09:00",
        "champion · 2026-06-02 10:00",
        ">Retire<",
        ">Revoke<",
        "More issues match than are listed: the first 2 are shown.",
        "href=\"/issues/11\"",
        "src/test/12.env",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    assert!(!en.contains(">Approve<"), "{en}");

    // Waiting, seen by its proposer: no approval, and the refusal worded as a withdrawal.
    let en = sheet(
        Lang::En,
        rule("pending_approval"),
        None,
        vec![RuleGesture::Refuse],
        true,
    );
    assert!(
        en.contains(">Withdraw<") && en.contains("not approved"),
        "{en}"
    );
    let fr = sheet(
        Lang::Fr,
        rule("pending_approval"),
        None,
        vec![RuleGesture::Approve, RuleGesture::Refuse],
        false,
    );
    assert!(
        fr.contains(">Approuver<") && fr.contains(">Refuser<") && fr.contains("Accorde la règle"),
        "{fr}"
    );

    // A lapse is nobody's decision, and said so.
    let lapsed = TriageRuleView {
        ended_at: Some(at("2026-09-01T00:00:00Z")),
        ended_reason: Some("Its review date passed.".to_owned()),
        approval: None,
        ..rule("lapsed")
    };
    let en = sheet(
        Lang::En,
        lapsed,
        Some(TriageRuleMatches {
            rule_id: 42,
            issues: vec![],
            truncated: false,
        }),
        vec![],
        false,
    );
    assert!(
        en.contains("nobody — its review date passed") && en.contains("Its review date passed."),
        "{en}"
    );
    assert!(
        en.contains("No open issue under review matches this rule."),
        "{en}"
    );
}

#[test]
fn a_proposal_is_read_from_what_was_typed() {
    let typed = RuleDraft {
        kind: "secret".into(),
        identifier: " generic-api-key ".into(),
        path: "src/test/**".into(),
        justification: "component_not_present".into(),
        comment: "Fixtures.".into(),
        review: "2026-08-01".into(),
        scope_id: "3".into(),
        ..RuleDraft::fresh()
    };
    let request = typed.request(Lang::En).expect("a request");
    assert_eq!(request.kind.as_deref(), Some("secret"));
    assert_eq!(request.identifier.as_deref(), Some("generic-api-key"));
    assert_eq!(request.status.as_deref(), Some("not_affected"));
    assert_eq!(
        request.justification.as_deref(),
        Some("component_not_present")
    );
    assert_eq!(request.expires_at, Some(at("2026-08-01T23:59:59Z")));
    assert_eq!((request.repository_id, request.project_id), (Some(3), None));
    assert_eq!(request.tool, None);

    // A project scope, and a will-not-fix that carries no justification whatever was left selected.
    let project = RuleDraft {
        scope_kind: "project".into(),
        status: "will_not_fix".into(),
        ..typed.clone()
    }
    .request(Lang::En)
    .expect("a request");
    assert_eq!((project.repository_id, project.project_id), (None, Some(3)));
    assert_eq!(project.justification, None);

    // A date that does not read is said before anything is sent.
    let unreadable = RuleDraft {
        review: "next month".into(),
        ..typed
    };
    assert_eq!(
        unreadable.request(Lang::Fr),
        Err("La date de revue s’écrit AAAA-MM-JJ.".to_owned())
    );
}

#[test]
fn the_register_names_the_rule_where_it_would_name_a_person() {
    let entry = ExceptionEntry::of(
        ExceptedIssue {
            id: 11,
            identifier: Some("generic-api-key".into()),
            severity: Some("high".into()),
            repository_id: Some(3),
            container_id: None,
            target_name: Some("payments".into()),
            triage_status: "not_affected".into(),
            requested_status: None,
            justification: Some("component_not_present".into()),
            comment: Some("Fixtures only.".into()),
            triaged_by: None,
            triaged_at: Some(at("2026-06-01T09:00:00Z")),
            expires_at: Some(at("2026-09-01T00:00:00Z")),
            rule_id: Some(42),
            requested_by: None,
            requested_at: None,
            approved_by: None,
            approved_at: None,
            approval: None,
        },
        &[],
        at("2026-06-02T00:00:00Z"),
    );
    let register = Register {
        entries: vec![entry],
        counts: RegisterCounts {
            granted: 1,
            awaiting_approval: 0,
            lapsed: 0,
            never_reviewed: 1,
        },
        rules: vec![RuleException::of(
            &TriageRuleView {
                approved_by: Some("champion".into()),
                approved_at: Some(at("2026-06-01T08:00:00Z")),
                ..rule("active")
            },
            1,
        )],
    };
    let render = |lang| register_page(lang, register.clone());
    let en = render(Lang::En);
    for expected in [
        "Standing rule #42",
        "Standing triage rules",
        "href=\"/triage-rules/42\"",
        "secret · generic-api-key · src/test/**",
        "Not affected",
        "Component not present",
        "dev · champion",
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    let fr = render(Lang::Fr);
    assert!(
        fr.contains("Règle permanente n° 42") && fr.contains("Proposée · approuvée"),
        "{fr}"
    );
    // No rule: no section.
    let bare = Register {
        rules: Vec::new(),
        ..register.clone()
    };
    let en = register_page(Lang::En, bare);
    assert!(!en.contains("Proposed · approved"), "{en}");
}
