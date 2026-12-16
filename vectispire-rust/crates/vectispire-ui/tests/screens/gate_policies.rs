//! The gate's policies: the built-in one, the global one when it is set, each target's override with every flag,
//! its author and note; the edits a governance writer is offered and a reader is not; refusals.

use crate::fixtures;
use crate::stand::{Server, render, text};
use vectispire_domain::api::{GatePolicyView, PoliciesResponse, PolicyKind};
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;

fn policy(kind: PolicyKind, target_id: Option<i64>, name: Option<&str>) -> GatePolicyView {
    GatePolicyView {
        kind,
        target_id,
        target_name: name.map(str::to_owned),
        version: 3,
        fail_on_severity: Some("critical".into()),
        fail_on_kev: true,
        fixable_only: true,
        include_triaged: false,
        include_ai_review: false,
        fail_on_uncovered_languages: true,
        include_plugins: false,
        note: Some("release freeze".into()),
        created_by: Some("carol".into()),
        created_at: Some(Instant::utc(2026, 11, 20, 10, 0, 0).expect("instant")),
    }
}

fn built_in() -> GatePolicyView {
    GatePolicyView {
        kind: PolicyKind::BuiltIn,
        target_id: None,
        target_name: None,
        version: 0,
        fail_on_severity: Some("high".into()),
        fail_on_kev: true,
        fixable_only: false,
        include_triaged: false,
        include_ai_review: false,
        fail_on_uncovered_languages: false,
        include_plugins: false,
        note: None,
        created_by: None,
        created_at: None,
    }
}

fn policies(set: Vec<GatePolicyView>) -> Server {
    let answer = PoliciesResponse {
        policies: set,
        built_in: built_in(),
    };
    Server::new()
        .ok(
            "/api/v1/gate/policies",
            serde_json::to_value(answer).expect("policies"),
        )
        .ok("/api/v1/repositories", fixtures::repositories())
        .ok("/api/v1/containers", fixtures::containers())
}

fn estate() -> Server {
    policies(vec![
        policy(PolicyKind::Global, None, None),
        policy(PolicyKind::Repository, Some(7), Some("payments-api")),
        policy(
            PolicyKind::Container,
            Some(3),
            Some("registry.example/web:1.4"),
        ),
    ])
}

#[test]
fn the_policies_say_every_rule_and_who_set_it() {
    let screen = render("/gate-policies", Role::Ciso, Lang::En, estate());
    let main = text(screen.main());
    for expected in [
        // The global policy, each rule, its note, author and moment.
        "Global policy version 3 Threshold: Critical and above Actively exploited: fails the build Fixable only: yes \
         Triaged findings: not counted Model review: not counted Plugins and imports: not counted \
         Unexamined targets: fail the build “release freeze” Set by carol on 2026-11-20 10:00:00",
        // The built-in default, kept visible with its reasons.
        "Built-in default",
        "Threshold: High and above",
        "Triaged findings: not counted — an argued exemption is the point of triage",
        // Each override, its target named, every flag in its column.
        "Target Threshold Exploited Fixable only Triaged Model review Plugins Unexamined Actions",
        "payments-api version 3 “release freeze” Set by carol on 2026-11-20 10:00:00 \
         Critical and above fails yes not counted not counted not counted fails",
        "registry.example/web:1.4 version 3",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn a_writer_edits_and_a_reader_only_reads() {
    let writer = render("/gate-policies", Role::Ciso, Lang::En, estate()).buttons();
    assert_eq!(writer.len(), 8, "{writer:?}");
    assert_eq!(&writer[..2], ["Add an override", "Edit the global policy"]);
    // The overrides sort by their target and by their threshold; the flags' columns do not.
    assert_eq!(&writer[2..4], ["Target", "Threshold"]);
    // Each override's edit and removal, named for its target.
    for target in ["payments-api", "registry.example/web:1.4"] {
        assert!(
            writer
                .iter()
                .any(|b| b.contains("Edit") && b.contains(target)),
            "{target}: {writer:?}"
        );
        assert!(
            writer
                .iter()
                .any(|b| b.contains("Remove") && b.contains(target)),
            "{target}: {writer:?}"
        );
    }
    let reader = render("/gate-policies", Role::SecurityChampion, Lang::En, estate());
    // Nothing to change: only the headers that sort the table.
    assert_eq!(reader.buttons(), ["Target", "Threshold"]);
    assert!(text(reader.main()).contains("Read only: a security lead changes the policies."));
}

#[test]
fn the_policies_read_in_french() {
    let main = text(render("/gate-policies", Role::Ciso, Lang::Fr, estate()).main());
    for expected in [
        "Politique globale version 3 Seuil : Critique et au-dessus",
        "Corrigeables seulement : oui",
        "Posée par carol le 2026-11-20 10:00:00",
        "Critique et au-dessus échec oui non compté",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn without_a_stored_policy_the_built_in_applies_and_says_so() {
    let screen = render("/gate-policies", Role::Ciso, Lang::En, policies(vec![]));
    let main = text(screen.main());
    for expected in [
        "Global policy not set Nothing is stored, so the built-in policy applies to every target",
        "No target has rules of its own; every one follows the policy above.",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    // A writer may still set the global policy and add the first override.
    assert_eq!(
        screen.buttons(),
        ["Add an override", "Edit the global policy"]
    );
    let refused = estate().refuses("/api/v1/gate/policies", 403);
    let main = text(render("/gate-policies", Role::User, Lang::En, refused).main());
    assert!(main.contains("Access denied."), "{main}");
    assert!(!main.contains("Built-in default"), "{main}");
}
