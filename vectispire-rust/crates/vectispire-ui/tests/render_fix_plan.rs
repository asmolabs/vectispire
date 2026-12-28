//! "One update, many fixes" renders in both languages with no browser (`dioxus-ssr`): the server's work order kept,
//! the actions that clear a release blocker first and marked as the gate names them — never by guess —, an action
//! with no fixed version said as such, and what no update can clear pointed to.

#![expect(clippy::expect_used)]
#![recursion_limit = "256"]

use dioxus::prelude::*;
use serde_json::{Value, json};
use vectispire_domain::posture::remediation::{HighImpactFix, RemediationCoverage};
use vectispire_domain::posture::security::TargetView;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{Action, FixPlanView, plan};

fn fix(package: &str, to: Option<&str>, cves: &[&str]) -> HighImpactFix {
    serde_json::from_value(json!({
        "packageName": package, "currentVersion": "1.0.0", "recommendedVersion": to,
        "cveCountResolved": cves.len(), "criticalCveCount": 1, "highCveCount": 0, "estimatedHours": 1.0,
        "leverageScore": 3.0, "affectedCves": cves, "affectedTargetNames": ["billing-api"]
    }))
    .expect("a fix")
}

fn target(id: i64, passed: bool, violations: Value) -> TargetView {
    serde_json::from_value(json!({
        "kind": "repository", "targetId": id, "name": format!("r{id}"),
        "verdict": {"passed": passed, "evaluated": 3, "violations": violations, "countsBySeverity": {}},
        "policy": {"source": "built-in", "version": null}, "observation": "ok",
        "lastScanAt": null, "lastScanId": null, "passed": passed, "observed": true
    }))
    .expect("a target")
}

fn violation(package: &str, identifier: &str) -> Value {
    json!({"rule": "severity", "issueId": 1, "identifier": identifier, "severity": "critical",
        "package": package, "fixVersions": "2.0.0", "reason": "severity CRITICAL >= threshold HIGH"})
}

fn coverage(addressable: i64, beyond: i64) -> RemediationCoverage {
    serde_json::from_value(
        json!({"openFindings": addressable + beyond, "addressableByUpgrade": addressable,
        "beyondUpgrades": beyond, "gaps": []}),
    )
    .expect("coverage")
}

/// The gate's violations decide the mark: same package and an identifier the action clears, counted once per
/// target — and a passing target, or a violation of another package, marks nothing.
#[test]
fn the_actions_that_unblock_a_release_come_first_as_the_gate_names_them() {
    let fixes = vec![
        fix("jackson", Some("2.18.2"), &["CVE-A"]),
        fix("spring-web", Some("6.1.14"), &["CVE-B", "CVE-C"]),
        fix("lodash", None, &["CVE-D"]),
    ];
    let targets = vec![
        target(
            1,
            false,
            json!([
                violation("spring-web", "CVE-B"),
                violation("spring-web", "CVE-B"),
                violation("other", "CVE-A")
            ]),
        ),
        target(2, false, json!([violation("spring-web", "CVE-C")])),
        target(3, true, json!([violation("jackson", "CVE-A")])),
    ];
    let actions = plan(fixes, &targets);
    let order: Vec<(&str, usize)> = actions
        .iter()
        .map(|a| (a.fix.package_name.as_str(), a.blocking))
        .collect();
    assert_eq!(
        order,
        vec![("spring-web", 2), ("jackson", 0), ("lodash", 0)]
    );
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    actions: Vec<Action>,
    beyond: i64,
}

#[expect(non_snake_case)]
fn Host(props: HostProps) -> Element {
    rsx! { FixPlanView { lang: props.lang, actions: props.actions, coverage: coverage(41, props.beyond) } }
}

fn render(lang: Lang, actions: Vec<Action>, beyond: i64) -> String {
    let mut dom = VirtualDom::new_with_props(
        Host,
        HostProps {
            lang,
            actions,
            beyond,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

#[test]
fn each_action_says_what_to_do_what_it_clears_and_whether_it_blocks() {
    let actions = vec![
        Action {
            fix: fix("spring-web", Some("6.1.14"), &["CVE-B", "CVE-C"]),
            blocking: 2,
        },
        Action {
            fix: fix("lodash", None, &["CVE-D"]),
            blocking: 0,
        },
    ];
    let en = render(Lang::En, actions.clone(), 6);
    for expected in [
        "41 findings an update can clear, by 2 actions.",
        "Do first",
        "Update spring-web from 1.0.0 to 6.1.14",
        "clears 2 findings",
        "2 block a release",
        "in billing-api",
        "lodash 1.0.0: no fixed version announced yet",
        "clears 1 finding",
        "6 more need a change in your code",
        "search=spring-web",
    ] {
        assert!(en.contains(expected), "{expected}: {en}");
    }
    assert_eq!(en.matches("Do first").count(), 1, "{en}");
    let fr = render(Lang::Fr, actions, 0);
    assert!(
        fr.contains("Mettre spring-web à jour de 1.0.0 en 6.1.14"),
        "{fr}"
    );
    assert!(
        fr.contains("À faire d'abord") && fr.contains("2 bloquent une livraison"),
        "{fr}"
    );
    assert!(!fr.contains("modification de votre code"), "{fr}");
    let none = render(Lang::En, Vec::new(), 3);
    assert!(
        none.contains("No update would clear anything you can see."),
        "{none}"
    );
    assert!(none.contains("3 more need a change in your code"), "{none}");
}
