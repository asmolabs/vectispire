//! A project's page: its solution, description, targets and open issues by severity, then the components its
//! targets' latest scans listed, merged, with which target carries each; what a partial view says; refusals.

use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_domain::rules::Language;
use vectispire_domain::solution_tree::{
    ComponentTarget, InventoryWire, MergedComponentView, OpenIssues, ProjectComponents,
    ProjectDetail, SolutionRef, TargetInventoryView, TargetRef,
};
use vectispire_domain::target::TargetKind;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;

fn at() -> Instant {
    Instant::utc(2026, 12, 1, 9, 30, 0).expect("instant")
}

fn detail(partial: bool) -> ProjectDetail {
    ProjectDetail {
        id: 11,
        solution_id: 1,
        solution: SolutionRef {
            id: 1,
            name: Some("Shop".into()),
        },
        name: "Checkout".into(),
        description: Some("The cart and the payment.".into()),
        created_at: Instant::utc(2026, 3, 1, 0, 0, 0).expect("instant"),
        partial,
        checklists_visible: !partial,
        repository_count: 1,
        open_issues: OpenIssues {
            critical: 2,
            high: 4,
            medium: 7,
            low: 0,
            negligible: 0,
            unknown: 0,
            total: 13,
        },
        repositories: vec![TargetRef {
            id: 7,
            name: "payments-api".into(),
        }],
        detected_languages: vec![Language::Java],
        languages_unknown_for: vec![],
        container_count: 1,
        containers: vec![TargetRef {
            id: 3,
            name: "registry.example/web:1.4".into(),
        }],
    }
}

fn components() -> ProjectComponents {
    ProjectComponents {
        kind: "project".into(),
        id: 11,
        name: "Checkout".into(),
        partial: false,
        complete: false,
        targets: vec![
            TargetInventoryView {
                kind: TargetKind::Repository,
                id: 7,
                name: "payments-api".into(),
                scan_id: Some(812),
                scanned_at: Some(at()),
                inventory: InventoryWire::Listed,
                component_count: 2,
            },
            TargetInventoryView {
                kind: TargetKind::Container,
                id: 3,
                name: "registry.example/web:1.4".into(),
                scan_id: None,
                scanned_at: None,
                inventory: InventoryWire::NeverScanned,
                component_count: 0,
            },
        ],
        components: vec![
            MergedComponentView {
                name: "log4j-core".into(),
                version: Some("2.14.1".into()),
                purl: Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".into()),
                kind: Some("library".into()),
                targets: vec![ComponentTarget {
                    kind: TargetKind::Repository,
                    id: 7,
                    name: "payments-api".into(),
                }],
                sources: vec!["build".into(), "scanner".into()],
            },
            MergedComponentView {
                name: "spring-web".into(),
                version: Some("6.1.2".into()),
                purl: None,
                kind: Some("library".into()),
                targets: vec![ComponentTarget {
                    kind: TargetKind::Repository,
                    id: 7,
                    name: "payments-api".into(),
                }],
                sources: vec!["scanner".into()],
            },
        ],
    }
}

fn project(partial: bool) -> Server {
    Server::new()
        .ok(
            "/api/v1/projects/11",
            serde_json::to_value(detail(partial)).expect("detail"),
        )
        .ok(
            "/api/v1/projects/11/components",
            serde_json::to_value(components()).expect("components"),
        )
        .ok("/api/v1/plugins", json!([]))
        .ok("/api/v1/projects/11/plugins", json!([]))
        .ok("/api/v1/projects/11/reports", json!([]))
        .ok("/api/v1/projects/11/report-plugins", json!([]))
        .ok("/api/v1/report-plugins", json!([]))
}

#[test]
fn a_project_says_what_it_holds_and_leads_to_each_part() {
    let screen = render("/projects/11", Role::Ciso, Lang::En, project(false));
    let main = text(screen.main());
    for expected in [
        "Checkout In the solution Shop The cart and the payment. Compliance and score",
        // The counts as figures, the open issues by severity under their total.
        "Repositories 1 Images 1 Open issues 13",
        "Critical 2",
        "High 4",
        "Medium 7",
        "Its security checklist is open to you.",
        // One target never scanned: the list says it is incomplete rather than passing for the whole.
        "Incomplete list: 1 target listed no components",
        "Repository payments-api — 2 components",
        "scanned 2026-12-01 09:30",
        "Image registry.example/web:1.4 — Never scanned",
        "Component Version Type Carried by",
        "log4j-core pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1 2.14.1 library payments-api",
        "spring-web 6.1.2 library payments-api",
        "Languages detected in this project: java",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    let links = screen.links();
    for link in [
        "/solutions",
        "/projects/11/compliance",
        "/issues?project_id=11&severity=critical&unsettled=true",
        "/issues?project_id=11&unsettled=true",
        "/projects/11/checklist",
        "/issues?repository_id=7",
        "/scans/812",
        "/issues?container_id=3",
    ] {
        assert!(links.contains(&link.to_owned()), "{link}: {links:?}");
    }
    let buttons = screen.buttons();
    for button in [
        "Download the export",
        "Download the CycloneDX-VEX",
        "Read the runs again",
    ] {
        assert!(
            buttons.contains(&button.to_owned()),
            "{button}: {buttons:?}"
        );
    }
}

#[test]
fn a_partial_view_offers_no_checklist() {
    let screen = render(
        "/projects/11",
        Role::SecurityChampion,
        Lang::En,
        project(true),
    );
    assert!(
        !screen
            .links()
            .contains(&"/projects/11/checklist".to_owned()),
        "{:?}",
        screen.links()
    );
    let main = text(screen.main());
    assert!(
        !main.contains("Its security checklist is open to you."),
        "{main}"
    );
    assert!(main.contains("Checkout"), "{main}");
    // The plugins' route is governance's: a champion is not shown a section that could only refuse.
    assert!(
        !main.contains("Scan plugins") && !main.contains("not allowed"),
        "{main}"
    );
}

#[test]
fn a_project_reads_in_french() {
    let main = text(render("/projects/11", Role::Ciso, Lang::Fr, project(false)).main());
    for expected in ["Dans la solution Shop", "Jamais analysé", "Porté par"] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn a_project_out_of_sight_is_not_found() {
    let main = text(render("/projects/12", Role::Ciso, Lang::En, project(false)).main());
    // The same sentence for a project that does not exist and one whose every target is out of sight.
    assert!(
        main.contains(
            "This project does not exist, or you see none of its repositories and images."
        ),
        "{main}"
    );
    assert!(
        !main.contains("log4j-core")
            && !main.contains("Access denied")
            && !main.contains("Try again"),
        "{main}"
    );
}

#[test]
fn a_failed_report_plugin_registry_load_is_said_with_retry_never_as_none_left() {
    let failed = project(false).refuses("/api/v1/report-plugins", 500);
    let screen = render("/projects/11", Role::Ciso, Lang::En, failed);
    let html = screen.main();
    assert!(html.contains(r#"role="alert""#), "{html}");
    let main = text(html);
    assert!(
        main.contains("The approved report plugins could not be read.")
            && main.contains("Try again"),
        "{main}"
    );
    assert!(
        !main.contains("No approved plugin left to switch on."),
        "a failed registry read must not pretend no plugin remains: {main}"
    );
}
