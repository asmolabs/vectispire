//! The repositories and the images: each target's address, branch, schedule, credential, tier, project, last scan
//! and open issues; the actions an administrator is offered and a reader is not; a repository's API surface.

use crate::fixtures;
use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn estate() -> Server {
    Server::new()
        .ok("/api/v1/repositories", fixtures::repositories())
        .ok(
            "/api/v1/repositories/credentials",
            fixtures::credential_choices(),
        )
        .ok("/api/v1/containers", fixtures::containers())
        .ok("/api/v1/projects", fixtures::projects())
        .ok("/api/v1/repositories/duplicates", json!([]))
}

#[test]
fn the_repositories_say_each_target_and_offer_an_administrator_every_action() {
    let screen = render("/repositories", Role::Admin, Lang::En, estate());
    let main = text(screen.main());
    for expected in [
        "Name Branch Business Criticality Tier Cron expression Clone credential Status Open Actions",
        // Its name, short address, project, branch, tier, schedule, credential by name, last scan and backlog,
        // then its menu: the tools, and an administrator's gestures.
        "payments-api example/payments-api Project: Checkout main Tier 1 · Mission Critical every day \
         HTTPS token: forge Completed 2026-12-01 09:30 23 outstanding",
        "API surface OWASP report Imports CI/CD SBOM Export Badge ▶ Scan ✎ Edit ⇄ File into a project ✕ Delete",
        "team/ledger team/ledger develop Tier 3 · Internal manual only SSH key: deploy nothing outstanding",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    assert!(!main.contains("Not found."), "{main}");
    // The last scan leads to it; the figure to the target's backlog.
    assert_eq!(
        screen.links(),
        [
            "/scans/812",
            "/issues?repository_id=7",
            "/issues?repository_id=8"
        ]
    );
    let buttons = screen.buttons();
    for name in ["payments-api", "team/ledger"] {
        for action in [
            "API surface of",
            "OWASP of",
            "Export the issues of",
            "Latest SBOM of",
            "Imports of",
            "CI/CD integration of",
            "Security badge of",
            "Run a scan of",
            "Edit",
            "File",
            "Delete",
        ] {
            assert!(
                buttons
                    .iter()
                    .any(|b| b.starts_with(action) && b.contains(name)),
                "{action} {name}: {buttons:?}"
            );
        }
    }
    assert_eq!(&buttons[..2], ["Scan every repository", "Add Repository"]);
}

#[test]
fn a_reader_sees_the_repositories_and_changes_none() {
    let screen = render("/repositories", Role::SecurityChampion, Lang::En, estate());
    let buttons = screen.buttons();
    for refused in [
        "Scan every repository",
        "Add Repository",
        "Run a scan of",
        "Edit",
        "File",
        "Delete",
    ] {
        assert!(
            !buttons.iter().any(|b| b.starts_with(refused)),
            "{refused}: {buttons:?}"
        );
    }
    // The reading actions stay.
    assert!(
        buttons.iter().any(|b| b == "Latest SBOM of payments-api"),
        "{buttons:?}"
    );
    let main = text(screen.main());
    // Not handed the credentials' names, it reads their kind — never an identifier.
    assert!(
        main.contains("HTTPS token Completed") && main.contains("SSH key nothing outstanding"),
        "{main}"
    );
    assert!(
        !main.contains("22222222-") && !main.contains("11111111-"),
        "{main}"
    );
    // The tools are a reader's; no gesture of an administrator's is.
    assert!(
        main.contains("API surface OWASP report Imports CI/CD SBOM Export Badge"),
        "{main}"
    );
    assert!(
        !main.contains("Delete") && !main.contains("File into a project"),
        "{main}"
    );
}

#[test]
fn the_images_say_each_target_and_its_failed_scan() {
    let screen = render("/containers", Role::Admin, Lang::En, estate());
    let main = text(screen.main());
    assert!(
        main.contains(
            // The registry in its own column, not repeated in the name; the reader's tools in the row's menu.
            "web:1.4 registry.example Tier 2 · Operational every hour — Failed 4 outstanding"
        ),
        "{main}"
    );
    // The failure's reason a hover away on the tag that leads to the scan.
    let html = screen.main();
    assert!(
        html.contains(
            r#"<a href="/scans/813"><span class="tag scan-failed" title="image pull refused">"#
        ),
        "{html}"
    );
    let buttons = screen.buttons();
    assert_eq!(buttons[0], "Add Container Image");
    for action in ["Run a scan of", "Edit", "File", "Delete"] {
        assert!(
            buttons
                .iter()
                .any(|b| b.starts_with(action) && b.contains("registry.example/web:1.4")),
            "{action}: {buttons:?}"
        );
    }
    let reader = render("/containers", Role::Auditor, Lang::Fr, estate());
    // The headers that sort the images, then the three reads every row offers — and nothing that changes a target.
    assert_eq!(
        reader.buttons(),
        [
            "Nom",
            "Registre",
            "Palier de criticité métier",
            "Agent requis",
            "Statut",
            "registry.example/web:1.4 peut-il être livré ?",
            "Dernier SBOM de registry.example/web:1.4",
            "Exporter les constats de registry.example/web:1.4",
        ]
    );
    let main = text(reader.main());
    assert!(
        main.contains("Palier 2 · Opérationnel chaque heure") && main.contains("Échoué 4 en cours"),
        "{main}"
    );
}

#[test]
fn the_images_offer_their_columns_to_sort_and_keep_the_server_order_until_asked() {
    let screen = render("/containers", Role::Admin, Lang::En, estate());
    let html = screen.main();
    // A sortable header is a button inside the `th`, which says to a screen reader that nothing is sorted yet.
    assert!(
        html.contains(
            r#"<th aria-sort="none"><button type="button" class="sort">Registry<span class="sort-mark" aria-hidden="true"></span></button></th>"#
        ),
        "{html}"
    );
    // A column whose cell is not one value to order by stays a plain header.
    assert!(html.contains("<th>Cron expression</th>"), "{html}");
    // One image fits on the smallest page: no pager under it.
    assert!(!html.contains(r#"class="pager""#), "{html}");
}

#[test]
fn no_target_yet_and_a_refused_list() {
    let none = estate()
        .ok("/api/v1/repositories", json!([]))
        .ok("/api/v1/containers", json!([]));
    let screen = render("/repositories", Role::Admin, Lang::En, none.clone());
    let main = text(screen.main());
    assert!(
        main.contains("No monitored repository.") && main.contains("No repository is filed twice."),
        "{main}"
    );
    // Nothing to scan: the first repository is still to add.
    assert_eq!(screen.buttons(), ["Add Repository"]);
    let main = text(render("/containers", Role::Admin, Lang::En, none).main());
    assert!(main.contains("No monitored image."), "{main}");
    let refused = estate().refuses("/api/v1/repositories", 403);
    let main = text(render("/repositories", Role::Admin, Lang::En, refused).main());
    assert!(
        main.contains("Access denied.") && !main.contains("payments-api"),
        "{main}"
    );
}
