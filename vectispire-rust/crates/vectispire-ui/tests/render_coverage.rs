//! The scan coverage screen as it renders (lot I §2): the figures, the table — a failure said as a failure and
//! never as a success, a scanner an image is not examined by said so — and the forges' inventory, an unknown
//! forge drawing no list. The rows are read from the JSON the server writes, by the interface's own types.

#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use serde_json::json;
use vectispire_domain::scan_coverage::{ForgeInventoryReport, TargetCoverage};
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{CoverageTable, ForgeInventoryView};

fn render_with<P: Clone + 'static>(app: fn(P) -> Element, props: P) -> String {
    let mut dom = VirtualDom::new_with_props(app, props);
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn targets() -> Vec<TargetCoverage> {
    serde_json::from_value(json!([
        {"kind": "repository", "id": 1, "name": "api", "location": "https://git.example/api.git",
         "lastScanAt": "2026-05-30T12:00:00Z", "flags": ["scanner_never_run", "failing"],
         "scanners": [
            {"scanner": "syft", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-05-30T12:00:00Z", "lastFailureAt": null},
            {"scanner": "grype", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-05-30T12:00:00Z", "lastFailureAt": null},
            {"scanner": "gitleaks", "state": "failing", "lastOutcome": "failed", "lastSuccessAt": null, "lastFailureAt": "2026-05-30T12:00:00Z"},
            {"scanner": "semgrep", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-05-30T12:00:00Z", "lastFailureAt": null},
            {"scanner": "checkov", "state": "never_run", "lastOutcome": null, "lastSuccessAt": null, "lastFailureAt": null}
         ]},
        {"kind": "container", "id": 2, "name": "shop:1.4", "location": "registry.example/shop:1.4",
         "lastScanAt": "2026-05-31T12:00:00Z", "flags": [],
         "scanners": [
            {"scanner": "syft", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-05-31T12:00:00Z", "lastFailureAt": null},
            {"scanner": "grype", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-05-31T12:00:00Z", "lastFailureAt": null}
         ]}
    ]))
    .expect("targets")
}

#[derive(Props, Clone, PartialEq)]
struct TableProps {
    lang: Lang,
    items: Vec<TargetCoverage>,
}

#[expect(non_snake_case)]
fn Table(props: TableProps) -> Element {
    rsx! { CoverageTable { lang: props.lang, items: props.items } }
}

#[test]
fn a_failed_scanner_reads_as_a_failure_and_an_image_s_missing_scanners_as_not_applicable() {
    let html = render_with(
        Table,
        TableProps {
            lang: Lang::En,
            items: targets(),
        },
    );
    assert!(html.contains("tag coverage-failing"), "{html}");
    assert!(html.contains("latest attempt failed 2026-05-30"), "{html}");
    assert!(html.contains("no success"), "{html}");
    assert!(html.contains("tag coverage-never_run"), "{html}");
    assert!(html.contains("never ran"));
    // The image: three scanners not applicable, and covered.
    assert_eq!(html.matches("not applicable").count(), 3, "{html}");
    assert!(html.contains("tag passed"));
    assert!(html.contains("tag flag-failing"));
    let french = render_with(
        Table,
        TableProps {
            lang: Lang::Fr,
            items: targets(),
        },
    );
    assert!(french.contains("en échec"), "{french}");
    assert!(french.contains("sans objet"));
    let empty = render_with(
        Table,
        TableProps {
            lang: Lang::En,
            items: Vec::new(),
        },
    );
    assert!(empty.contains("No target matches these filters."));
}

#[derive(Props, Clone, PartialEq)]
struct InventoryProps {
    lang: Lang,
    report: ForgeInventoryReport,
}

#[expect(non_snake_case)]
fn Inventory(props: InventoryProps) -> Element {
    rsx! { ForgeInventoryView { lang: props.lang, report: props.report } }
}

#[test]
fn an_unknown_forge_draws_no_list_and_a_complete_one_names_what_is_missing() {
    let report: ForgeInventoryReport = serde_json::from_value(json!({
        "generatedAt": "2026-06-01T12:00:00Z", "staleAfterDays": 30,
        "forges": [
            {"connectionId": "00000000-0000-0000-0000-000000000001", "name": "corp", "kind": "gitlab",
             "baseUrl": "https://gitlab.example", "status": "complete", "reason": null, "discoveryId": 4,
             "listedAt": "2026-06-01T11:00:00Z", "listingStale": false, "listingInProgress": false, "listed": 3,
             "missing": [{"fullPath": "acme/legacy", "webUrl": null, "defaultBranch": "main", "archived": true,
                          "fork": false, "lastActivityAt": null}]},
            {"connectionId": "00000000-0000-0000-0000-000000000002", "name": "down", "kind": "github",
             "baseUrl": "https://github.example", "status": "unknown", "reason": "forge_unavailable: refused",
             "discoveryId": 5, "listedAt": "2026-06-01T11:00:00Z", "listingStale": false,
             "listingInProgress": false, "listed": null, "missing": null}
        ]
    }))
    .expect("report");
    let html = render_with(
        Inventory,
        InventoryProps {
            lang: Lang::En,
            report,
        },
    );
    assert!(html.contains("acme/legacy"), "{html}");
    assert!(html.contains("1 repositories filed by no target"), "{html}");
    assert!(html.contains("tag inventory-unknown"));
    assert!(
        html.contains("nothing is known of what is missing"),
        "{html}"
    );
    assert_eq!(html.matches("<ul").count(), 1, "{html}");
}
