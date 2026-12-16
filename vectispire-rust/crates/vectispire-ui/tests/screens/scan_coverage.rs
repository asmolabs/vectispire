//! Scan coverage: the estate's counts, each target's scanners with their last outcome, the forges' repositories
//! no target files — the last for a reader of the whole estate only —; the export; refusals.

use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn report() -> serde_json::Value {
    json!({
        "generatedAt": "2026-12-01T12:00:00Z", "staleAfterDays": 30,
        "counts": {"targets": 3, "covered": 1, "neverScanned": 1, "scannerNeverRun": 1, "failing": 1, "stale": 0},
        "total": 3, "limit": 50, "offset": 0,
        "items": [
            {"kind": "repository", "id": 7, "name": "payments-api", "location": "https://github.com/example/payments-api.git",
             "lastScanAt": "2026-12-01T09:30:00Z", "flags": ["scanner_never_run", "failing"],
             "scanners": [
                {"scanner": "syft", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-12-01T09:30:00Z", "lastFailureAt": null},
                {"scanner": "grype", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-12-01T09:30:00Z", "lastFailureAt": null},
                {"scanner": "gitleaks", "state": "failing", "lastOutcome": "failed", "lastSuccessAt": null, "lastFailureAt": "2026-12-01T09:30:00Z"},
                {"scanner": "semgrep", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-12-01T09:30:00Z", "lastFailureAt": null},
                {"scanner": "checkov", "state": "never_run", "lastOutcome": null, "lastSuccessAt": null, "lastFailureAt": null}
             ]},
            {"kind": "container", "id": 3, "name": "registry.example/web:1.4", "location": "registry.example/web:1.4",
             "lastScanAt": "2026-12-01T10:00:00Z", "flags": [],
             "scanners": [
                {"scanner": "syft", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-12-01T10:00:00Z", "lastFailureAt": null},
                {"scanner": "grype", "state": "current", "lastOutcome": "succeeded", "lastSuccessAt": "2026-12-01T10:00:00Z", "lastFailureAt": null}
             ]},
            {"kind": "repository", "id": 8, "name": "team/ledger", "location": "git@example.com:team/ledger.git",
             "lastScanAt": null, "flags": ["never_scanned"],
             "scanners": [
                {"scanner": "syft", "state": "never_run", "lastOutcome": null, "lastSuccessAt": null, "lastFailureAt": null},
                {"scanner": "grype", "state": "never_run", "lastOutcome": null, "lastSuccessAt": null, "lastFailureAt": null},
                {"scanner": "gitleaks", "state": "never_run", "lastOutcome": null, "lastSuccessAt": null, "lastFailureAt": null},
                {"scanner": "semgrep", "state": "never_run", "lastOutcome": null, "lastSuccessAt": null, "lastFailureAt": null},
                {"scanner": "checkov", "state": "never_run", "lastOutcome": null, "lastSuccessAt": null, "lastFailureAt": null}
             ]}
        ]
    })
}

fn inventory() -> serde_json::Value {
    json!({
        "generatedAt": "2026-12-01T12:00:00Z", "staleAfterDays": 30,
        "forges": [
            {"connectionId": "00000000-0000-0000-0000-000000000001", "name": "corp", "kind": "gitlab",
             "baseUrl": "https://gitlab.example", "status": "complete", "reason": null, "discoveryId": 4,
             "listedAt": "2026-12-01T11:00:00Z", "listingStale": false, "listingInProgress": false, "listed": 12,
             "missing": [{"fullPath": "acme/legacy-billing", "webUrl": "https://gitlab.example/acme/legacy-billing",
                          "defaultBranch": "main", "archived": false, "fork": false,
                          "lastActivityAt": "2026-11-28T08:00:00Z"}]}
        ]
    })
}

fn coverage() -> Server {
    Server::new()
        .ok("/api/v1/scan-coverage", report())
        .ok("/api/v1/scan-coverage/forges", inventory())
}

#[test]
fn coverage_says_each_scanner_s_last_outcome_per_target() {
    let screen = render("/scan-coverage", Role::Ciso, Lang::En, coverage());
    assert!(
        screen.asked("GET /api/v1/scan-coverage?staleAfterDays=30&limit=100&offset=0"),
        "{:?}",
        screen.requests
    );
    let main = text(screen.main());
    for expected in [
        "targets 3 covered 1 never scanned 1 with a scanner never run 1 failing 1 stale 0",
        "Target Last scan Flags Syft Grype Gitleaks Semgrep Checkov",
        // A failure is said as a failure, a scanner that never ran as such.
        // A cell is its state and its day; the sentences follow for a screen reader.
        "payments-api Repository · https://github.com/example/payments-api.git 2026-12-01 09:30 a scanner never ran failing \
         current 2026-12-01 last success 2026-12-01 current 2026-12-01 last success 2026-12-01 \
         failing ⚠ — no success · latest attempt failed 2026-12-01 current 2026-12-01 last success 2026-12-01 \
         never ran — no success",
        // An image is examined by the cataloguer and the matcher alone.
        "registry.example/web:1.4 Image · registry.example/web:1.4 2026-12-01 10:00 covered current 2026-12-01 \
         last success 2026-12-01 current 2026-12-01 last success 2026-12-01 — not applicable — not applicable — not applicable",
        "team/ledger Repository · git@example.com:team/ledger.git never never scanned never ran — no success",
        "Targets 1–3 of 3",
        // The forges' repositories no target files.
        "corp complete https://gitlab.example · listed 2026-12-01 11:00 · 12 repositories listed",
        "1 repositories filed by no target: acme/legacy-billing",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    assert_eq!(
        screen.buttons(),
        [
            "Export the coverage (CSV)",
            "Export the inventory (CSV)",
            "Apply",
            "Previous page",
            "Next page"
        ]
    );
}

#[test]
fn the_forges_inventory_is_for_a_reader_of_the_whole_estate() {
    let screen = render(
        "/scan-coverage",
        Role::SecurityChampion,
        Lang::En,
        coverage(),
    );
    assert!(
        !screen.requests.iter().any(|r| r.contains("/forges")),
        "{:?}",
        screen.requests
    );
    let main = text(screen.main());
    assert!(
        main.contains("payments-api") && !main.contains("acme/legacy-billing"),
        "{main}"
    );
    assert!(
        !screen
            .buttons()
            .contains(&"Export the inventory (CSV)".to_owned())
    );
}

#[test]
fn coverage_reads_in_french() {
    let main = text(render("/scan-coverage", Role::Ciso, Lang::Fr, coverage()).main());
    for expected in [
        "Couverture des scans",
        "dernière tentative en échec 2026-12-01",
        "sans objet",
        "Cibles 1 à 3 sur 3",
        "1 dépôts suivis par aucune cible : acme/legacy-billing",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn an_empty_estate_and_a_refusal() {
    let empty = coverage().ok(
        "/api/v1/scan-coverage",
        json!({"generatedAt": "2026-12-01T12:00:00Z", "staleAfterDays": 30,
               "counts": {"targets": 0, "covered": 0, "neverScanned": 0, "scannerNeverRun": 0, "failing": 0, "stale": 0},
               "total": 0, "limit": 100, "offset": 0, "items": []}),
    );
    let main = text(render("/scan-coverage", Role::Ciso, Lang::En, empty).main());
    assert!(main.contains("No target matches these filters."), "{main}");
    let refused = coverage().refuses("/api/v1/scan-coverage", 403);
    let main = text(render("/scan-coverage", Role::Ciso, Lang::En, refused).main());
    assert!(
        main.contains("Access denied.") && !main.contains("payments-api"),
        "{main}"
    );
}

#[test]
fn the_audit_reader_reaches_the_scan_coverage_and_the_forges_inventory() {
    let screen = render("/scan-coverage", Role::AuditReader, Lang::En, coverage());
    assert!(
        screen.asked("GET /api/v1/scan-coverage?staleAfterDays=30&limit=100&offset=0"),
        "{:?}",
        screen.requests
    );
    assert!(
        screen.asked("GET /api/v1/scan-coverage/forges?staleAfterDays=30"),
        "{:?}",
        screen.requests
    );
    let main = text(screen.main());
    for expected in [
        "targets 3 covered 1 never scanned 1 with a scanner never run 1 failing 1 stale 0",
        "payments-api",
        "1 repositories filed by no target: acme/legacy-billing",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}
