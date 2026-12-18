//! The audit log: the chain's verification first, the filters with the operations the log holds, each entry's
//! moment, operation in words, author, description and address; the audit reader confined to it; refusals.

use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn verification(intact: bool) -> serde_json::Value {
    json!({"intact": intact, "broken": if intact { None } else { Some("entry 1b2c… does not follow its predecessor") },
           "total": 1532, "verified": 1530, "unverifiable": 0, "erased": 2, "mirrored": true,
           "missingFromMirror": 0, "missingFromTable": 0, "checkedAt": "2026-12-01T10:00:00Z"})
}

fn log() -> Server {
    Server::new()
        .ok("/api/v1/audit-log/verify", verification(true))
        .ok("/api/v1/audit-log/operation-types", json!(["ISSUE_TRIAGED", "LOGIN_SUCCESS", "SETTING_UPDATED"]))
        .ok(
            "/api/v1/audit-log",
            json!({"items": [
                {"id": "0f6c2b4e-3c1d-4e5f-8a9b-0c1d2e3f4a5b", "timestamp": "2026-12-01T09:31:12Z",
                 "operationType": "ISSUE_TRIAGED", "resourceId": "issue:41",
                 "description": "CVE-2021-44228 on payments-api: under_review → affected", "userId": "carol",
                 "ipAddress": "192.0.2.7", "userAgent": "Firefox", "previousHash": "aa", "entryHash": "bb"},
                {"id": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "timestamp": "2026-12-01T08:00:03Z",
                 "operationType": "LOGIN_SUCCESS", "resourceId": "user:3", "description": "Signed in",
                 "userId": "ada", "ipAddress": null, "userAgent": null, "previousHash": null, "entryHash": "aa"}
            ], "total": 1532, "limit": 50, "offset": 0}),
        )
}

#[test]
fn the_log_says_its_chain_then_each_entry() {
    let screen = render("/audit-log", Role::Ciso, Lang::En, log());
    assert!(
        screen.asked("GET /api/v1/audit-log?limit=50&offset=0"),
        "{:?}",
        screen.requests
    );
    let main = text(screen.main());
    for expected in [
        "Chain intact — 1530 entries verified.",
        // The operations the log holds, in words, to filter on.
        "All operations Issue triaged Setting changed Sign-in succeeded",
        "Timestamp Operation User Description IP address",
        "2026-12-01 09:31:12 Issue triaged carol CVE-2021-44228 on payments-api: under_review → affected 192.0.2.7",
        "2026-12-01 08:00:03 Sign-in succeeded ada Signed in",
        "1–2 of 1532",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    // The operation's code stays a hover away from its words.
    assert!(
        screen.main().contains(r#"title="ISSUE_TRIAGED""#),
        "{}",
        screen.main()
    );
    // The period's audit dossier is offered beside the log to whoever may read it; the timestamp header turns the
    // trail to the oldest first.
    assert_eq!(
        screen.buttons(),
        [
            "Download the dossier",
            "Filter",
            // A log longer than a page is turned above its rows and under them.
            "Previous",
            "Next",
            "Timestamp",
            "Previous",
            "Next"
        ]
    );
}

#[test]
fn the_audit_reader_lands_on_the_log_in_its_language() {
    // Confined to the trail: the dashboard's address shows the log, never a screen of the estate.
    let screen = render("/", Role::AuditReader, Lang::Fr, log());
    assert!(
        !screen.asked("GET /api/v1/dashboard"),
        "{:?}",
        screen.requests
    );
    let main = text(screen.main());
    for expected in [
        "Journal d'audit à altération détectable",
        "Chaîne intègre — 1530 entrées vérifiées.",
        "Toutes les opérations",
        "Horodatage Opération Utilisateur Description Adresse IP",
        // The operations to filter on, in French, as the rows say them.
        "Toutes les opérations Connexion réussie Constat trié Paramètre modifié",
        "2026-12-01 09:31:12 Constat trié carol",
        "Connexion réussie ada",
        "1–2 sur 1532",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn a_broken_chain_is_an_alert_naming_where() {
    let broken = log().ok("/api/v1/audit-log/verify", verification(false));
    let screen = render("/audit-log", Role::Ciso, Lang::En, broken);
    let html = screen.main();
    assert!(html.contains(r#"role="alert""#), "{html}");
    let main = text(html);
    assert!(
        main.contains("entry 1b2c… does not follow its predecessor"),
        "{main}"
    );
    assert!(!main.contains("Chain intact"), "{main}");
}

#[test]
fn an_empty_log_and_a_refused_one() {
    let empty = log().ok(
        "/api/v1/audit-log",
        json!({"items": [], "total": 0, "limit": 50, "offset": 0}),
    );
    let main = text(render("/audit-log", Role::Ciso, Lang::En, empty).main());
    assert!(
        main.contains("No entry.") && !main.contains("Previous"),
        "{main}"
    );
    let refused = log()
        .refuses("/api/v1/audit-log", 403)
        .refuses("/api/v1/audit-log/verify", 403);
    let main = text(render("/audit-log", Role::User, Lang::En, refused).main());
    assert!(main.contains("Access denied."), "{main}");
    assert!(
        !main.contains("Chain intact") && !main.contains("Signed in"),
        "{main}"
    );
}
