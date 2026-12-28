//! Settings: the catalogue as the server builds it for the reader, each credential said configured or not —
//! never its value —, the tracker token's health; what an administrator may change and a reader may not.

use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_domain::settings::{Catalogue, Snapshot};
use vectispire_ui::i18n::Lang;

fn settings(reader: Role) -> Server {
    let mut snapshot = Snapshot::default();
    snapshot.stored.insert(
        "notification_webhook_url".into(),
        "https://hooks.example/vectispire".into(),
    );
    let catalogue = Catalogue::for_reader(&snapshot, reader);
    Server::new()
        .ok("/api/v1/settings", serde_json::to_value(catalogue).expect("catalogue"))
        .ok("/api/v1/settings/ticket-token", json!({
            "configured": true, "expiresAt": "2027-01-10T00:00:00Z", "expirySource": "reported",
            "refusedStatus": null, "refusedSince": null, "checkedAt": "2026-12-01T06:00:00Z", "state": "active",
            "integration": "jira"}))
        .ok("/api/v1/settings/webhook-secret", json!({"configured": true}))
        .ok("/api/v1/settings/ai-openai-key", json!({"configured": false}))
        .ok("/api/v1/settings/ticket-webhook-secret", json!({"configured": false}))
}

/// The buttons that act — the contents' own buttons only choose what is shown.
fn actions(screen: &crate::stand::Screen) -> Vec<String> {
    screen
        .buttons()
        .into_iter()
        .filter(|b| b.starts_with("Save") || b.starts_with("Test"))
        .collect()
}

#[test]
fn an_administrator_reads_and_changes_every_setting_and_credential() {
    // One section at a time, named in the address: the first one when none is.
    let screen = render("/settings", Role::Admin, Lang::En, settings(Role::Admin));
    let main = text(screen.main());
    for expected in [
        "Settings What Vectispire looks at, what it keeps, and what it announces.",
        // The contents, each section with how many settings it holds.
        "Access 1 VEX Triage & Approval",
        // A setting with the first sentence of its explanation, the rest behind "Details", and where its value
        // comes from.
        "What a non-administrator sees",
        "Details",
        "default",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    assert!(!main.contains("Critical: days to remediate"), "{main}");
    let main = text(
        render(
            "/settings?section=remediation",
            Role::Admin,
            Lang::En,
            settings(Role::Admin),
        )
        .main(),
    );
    assert!(main.contains("Critical: days to remediate"), "{main}");
    assert!(!main.contains("What a non-administrator sees"), "{main}");

    let screen = render(
        "/settings?section=notifications",
        Role::Admin,
        Lang::En,
        settings(Role::Admin),
    );
    // The stored value is in its field, for the administrator to change.
    assert!(
        screen
            .main()
            .contains(r#"value="https://hooks.example/vectispire""#),
        "{}",
        screen.main()
    );
    // The model's test is the model's section's, not every section's.
    assert_eq!(actions(&screen), ["Save"]);
    let screen = render(
        "/settings?section=model_review",
        Role::Admin,
        Lang::En,
        settings(Role::Admin),
    );
    assert_eq!(actions(&screen), ["Save", "Test the model endpoint"]);

    let screen = render(
        "/settings?section=credentials",
        Role::Admin,
        Lang::En,
        settings(Role::Admin),
    );
    let main = text(screen.main());
    for expected in [
        // A credential is said configured or not, never shown; the tracker token's expiry with it.
        "Tracker access token — configured Expires on 2027-01-10",
        "Webhook signing secret — configured",
        "OpenAI API key — none",
        "Inbound webhook secret — none",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    assert_eq!(
        actions(&screen),
        [
            "Save — Tracker access token",
            "Save — Webhook signing secret",
            "Save — OpenAI API key",
            "Save — Inbound webhook secret",
        ]
    );
}

#[test]
fn a_reader_sees_the_settings_withheld_values_aside_and_changes_nothing() {
    let screen = render(
        "/settings?section=notifications",
        Role::Auditor,
        Lang::En,
        settings(Role::Auditor),
    );
    // Nothing to save, no credential to type: the server would refuse every one of them.
    assert!(actions(&screen).is_empty(), "{:?}", screen.buttons());
    assert!(
        !screen.main().contains(r#"type="password""#),
        "{}",
        screen.main()
    );
    let main = text(screen.main());
    assert!(
        main.contains("Webhook URL") && main.contains("Withheld: only an administrator reads it."),
        "{main}"
    );
    assert!(!main.contains("hooks.example"), "{main}");
    // Read only, a value is said rather than offered greyed out.
    assert!(main.contains("Read only"), "{main}");
    let screen = render(
        "/settings?section=credentials",
        Role::Auditor,
        Lang::En,
        settings(Role::Auditor),
    );
    assert!(actions(&screen).is_empty(), "{:?}", screen.buttons());
    assert!(!screen.main().contains(r#"type="password""#));
    assert!(text(screen.main()).contains("Tracker access token — configured"));
}

/// A CISO reads the visibility rule, which only a platform governor changes: in words, never its wire value.
#[test]
fn the_visibility_rule_reads_in_words_to_whoever_may_not_change_it() {
    let screen = render(
        "/settings?section=access",
        Role::Ciso,
        Lang::En,
        settings(Role::Ciso),
    );
    assert!(actions(&screen).is_empty(), "{:?}", screen.buttons());
    let main = text(screen.main());
    assert!(main.contains("Every target, to every account"), "{main}");
    assert!(!screen.main().contains(">everyone<"), "{}", screen.main());
    let screen = render(
        "/settings?section=access",
        Role::Ciso,
        Lang::Fr,
        settings(Role::Ciso),
    );
    assert!(
        text(screen.main()).contains("Toutes les cibles, pour tous les comptes"),
        "{}",
        screen.main()
    );
}

#[test]
fn the_settings_read_in_french() {
    let main = text(
        render(
            "/settings?section=credentials",
            Role::Admin,
            Lang::Fr,
            settings(Role::Admin),
        )
        .main(),
    );
    for expected in ["Paramètres", "Identifiants", "configuré", "aucun"] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn an_unreadable_credential_is_a_failure_never_none() {
    // "none" would invite an administrator to type over a secret that is there.
    let failing = settings(Role::Admin).refuses("/api/v1/settings/ai-openai-key", 403);
    let screen = render(
        "/settings?section=credentials",
        Role::Admin,
        Lang::En,
        failing,
    );
    let main = text(screen.main());
    assert!(main.contains("Access denied."), "{main}");
    assert!(
        !main.contains("OpenAI API key — none")
            && !main.contains("Webhook signing secret — configured"),
        "{main}"
    );
    assert!(
        !screen.buttons().iter().any(|b| b.starts_with("Save — ")),
        "{:?}",
        screen.buttons()
    );
}
