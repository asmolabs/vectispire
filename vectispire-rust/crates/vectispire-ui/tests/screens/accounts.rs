//! Users and roles: each account's name, role, state, sign-in and sessions; the actions an administrator is
//! offered on others and on itself; the account requests waiting for a second administrator; refusals.

use crate::stand::{Server, render, text};
use serde_json::json;
use vectispire_domain::role::Role;
use vectispire_ui::i18n::Lang;

fn listing() -> serde_json::Value {
    // The caller (id 1, "ada"), a governor, and a federated account owing a password change, its second factor on.
    json!({
        "accounts": [
            {"id": 1, "username": "ada", "email": "ada@corp.example", "displayName": "Ada", "role": "ADMIN",
             "active": true, "mustChangePassword": false, "federated": false, "createdAt": "2026-01-02T03:04:05Z",
             "activeSessions": 2, "mfaEnabled": true, "scimManaged": false},
            {"id": 2, "username": "root", "email": null, "displayName": null, "role": "SUPERUSER",
             "active": true, "mustChangePassword": false, "federated": false, "createdAt": "2026-01-01T00:00:00Z",
             "activeSessions": 0, "mfaEnabled": true, "scimManaged": false},
            {"id": 3, "username": "bob", "email": "bob@corp.example", "displayName": null, "role": "SECURITY_CHAMPION",
             "active": false, "mustChangePassword": true, "federated": true, "createdAt": "2026-03-04T00:00:00Z",
             "activeSessions": 0, "mfaEnabled": true, "scimManaged": true}
        ],
        "currentAccountId": 1,
        "total": 3
    })
}

fn requests() -> serde_json::Value {
    json!({"total": 1, "requests": [
        {"id": 4, "kind": "create", "accountId": null, "username": "carol", "email": "carol@corp.example",
         "displayName": null, "heldRole": null, "requestedRole": "CISO", "passwordReset": true, "requestedById": 2,
         "requestedBy": "root", "requestedAt": "2026-12-01T12:00:00Z"}
    ]})
}

fn users() -> Server {
    Server::new()
        .ok("/api/v1/users", listing())
        .ok("/api/v1/account-requests", requests())
}

#[test]
fn an_administrator_reads_every_account_and_what_waits() {
    let screen = render("/users", Role::Admin, Lang::En, users());
    let main = text(screen.main());
    for expected in [
        // The changes waiting for a second administrator come first, with their author.
        "Pending account changes (1)",
        "Creation of carol with the role CISO / Security Lead root 2026-12-01 Approve Reject",
        "Username E-mail address Role State Sessions Created Actions",
        "ada (you) Ada ada@corp.example",
        "Active Second factor enrolled 2 2026-01-02",
        // A federated account written by the directory, disabled and owing a password change: each said.
        "bob bob@corp.example Written by the SCIM directory",
        "Disabled Must change its password Signs in through the identity provider Second factor enrolled 0 2026-03-04",
        "Create an account",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
    // Each row's role is the account's own, chosen in its select.
    let html = screen.main();
    for role in ["ADMIN", "SUPERUSER", "SECURITY_CHAMPION"] {
        assert!(
            html.contains(&format!(r#"value="{role}" selected=true"#))
                || html.contains(&format!(r#"selected=true value="{role}""#)),
            "{role}: {html}"
        );
    }
}

#[test]
fn an_administrator_acts_on_others_never_on_itself_nor_on_a_governor() {
    let buttons = render("/users", Role::Admin, Lang::En, users()).buttons();
    assert_eq!(
        buttons,
        [
            // The page's head opens the creation dialog.
            "Create an account",
            // The requests' headers, which sort the queue.
            "Change",
            "Requested by",
            "Requested",
            "Approve",
            "Reject",
            "Change the e-mail address of ada",
            "Visibility of ada",
            "Change the e-mail address of root",
            "Visibility of root",
            "Change the e-mail address of bob",
            "Visibility of bob",
            "Re-enable bob",
            "Reset the password of bob",
            "Lift the password-change requirement of bob",
            "Reset the second factor of bob",
            "Delete bob",
        ]
    );
    // The platform's governor acts on the other governor as on anyone else.
    let governor = render("/users", Role::Superuser, Lang::En, users()).buttons();
    for button in [
        "Disable root",
        "Reset the password of root",
        "Reset the second factor of root",
        "Delete root",
    ] {
        assert!(
            governor.contains(&button.to_owned()),
            "{button}: {governor:?}"
        );
    }
    assert!(
        !governor
            .iter()
            .any(|b| b.ends_with(" ada") && (b.starts_with("Delete") || b.starts_with("Disable")))
    );
}

#[test]
fn the_accounts_read_in_french() {
    let main = text(render("/users", Role::Admin, Lang::Fr, users()).main());
    for expected in [
        "ada (vous)",
        "Second facteur enrôlé",
        "Création de carol avec le rôle Responsable Sécurité / CISO",
        "Désactivé",
        "Doit changer son mot de passe",
    ] {
        assert!(main.contains(expected), "{expected}: {main}");
    }
}

#[test]
fn nothing_waiting_draws_no_panel_and_a_refusal_shows_no_account() {
    let quiet = users().ok(
        "/api/v1/account-requests",
        json!({"total": 0, "requests": []}),
    );
    let screen = render("/users", Role::Admin, Lang::En, quiet);
    let main = text(screen.main());
    assert!(
        !main.contains("Pending account changes") && main.contains("ada (you)"),
        "{main}"
    );
    assert!(!screen.buttons().contains(&"Approve".to_owned()));
    let refused = users()
        .refuses("/api/v1/users", 403)
        .refuses("/api/v1/account-requests", 403);
    let main = text(render("/users", Role::Ciso, Lang::En, refused).main());
    assert!(
        main.contains("Access denied.") && !main.contains("bob@corp.example"),
        "{main}"
    );
}
