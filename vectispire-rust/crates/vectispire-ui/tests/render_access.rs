//! The access screens' pure components, rendered with no browser (`dioxus-ssr`), in both languages: the
//! sign-in's second step, the second factor's enrolment and removal, the account requests waiting, a
//! team's channel button. Events, requests and routing are the browser build's.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::account_requests::AccountRequestView;
use vectispire_domain::mfa::MfaSetup;
use vectispire_domain::session::SessionView;
use vectispire_domain::team::TeamSummary;
use vectispire_ui::api::AccountOutcome;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    Enrolment, RequestTable, SecondFactorPanel, SecondStep, SecondStepForm, SessionTable,
    TeamTable, described, grouped, second_step_refusal,
};

#[derive(Props, Clone, PartialEq)]
struct Shown {
    lang: Lang,
    case: &'static str,
}

fn requests() -> Vec<AccountRequestView> {
    serde_json::from_value(serde_json::json!([
        {"id": 4, "kind": "create", "accountId": null, "username": "carol", "email": null, "displayName": null,
         "heldRole": null, "requestedRole": "CISO", "passwordReset": true, "requestedById": 1,
         "requestedBy": "root", "requestedAt": "2026-06-01T12:00:00Z"},
        {"id": 5, "kind": "change", "accountId": 9, "username": "dave", "email": null, "displayName": null,
         "heldRole": "AUDITOR", "requestedRole": "SECURITY_CHAMPION", "passwordReset": false, "requestedById": 2,
         "requestedBy": "second", "requestedAt": "2026-06-02T08:00:00Z"}
    ]))
    .expect("requests")
}

fn sessions() -> Vec<SessionView> {
    serde_json::from_value(serde_json::json!([
        {"id": "0123456789abcdef0123456789abcdef", "createdAt": "2026-06-01T12:00:00Z",
         "lastSeenAt": "2026-06-01T12:30:00Z", "expiresAt": "2026-06-02T00:00:00Z",
         "clientAddress": "192.0.2.7", "userAgent": "Firefox on the laptop", "current": true},
        {"id": "fedcba9876543210fedcba9876543210", "createdAt": "2026-06-01T08:00:00Z",
         "lastSeenAt": "2026-06-01T09:15:00Z", "expiresAt": "2026-06-01T20:00:00Z",
         "clientAddress": null, "userAgent": null, "current": false}
    ]))
    .expect("sessions")
}

#[allow(non_snake_case)]
fn Host(props: Shown) -> Element {
    let l = props.lang;
    let setup = MfaSetup {
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        qr_code_uri: "otpauth://totp/Vectispire:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
            .into(),
        issuer: "Vectispire".into(),
    };
    match props.case {
        "second-step" => rsx! {
            SecondStepForm { lang: l, code: String::new(), error: Some("Invalid MFA verification code.".to_owned()),
                busy: false, on_code: move |_| {}, on_submit: move |_| {}, on_back: move |()| {} }
        },
        "off" => rsx! {
            SecondFactorPanel { lang: l, enabled: false, enrolment: Enrolment::Idle, error: None,
                on_start: move |()| {}, on_enable: move |_| {}, on_disable: move |_| {}, on_done: move |()| {} }
        },
        "on" => rsx! {
            SecondFactorPanel { lang: l, enabled: true, enrolment: Enrolment::Idle, error: None,
                on_start: move |()| {}, on_enable: move |_| {}, on_disable: move |_| {}, on_done: move |()| {} }
        },
        "scanning" => rsx! {
            SecondFactorPanel { lang: l, enabled: false, enrolment: Enrolment::Scanning(setup), error: None,
                on_start: move |()| {}, on_enable: move |_| {}, on_disable: move |_| {}, on_done: move |()| {} }
        },
        "codes" => rsx! {
            SecondFactorPanel { lang: l, enabled: true,
                enrolment: Enrolment::Codes(vec!["a1b2-c3d4".into(), "e5f6-g7h8".into()]), error: None,
                on_start: move |()| {}, on_enable: move |_| {}, on_disable: move |_| {}, on_done: move |()| {} }
        },
        "replacing" => rsx! {
            SecondFactorPanel { lang: l, enabled: true, enrolment: Enrolment::Replacing(setup), error: None,
                on_start: move |()| {}, on_enable: move |_| {}, on_disable: move |_| {}, on_done: move |()| {},
                removable: false }
        },
        "replaced" => rsx! {
            SecondFactorPanel { lang: l, enabled: true,
                enrolment: Enrolment::Replaced(vec!["z9y8-x7w6".into()]), error: None,
                on_start: move |()| {}, on_enable: move |_| {}, on_disable: move |_| {}, on_done: move |()| {} }
        },
        "kept" => rsx! {
            SecondFactorPanel { lang: l, enabled: true, enrolment: Enrolment::Idle, error: None,
                on_start: move |()| {}, on_enable: move |_| {}, on_disable: move |_| {}, on_done: move |()| {},
                removable: false }
        },
        "sessions" => rsx! {
            SessionTable { lang: l, rows: sessions(), on_end: move |_| {}, on_end_others: move |()| {} }
        },
        "alone" => rsx! {
            SessionTable { lang: l, rows: sessions().into_iter().filter(|s| s.current).collect::<Vec<_>>(),
                on_end: move |_| {}, on_end_others: move |()| {} }
        },
        "requests" => rsx! {
            RequestTable { lang: l, rows: requests(), own_id: 1, on_action: move |_| {} }
        },
        _ => rsx! {
            TeamTable { lang: l, rows: vec![TeamSummary {
                id: 3, name: "Backend".into(), description: None,
                created_at: vectispire_kernel::instant::Instant::utc(2026, 6, 1, 0, 0, 0).expect("instant"),
                member_count: 2, target_count: 1, notified: true,
            }], on_action: move |_| {} }
        },
    }
}

fn render(lang: Lang, case: &'static str) -> String {
    let mut dom = VirtualDom::new_with_props(Host, Shown { lang, case });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_second_step_asks_for_a_code_and_offers_the_way_back() {
    let en = render(Lang::En, "second-step");
    assert!(en.contains("Two-Factor Authentication"), "{en}");
    assert!(en.contains("autocomplete=\"one-time-code\""), "{en}");
    assert!(en.contains("Back to Login"));
    assert!(en.contains("role=\"alert\""));
    let fr = render(Lang::Fr, "second-step");
    assert!(
        fr.contains("Authentification à deux facteurs") && fr.contains("Retour à la connexion")
    );
    // Which refusal sends the person back to the password, and which lets them type the next code.
    assert_eq!(
        second_step_refusal("Invalid verification code.", 401),
        SecondStep::WrongCode
    );
    assert_eq!(
        second_step_refusal(
            "MFA challenge has expired or is invalid. Please sign in again.",
            401
        ),
        SecondStep::Over
    );
    assert_eq!(
        second_step_refusal("Too many attempts. Try again in 900s.", 429),
        SecondStep::Other
    );
}

#[test]
fn the_second_factor_is_enrolled_and_removed_as_the_account_screen_did() {
    let off = render(Lang::En, "off");
    assert!(
        off.contains("Off") && off.contains("Turn on the second factor"),
        "{off}"
    );
    assert!(!off.contains("Turn off"), "nothing to turn off");
    let on = render(Lang::En, "on");
    // Offered on the card; the code it asks for is asked in its dialog, never in a form left open on the page.
    assert!(on.contains("Turn off the second factor"), "{on}");
    assert!(!on.contains("one-time-code"), "{on}");
    let scanning = render(Lang::En, "scanning");
    assert!(
        scanning.contains("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"),
        "{scanning}"
    );
    assert!(
        scanning.contains("type=\"password\""),
        "the password is asked, masked"
    );
    assert!(scanning.contains("Verify and turn on"));
    // The link is drawn to be scanned, never printed: a reader can neither scan nor type `otpauth://`.
    assert!(
        scanning.contains("class=\"qr-code\"") && !scanning.contains(">otpauth://"),
        "{scanning}"
    );
    let codes = render(Lang::Fr, "codes");
    assert!(
        codes.contains("a1b2-c3d4") && codes.contains("ne seront plus jamais affichés"),
        "{codes}"
    );
    assert_eq!(grouped("ABCDEFGHIJ"), "ABCD EFGH IJ");
}

#[test]
fn a_request_filed_by_the_reader_is_withdrawn_never_approved() {
    let en = render(Lang::En, "requests");
    assert!(en.contains("Creation of carol with the role"), "{en}");
    assert!(en.contains("dave: role"), "{en}");
    // Request 4 is the reader's own (id 1): withdraw only. Request 5 is another's: approve or reject.
    assert_eq!(en.matches("Approve").count(), 1, "{en}");
    assert!(en.contains("Withdraw") && en.contains("Reject"));
    let fr = render(Lang::Fr, "requests");
    assert!(
        fr.contains("Retirer") && fr.contains("Approuver") && fr.contains("Refuser"),
        "{fr}"
    );
    let rows = requests();
    assert!(described(Lang::Fr, &rows[0]).starts_with("Création de carol"));
}

#[test]
fn a_team_row_offers_its_channel() {
    let en = render(Lang::En, "teams");
    assert!(en.contains(">Channel…<"), "{en}");
    assert!(en.contains("own channel"));
    assert!(render(Lang::Fr, "teams").contains(">Canal…<"));
}

/// A 202 is read as the request it is, a 200 or 201 as the account: the screen tells the two apart by
/// shape, as the server answers them.
#[test]
fn an_account_outcome_is_read_by_its_shape() {
    let filed: AccountOutcome =
        serde_json::from_value(serde_json::to_value(&requests()[0]).expect("serialized"))
            .expect("filed");
    assert!(matches!(filed, AccountOutcome::Filed(_)));
    let applied: AccountOutcome = serde_json::from_value(serde_json::json!({
        "id": 1, "username": "alice", "email": null, "displayName": null, "role": "ADMIN", "active": true,
        "mustChangePassword": false, "federated": false, "createdAt": "2026-01-02T03:04:05Z",
        "activeSessions": 0, "mfaEnabled": false, "scimManaged": false
    }))
    .expect("applied");
    assert!(matches!(applied, AccountOutcome::Applied(_)));
}

/// An administrator's factor is not turned off from its own screen: the server refuses it, and the screen
/// says who resets it instead of offering a form that would fail.
#[test]
fn an_administrator_is_not_offered_to_remove_its_second_factor() {
    let en = render(Lang::En, "kept");
    assert!(!en.contains("Turn off the second factor"), "{en}");
    assert!(en.contains("another administrator resets it"), "{en}");
    let fr = render(Lang::Fr, "kept");
    assert!(
        fr.contains("un autre administrateur le réinitialise"),
        "{fr}"
    );
}

/// Replacing one's factor is offered to every account with one — an administrator too, who may not remove it —
/// and asks for the new secret's code, a current code or a backup code, and the password; the new backup codes
/// are shown once, saying the old ones and the other sessions are over. In both languages.
#[test]
fn the_second_factor_is_replaced_on_proof_of_the_current_one() {
    for case in ["on", "kept"] {
        let en = render(Lang::En, case);
        assert!(en.contains("Replace my second factor"), "{case}: {en}");
        assert!(
            render(Lang::Fr, case).contains("Remplacer mon second facteur"),
            "{case}"
        );
    }
    assert!(
        !render(Lang::En, "off").contains("Replace my second factor"),
        "nothing to replace"
    );
    let en = render(Lang::En, "replacing");
    assert!(
        en.contains("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"),
        "{en}"
    );
    assert!(
        en.contains("name=\"new-code\"") && en.contains("name=\"current-code\""),
        "{en}"
    );
    assert!(
        en.contains("Code from the current app, or a backup code"),
        "{en}"
    );
    assert!(
        en.contains("type=\"password\""),
        "the password is asked, masked"
    );
    assert!(
        en.contains("Verify and replace") && en.contains("Cancel"),
        "{en}"
    );
    assert!(!en.contains("Turn off the second factor"));
    let fr = render(Lang::Fr, "replacing");
    assert!(
        fr.contains("Code de l&#39;application actuelle, ou code de secours")
            && fr.contains("Vérifier et remplacer"),
        "{fr}"
    );
    let replaced = render(Lang::En, "replaced");
    assert!(
        replaced.contains("z9y8-x7w6")
            && replaced.contains("the old backup codes no longer work")
            && replaced.contains("never be shown again"),
        "{replaced}"
    );
    assert!(
        render(Lang::Fr, "replaced").contains("Vos autres sessions ont été fermées"),
        "fr"
    );
}

/// ASVS V7.5.2: each live session with when it began and was last used, its end, its address and browser —
/// or that they were not recorded —, this one marked and ended as a sign-out; every other one ended at once,
/// offered only when there is one. In both languages.
#[test]
fn ones_own_sessions_are_listed_with_this_one_marked() {
    let en = render(Lang::En, "sessions");
    for shown in [
        "2026-06-01 12:00",
        "2026-06-01 12:30",
        "2026-06-02 00:00",
        "192.0.2.7",
        "Firefox on the laptop",
        "Not recorded",
        "This session",
        "Sign out",
        "End every other session",
    ] {
        assert!(en.contains(shown), "{shown}: {en}");
    }
    assert_eq!(en.matches("This session").count(), 1, "one current session");
    assert!(
        en.contains(r#"aria-label="End — 2026-06-01 08:00""#),
        "{en}"
    );
    let fr = render(Lang::Fr, "sessions");
    for shown in [
        "Ouverte le",
        "Dernière activité",
        "Cette session",
        "Se déconnecter",
        "Terminer toutes les autres sessions",
        "Non enregistré",
    ] {
        assert!(fr.contains(shown), "{shown}: {fr}");
    }
    let alone = render(Lang::En, "alone");
    assert!(alone.contains("No other session is open."), "{alone}");
    assert!(!alone.contains("End every other session"), "{alone}");
}
