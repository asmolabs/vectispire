//! Every interface type that carries a password, a code or a token, formatted with `{:?}` while holding a known
//! one: the secret never shows. The wire types (`LoginRequest`, `SshKeyRequest`…) are the domain's and are checked
//! by its `tests/secrets_redacted.rs`; this list is the interface's own — the forms, the gestures' payloads, the
//! session. The two private ones (`auth::Pending`, `agents::Shown`) are checked beside them.
//!
//! A new type of the interface holding one belongs here: its field is a `Secret`, never a `String`.

use vectispire_domain::api::UserSummary;
use vectispire_domain::mfa::MfaSetup;
use vectispire_domain::role::Role;
use vectispire_kernel::secret::{Secret, assert_redacted};
use vectispire_ui::pages::{Enrolment, ReplacementForm, SiemDraft};
use vectispire_ui::session::{Bearer, Credential, Session};

const SECRET: &str = "hunter2-correct-horse-battery";

fn secret() -> Secret {
    Secret::new(SECRET)
}

#[test]
fn the_second_factor_forms_never_print_what_was_typed() {
    assert_redacted(
        &ReplacementForm {
            password: secret(),
            code: secret(),
            current_code: secret(),
        },
        SECRET,
    );
    // The enrolment's gesture: the password and the first code.
    assert_redacted(&(secret(), secret()), SECRET);
    let setup = MfaSetup {
        secret: secret(),
        qr_code_uri: secret(),
        issuer: "Vectispire".to_owned(),
    };
    for enrolment in [
        Enrolment::Scanning(setup.clone()),
        Enrolment::Replacing(setup),
        Enrolment::Codes(vec![secret(), secret()]),
        Enrolment::Replaced(vec![secret()]),
    ] {
        assert_redacted(&enrolment, SECRET);
    }
}

#[test]
fn the_session_never_prints_its_token() {
    let session = Session {
        token: secret(),
        user: UserSummary {
            username: "ada".to_owned(),
            display_name: None,
            role: Role::User,
            must_change_password: false,
            mfa_enabled: false,
            second_factor_required: false,
            view: vectispire_contracts::view::ViewMode::Normal,
            language: None,
        },
    };
    assert_redacted(&session, SECRET);
    assert_redacted(&Some(session.clone()), SECRET);
    let bearer = Bearer::of(&Some(session));
    assert_redacted(&bearer, SECRET);
    let token = secret();
    for credential in [
        Credential::Session(&token),
        Credential::Proving(&token),
        Credential::Leaving(&token),
    ] {
        assert_redacted(&credential, SECRET);
        assert!(format!("{credential:?}").contains("<redacted>"));
    }
}

#[test]
fn the_siem_draft_never_prints_its_authorization_header() {
    let draft = SiemDraft {
        enabled: true,
        protocol: "WEBHOOK".to_owned(),
        endpoint: "https://siem.example/cef".to_owned(),
        auth_header: format!("Bearer {SECRET}"),
        min_severity: "HIGH".to_owned(),
        tls_ca_pem: String::new(),
    };
    assert_redacted(&draft, SECRET);
    let printed = format!("{draft:?}");
    assert!(printed.contains("<redacted>"), "{printed}");
}
