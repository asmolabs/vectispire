//! Every type that carries a secret, formatted with `{:?}` while holding a known one: the secret never shows.
//! The wire types are also read from and written back to JSON, so the same test proves the secret is still a
//! plain string on the wire — the agent protocol and the CI/CD API keep their shape.
//!
//! A new type holding a password, a token, a key or a code belongs here: its field is a `Secret`, and this list
//! is where a forgotten one is found.

#![allow(clippy::expect_used)]

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::fmt::Debug;
use vectispire_domain::secret::{Secret, assert_redacted};

const SECRET: &str = "hunter2-correct-horse-battery";

/// Read from `body`, never printed, and written back with the secret in the clear where the body had it.
fn hidden_and_on_the_wire<T: DeserializeOwned + Serialize + Debug>(body: Value) {
    let read: T = serde_json::from_value(body.clone()).expect("the body reads");
    assert_redacted(&read, SECRET);
    let written = serde_json::to_value(&read).expect("the value writes");
    let text = written.to_string();
    assert!(
        text.contains(SECRET),
        "{} lost its secret on the wire: {text}",
        std::any::type_name::<T>()
    );
}

#[test]
fn the_requests_and_answers_that_carry_a_secret_never_print_it() {
    use vectispire_domain::{
        account_admin, agent_admin, api, api_key_admin, credentials, forges, mfa, settings, siem,
        task,
    };

    hidden_and_on_the_wire::<api::LoginRequest>(
        json!({"username": "ada", "password": SECRET, "mfa_code": SECRET}),
    );
    hidden_and_on_the_wire::<api::LoginResponse>(json!({
        "token": SECRET, "expiresAt": null, "user": null, "mfa_required": true, "mfa_token": SECRET
    }));
    hidden_and_on_the_wire::<api::ChangePasswordRequest>(
        json!({"currentPassword": SECRET, "newPassword": SECRET}),
    );
    hidden_and_on_the_wire::<account_admin::CreateAccountRequest>(
        json!({"username": "ada", "password": SECRET}),
    );
    hidden_and_on_the_wire::<account_admin::UpdateAccountRequest>(json!({"password": SECRET}));
    hidden_and_on_the_wire::<mfa::MfaVerifyRequest>(json!({"mfa_token": SECRET, "code": SECRET}));
    hidden_and_on_the_wire::<mfa::MfaEnableRequest>(
        json!({"password": SECRET, "secret": SECRET, "code": SECRET}),
    );
    hidden_and_on_the_wire::<mfa::MfaDisableRequest>(json!({"code": SECRET}));
    hidden_and_on_the_wire::<mfa::MfaReplaceRequest>(
        json!({"password": SECRET, "secret": SECRET, "code": SECRET, "currentCode": SECRET}),
    );
    hidden_and_on_the_wire::<mfa::MfaReplaced>(
        json!({"backupCodes": [SECRET], "sessionsEnded": 1}),
    );
    hidden_and_on_the_wire::<mfa::MfaSetup>(json!({
        "secret": SECRET, "qrCodeUri": format!("otpauth://totp/x?secret={SECRET}"), "issuer": "Vectispire"
    }));
    hidden_and_on_the_wire::<mfa::MfaEnabled>(
        json!({"success": true, "backupCodes": [SECRET], "signInAgain": false}),
    );
    hidden_and_on_the_wire::<forges::ForgeConnectionRequest>(json!({"name": "f", "token": SECRET}));
    hidden_and_on_the_wire::<forges::ForgeTokenReplacement>(json!({"token": SECRET}));
    hidden_and_on_the_wire::<settings::SecretRequest>(json!({"secret": SECRET}));
    hidden_and_on_the_wire::<settings::TokenRequest>(json!({"token": SECRET}));
    hidden_and_on_the_wire::<credentials::SshKeyRequest>(
        json!({"name": "k", "privateKey": SECRET, "publicKey": null}),
    );
    hidden_and_on_the_wire::<credentials::GitTokenRequest>(
        json!({"name": "t", "host": "git.example", "username": null, "token": SECRET}),
    );
    hidden_and_on_the_wire::<siem::SiemConfigRequest>(
        json!({"enabled": true, "protocol": null, "endpoint": null, "authHeader": SECRET, "minSeverity": null, "tlsCaPem": null}),
    );
    hidden_and_on_the_wire::<siem::SiemTestRequest>(
        json!({"protocol": null, "endpoint": null, "authHeader": SECRET, "tlsCaPem": null}),
    );
    hidden_and_on_the_wire::<api_key_admin::IssuedKey>(json!({
        "key": {
            "id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "name": "ci", "prefix": "zsk_abcdefgh",
            "scopes": [], "targetKind": null, "targetId": null, "targetLabel": null, "owner": null,
            "createdAt": "2026-12-10T00:00:00Z", "lastUsedAt": null, "expiresAt": null, "expired": false
        },
        "secret": SECRET
    }));
    hidden_and_on_the_wire::<agent_admin::DeclaredAgent>(
        json!({"id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "name": "a", "secret": SECRET}),
    );
    hidden_and_on_the_wire::<agent_admin::PinnedSigningKey>(json!({
        "id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "signsResults": true, "privateKey": SECRET
    }));
    // The agent protocol's task: the credentials are envelopes on the wire, the opened values in the
    // built-in worker — printed by neither.
    hidden_and_on_the_wire::<task::RepositoryTarget>(json!({
        "url": "https://git.example/a.git", "branch": "main", "subPath": "",
        "privateKey": SECRET,
        "https": {"host": "git.example", "username": "oauth2", "token": SECRET}
    }));
}

#[test]
fn the_values_read_from_a_request_never_print_their_secret() {
    use vectispire_domain::account::{CurrentPassword, NewPassword};
    use vectispire_domain::forges::ForgeToken;
    use vectispire_domain::mfa::{
        Enrolment, MfaEnableRequest, MfaReplaceRequest, MfaVerifyRequest, Presented, Replacement,
    };
    use vectispire_domain::password_policy::PasswordContext;
    use vectispire_domain::report::Brand;
    use vectispire_domain::tickets::{self, WebhookSecret};

    let brand = Brand::default();
    let password =
        NewPassword::parse(SECRET, &PasswordContext::new(&brand, "ada")).expect("strong");
    assert_redacted(&password, SECRET);
    assert_redacted(&CurrentPassword::parse(SECRET).expect("typed"), SECRET);
    assert_redacted(&ForgeToken::parse(Some(SECRET)).expect("a token"), SECRET);
    assert_redacted(
        &Presented::try_from(MfaVerifyRequest {
            mfa_token: Some(SECRET.into()),
            code: Some(SECRET.into()),
        })
        .expect("complete"),
        SECRET,
    );
    assert_redacted(
        &Enrolment::try_from(MfaEnableRequest {
            password: Some(SECRET.into()),
            secret: Some(SECRET.into()),
            code: Some(SECRET.into()),
        })
        .expect("complete"),
        SECRET,
    );
    assert_redacted(
        &Replacement::try_from(MfaReplaceRequest {
            password: Some(SECRET.into()),
            secret: Some(SECRET.into()),
            code: Some(SECRET.into()),
            current_code: Some(SECRET.into()),
        })
        .expect("complete"),
        SECRET,
    );
    assert_redacted(&WebhookSecret::Present(Secret::new(SECRET)), SECRET);
    assert_redacted(
        &tickets::Presented {
            gitlab_token: Some(SECRET.into()),
            github_signature: None,
            shared_token: Some(SECRET.into()),
        },
        SECRET,
    );
}
