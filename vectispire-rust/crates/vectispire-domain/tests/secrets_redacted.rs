//! Every type that carries a secret, formatted with `{:?}` while holding a known one: the secret never shows.
//! The wire types are also read from and written back to JSON, so the same test proves the secret is still a
//! plain string on the wire — the agent protocol and the CI/CD API keep their shape.
//!
//! A new type holding a password, a token, a key or a code belongs here: its field is a `Secret`, and this list
//! is where a forgotten one is found.

#![expect(clippy::expect_used)]

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::fmt::Debug;
use vectispire_kernel::secret::{Secret, assert_redacted};

const SECRET: &str = "hunter2-correct-horse-battery";

/// Asserts that `{:?}` of `value` prints `<redacted>` and never contains `secret`.
fn assert_marked_redacted(value: &impl Debug, secret: &str) {
    assert_redacted(value, secret);
    let printed = format!("{value:?}");
    assert!(
        printed.contains("<redacted>"),
        "expected `<redacted>` marker in Debug output of {}: {printed}",
        std::any::type_name_of_val(value)
    );
}

/// Read from `body`, never printed, marked `<redacted>`, and written back with the secret in the clear where the body had it.
fn hidden_and_on_the_wire<T: DeserializeOwned + Serialize + Debug>(body: Value) {
    let read: T = serde_json::from_value(body.clone()).expect("the body reads");
    assert_marked_redacted(&read, SECRET);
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
        account_admin, agent_admin, api, api_key_admin, credentials, forges, mfa, scorecard,
        settings, siem, task, team,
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
    hidden_and_on_the_wire::<task::HttpsCredential>(
        json!({"host": "git.example", "username": "oauth2", "token": SECRET}),
    );
    hidden_and_on_the_wire::<task::RepositoryTarget>(json!({
        "url": "https://git.example/a.git", "branch": "main", "subPath": "",
        "privateKey": SECRET,
        "https": {"host": "git.example", "username": "oauth2", "token": SECRET}
    }));
    // Write-only webhook URLs and public badge tokens/URLs are bearer capabilities.
    hidden_and_on_the_wire::<team::WebhookRequest>(
        json!({"url": format!("https://hooks.example/services/{SECRET}")}),
    );
    assert!(
        !format!("{:?}", team::WebhookRequest { url: None }).contains("<redacted>"),
        "an absent webhook URL stays None"
    );
    hidden_and_on_the_wire::<scorecard::BadgeState>(json!({
        "published": true,
        "token": SECRET,
        "url": format!("/api/v1/scorecards/badges/{SECRET}.svg")
    }));
}

#[test]
fn the_values_read_from_a_request_never_print_their_secret() {
    use vectispire_domain::account::{CurrentPassword, NewPassword};
    use vectispire_domain::brand::Brand;
    use vectispire_domain::credentials::{GitTokenRequest, NewGitToken, NewSshKey, SshKeyRequest};
    use vectispire_domain::forges::{ForgeEdition, ForgeKind, ForgeToken, StoredConnection};
    use vectispire_domain::mfa::{
        Enrolment, MfaEnableRequest, MfaReplaceRequest, MfaVerifyRequest, Presented, Replacement,
    };
    use vectispire_domain::password_policy::PasswordContext;
    use vectispire_domain::siem::{
        Collector, SiemConfigRequest, SiemConfigRequestExt, SiemProtocol, StoredConfig,
    };
    use vectispire_domain::tickets::{self, WebhookSecret};
    use vectispire_kernel::instant::Instant;

    let brand = Brand::default();
    let now = Instant::utc(2026, 12, 10, 0, 0, 0).expect("instant");
    let password =
        NewPassword::parse(SECRET, &PasswordContext::new(&brand, "ada")).expect("strong");
    assert_marked_redacted(&password, SECRET);
    assert_marked_redacted(&CurrentPassword::parse(SECRET).expect("typed"), SECRET);
    assert_marked_redacted(&ForgeToken::parse(Some(SECRET)).expect("a token"), SECRET);
    assert_marked_redacted(
        &Presented::try_from(MfaVerifyRequest {
            mfa_token: Some(SECRET.into()),
            code: Some(SECRET.into()),
        })
        .expect("complete"),
        SECRET,
    );
    assert_marked_redacted(
        &Enrolment::try_from(MfaEnableRequest {
            password: Some(SECRET.into()),
            secret: Some(SECRET.into()),
            code: Some(SECRET.into()),
        })
        .expect("complete"),
        SECRET,
    );
    assert_marked_redacted(
        &Replacement::try_from(MfaReplaceRequest {
            password: Some(SECRET.into()),
            secret: Some(SECRET.into()),
            code: Some(SECRET.into()),
            current_code: Some(SECRET.into()),
        })
        .expect("complete"),
        SECRET,
    );
    assert_marked_redacted(&WebhookSecret::Present(Secret::new(SECRET)), SECRET);
    assert_marked_redacted(
        &tickets::Presented {
            gitlab_token: Some(SECRET.into()),
            github_signature: None,
            shared_token: Some(SECRET.into()),
        },
        SECRET,
    );

    let pem =
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRET}\n-----END OPENSSH PRIVATE KEY-----");
    let ssh_key = NewSshKey::try_from(&SshKeyRequest {
        name: Some("deploy".to_owned()),
        private_key: Some(Secret::new(&pem)),
        public_key: None,
    })
    .expect("ssh key");
    assert_marked_redacted(&ssh_key, SECRET);

    let git_token = NewGitToken::try_from(&GitTokenRequest {
        name: Some("forge".to_owned()),
        host: Some("git.example.org".to_owned()),
        username: Some("oauth2".to_owned()),
        token: Some(Secret::new(SECRET)),
    })
    .expect("git token");
    assert_marked_redacted(&git_token, SECRET);

    let checked_siem = SiemConfigRequest {
        enabled: true,
        protocol: Some("WEBHOOK".to_owned()),
        endpoint: Some("https://siem.example.org/cef".to_owned()),
        auth_header: Some(Secret::new(format!("Bearer {SECRET}"))),
        min_severity: Some("HIGH".to_owned()),
        tls_ca_pem: None,
    }
    .check(SiemProtocol::Webhook, now)
    .expect("checked siem");
    assert_marked_redacted(&checked_siem, SECRET);

    let stored_siem = StoredConfig::next(None, &checked_siem, Some(format!("v2:{SECRET}")), now);
    assert_marked_redacted(&stored_siem, SECRET);

    let collector = Collector::of(&stored_siem, now)
        .expect("valid collector")
        .expect("active collector");
    assert_marked_redacted(&collector, SECRET);

    let connection = StoredConnection {
        id: serde_json::from_str("\"00000000-0000-0000-0000-000000000000\"").expect("uuid"),
        name: "corp".to_owned(),
        kind: ForgeKind::Gitlab,
        edition: ForgeEdition::GitlabSelfManaged,
        base_url: "https://gitlab.example.org".to_owned(),
        owner: None,
        internal_network: false,
        ca_pem: None,
        sealed_token: format!("v2:{SECRET}"),
        credential_kind: "personal_access".to_owned(),
        scopes: Some("read_api".to_owned()),
        can_write: Some(false),
        token_expires_at: None,
        forge_version: None,
        probed_at: now,
        created_at: now,
        created_by: "ada".to_owned(),
        updated_at: now,
        updated_by: "ada".to_owned(),
    };
    assert_marked_redacted(&connection, SECRET);
    assert_marked_redacted(&Secret::new(SECRET), SECRET);
}
