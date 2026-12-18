//! Key custody in HashiCorp Vault Transit, against a real Vault (`VECTISPIRE_TEST_VAULT_ADDR`, its root token in
//! `VECTISPIRE_TEST_VAULT_TOKEN`; `scripts/test-vault.sh` starts one in dev mode with Transit enabled). Fails
//! without it: a suite that skips itself reports green having checked nothing.
//!
//! Java's `VaultKmsProviderTest` answered for Vault with a stub; here Vault answers. Each test makes its own
//! Transit key, so the tests share the server and nothing else.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::sync::Arc;
use vectispire_crypto::{Context, Decrypted, EncryptionKey, Keyring, SecretState};
use vectispire_kernel::secret::Secret;
use vectispire_server::kms::{
    Kms, SealError, TokenFile, TokenState, Transit, VaultError, VaultSettings, VaultToken,
};
use vectispire_server::outbound::{Outbound, OutboundSettings, SystemResolver};

fn address() -> String {
    std::env::var("VECTISPIRE_TEST_VAULT_ADDR").expect(
        "VECTISPIRE_TEST_VAULT_ADDR is not set: this suite runs against a real Vault (scripts/test-vault.sh) and fails without one",
    )
}

fn root_token() -> String {
    std::env::var("VECTISPIRE_TEST_VAULT_TOKEN")
        .expect("VECTISPIRE_TEST_VAULT_TOKEN is not set: the dev server's root token")
}

/// The administrator's side, spoken to directly: what an operator does with the `vault` CLI.
async fn admin(method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
    let client = reqwest::Client::new();
    let mut request = client
        .request(method, format!("{}/v1/{path}", address()))
        .header("X-Vault-Token", root_token());
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("Vault answers");
    let status = response.status().as_u16();
    let text = response.text().await.expect("a body");
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// A Transit key of the test's own, derived unless said otherwise.
async fn transit_key(name: &str, derived: bool) -> String {
    let key = format!("{name}-{}", uuid::Uuid::new_v4().simple());
    let (status, body) = admin(
        reqwest::Method::POST,
        &format!("transit/keys/{key}"),
        Some(json!({ "derived": derived })),
    )
    .await;
    assert!(
        (200..300).contains(&status),
        "the key was not created: {status} {body}"
    );
    key
}

fn settings(key: &str, token: &str) -> VaultSettings {
    VaultSettings {
        endpoint: address(),
        token: VaultToken::new(token).expect("token"),
        token_file: None,
        key_name: key.to_owned(),
        mount_path: "transit".to_owned(),
        ca: None,
    }
}

async fn start(settings: VaultSettings) -> Result<Transit, VaultError> {
    Transit::start(
        settings,
        Outbound::new(OutboundSettings::default(), Arc::new(SystemResolver)).guard,
    )
    .await
}

async fn custody(key: &str, local: Keyring) -> Kms {
    Kms::Vault {
        transit: Arc::new(
            start(settings(key, &root_token()))
                .await
                .expect("Vault starts"),
        ),
        local,
    }
}

fn local_key() -> EncryptionKey {
    EncryptionKey::derive(&STANDARD.encode([7_u8; 32])).expect("key")
}

#[tokio::test]
async fn a_value_sealed_here_opens_here_and_only_for_its_row() {
    let kms = custody(&transit_key("round-trip", true).await, Keyring::none()).await;
    assert!(kms.can_seal());
    let context = Context::git_token("0b6a1f4e-row-a", "git.example.org");
    let sealed = kms.seal("ghp_the-token-é", &context).await.expect("sealed");
    assert!(sealed.starts_with("vault:v1:"), "{sealed}");
    assert!(!sealed.contains("ghp_"));

    let opened = kms.open(&sealed, &context).await;
    assert_eq!(opened, Decrypted::Current(Secret::new("ghp_the-token-é")));
    // Copied into another row, it opens nothing: the derived key binds it to its context.
    let elsewhere = kms
        .open(&sealed, &Context::git_token("row-b", "git.example.org"))
        .await;
    assert_eq!(elsewhere.state(), SecretState::Unreadable);
    // Empty stays empty, and asks Vault nothing.
    assert_eq!(kms.seal("", &context).await.as_deref(), Ok(""));
    assert!(kms.external_custody().await);
}

/// A value the Java control plane stored: `VaultKmsProvider.encrypt` posts `{"plaintext": base64(UTF-8),
/// "context": base64(UTF-8 context)}` — Jackson writing Java's `Map.of`, here sent as those bytes — and stores
/// Vault's `data.ciphertext` as it comes. It opens here under the same context; and what this build seals,
/// Java's `decrypt` body opens.
#[tokio::test]
async fn a_value_java_sealed_opens_here_and_one_sealed_here_opens_for_java() {
    let key = transit_key("java", true).await;
    let kms = custody(&key, Keyring::none()).await;
    let context = "setting:ticket_token";
    let java_body = format!(
        r#"{{"plaintext":"{}","context":"{}"}}"#,
        STANDARD.encode("tracker-token-from-java".as_bytes()),
        STANDARD.encode(context.as_bytes())
    );
    let response = reqwest::Client::new()
        .post(format!("{}/v1/transit/encrypt/{key}", address()))
        .header("X-Vault-Token", root_token())
        .header("Content-Type", "application/json")
        .body(java_body)
        .send()
        .await
        .expect("Vault answers");
    assert_eq!(response.status().as_u16(), 200);
    let answer: Value = response.json().await.expect("json");
    let stored_by_java = answer["data"]["ciphertext"].as_str().expect("ciphertext");
    assert!(stored_by_java.starts_with("vault:v1:"));

    let opened = kms.open(stored_by_java, &Context::ticket_token()).await;
    assert_eq!(
        opened,
        Decrypted::Current(Secret::new("tracker-token-from-java"))
    );

    let sealed_here = kms
        .seal("tracker-token-from-rust", &Context::ticket_token())
        .await
        .expect("sealed");
    let (status, body) = admin(
        reqwest::Method::POST,
        &format!("transit/decrypt/{key}"),
        Some(json!({ "ciphertext": sealed_here, "context": STANDARD.encode(context.as_bytes()) })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let plain = STANDARD
        .decode(body["data"]["plaintext"].as_str().expect("plaintext"))
        .expect("base64");
    assert_eq!(plain, b"tracker-token-from-rust");
}

/// Rotated in Vault (`vault write -f transit/keys/…/rotate`): new values are sealed under the new version, the
/// old ones still open — custody never strands what it sealed.
#[tokio::test]
async fn after_a_rotation_old_values_still_open_and_new_ones_use_the_new_version() {
    let key = transit_key("rotation", true).await;
    let kms = custody(&key, Keyring::none()).await;
    let context = Context::totp_secret(42);
    let before = kms
        .seal("JBSWY3DPEHPK3PXP", &context)
        .await
        .expect("sealed");
    assert!(before.starts_with("vault:v1:"));

    let (status, body) = admin(
        reqwest::Method::POST,
        &format!("transit/keys/{key}/rotate"),
        None,
    )
    .await;
    assert!((200..300).contains(&status), "{status} {body}");

    let after = kms
        .seal("JBSWY3DPEHPK3PXP", &context)
        .await
        .expect("sealed");
    assert!(after.starts_with("vault:v2:"), "{after}");
    for sealed in [&before, &after] {
        let opened = kms.open(sealed, &context).await;
        assert_eq!(opened, Decrypted::Current(Secret::new("JBSWY3DPEHPK3PXP")));
    }
}

/// Fails closed: a Vault nobody answers at stops the start, in a sentence naming Vault.
#[tokio::test]
async fn an_unreachable_vault_stops_the_start() {
    let refused = start(VaultSettings {
        endpoint: "http://127.0.0.1:9".to_owned(),
        ..settings("vectispire", &root_token())
    })
    .await
    .expect_err("nothing listens there");
    let sentence = refused.to_string();
    assert!(
        sentence.starts_with(
            "Vault Transit at http://127.0.0.1:9 could not be reached for the reading of the Transit key: Vault KMS: "
        ),
        "{sentence}"
    );
    assert!(!sentence.contains(&root_token()));
}

/// A token Vault refuses — at start, or once revoked under a running instance — is refused without the token
/// in any sentence, and nothing is sealed elsewhere in its place.
#[tokio::test]
async fn a_refused_token_is_never_quoted_and_seals_nothing() {
    let key = transit_key("token", true).await;
    let wrong = "hvs.this-is-not-a-token-vault-issued";
    let refused = start(settings(&key, wrong)).await.expect_err("refused");
    let sentence = refused.to_string();
    assert!(
        sentence.starts_with(&format!(
            "Vault Transit at {} refused the reading of the Transit key (HTTP 403)",
            address()
        )),
        "{sentence}"
    );
    assert!(!sentence.contains(wrong), "{sentence}");
    assert!(!format!("{refused:?}").contains(wrong));

    // A token of its own, accepted at start, then revoked.
    let (status, body) = admin(
        reqwest::Method::POST,
        "auth/token/create",
        Some(json!({ "policies": ["root"], "ttl": "10m" })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let child = body["auth"]["client_token"]
        .as_str()
        .expect("token")
        .to_owned();
    let kms = Kms::Vault {
        transit: Arc::new(start(settings(&key, &child)).await.expect("started")),
        local: Keyring::new(Some(local_key()), []),
    };
    let context = Context::ticket_webhook_secret();
    let sealed = kms.seal("shared-secret", &context).await.expect("sealed");
    assert!(kms.external_custody().await);

    let (status, body) = admin(
        reqwest::Method::POST,
        "auth/token/revoke",
        Some(json!({ "token": child })),
    )
    .await;
    assert!((200..300).contains(&status), "{status} {body}");

    let refused = kms
        .seal("another", &context)
        .await
        .expect_err("revoked: Vault refuses");
    let SealError::Vault(VaultError::Refused { status, .. }) = &refused else {
        panic!("not Vault's refusal: {refused:?}");
    };
    assert_eq!(*status, 403);
    // A local key is configured, and still nothing was sealed under it.
    assert!(!refused.to_string().contains(&child));
    assert_eq!(
        kms.open(&sealed, &context).await.state(),
        SecretState::Unreadable
    );
    // Configured, but not custody anybody can rely on: the assessment does not credit it.
    assert!(!kms.external_custody().await);
}

/// Java's rule on a key that is not derived: what it holds is read, nothing new is sealed under it — and Vault
/// is never asked to.
#[tokio::test]
async fn an_ordinary_key_is_read_but_seals_nothing() {
    let key = transit_key("ordinary", false).await;
    let kms = custody(&key, Keyring::none()).await;
    assert!(!kms.can_seal());
    let refused = kms
        .seal("secret", &Context::ticket_token())
        .await
        .expect_err("not derived");
    assert!(refused.to_string().contains("derived=true"), "{refused}");

    // What it already holds — sealed without a context, as an ordinary key ignores one — still opens.
    let (status, body) = admin(
        reqwest::Method::POST,
        &format!("transit/encrypt/{key}"),
        Some(json!({ "plaintext": STANDARD.encode("kept") })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let held = body["data"]["ciphertext"].as_str().expect("ciphertext");
    let opened = kms.open(held, &Context::ticket_token()).await;
    assert_eq!(opened, Decrypted::Current(Secret::new("kept")));
}

#[tokio::test]
async fn a_key_that_does_not_exist_stops_the_start() {
    let refused = start(settings("no-such-key-here", &root_token()))
        .await
        .expect_err("absent");
    assert!(
        refused
            .to_string()
            .ends_with("(HTTP 404) — the key does not exist, or the mount is not a Transit engine"),
        "{refused}"
    );
}

/// Under Vault's custody a value the local key sealed still opens, as one to move; once re-sealed, it is Vault's.
#[tokio::test]
async fn a_value_the_local_key_sealed_still_opens_and_moves_into_vault() {
    let kms = custody(
        &transit_key("move", true).await,
        Keyring::new(Some(local_key()), []),
    )
    .await;
    let context = Context::forge_connection("c-1");
    let local = vectispire_crypto::Keyring::from(local_key())
        .seal("glpat-x", &context)
        .expect("seal");
    let opened = kms.open(&local, &context).await;
    assert_eq!(opened, Decrypted::PreviousKey(Secret::new("glpat-x")));
    let moved = kms
        .seal(
            opened.plain().map(Secret::expose).expect("opened"),
            &context,
        )
        .await
        .expect("sealed");
    assert!(moved.starts_with("vault:"));
    assert_eq!(
        kms.open(&moved, &context).await.state(),
        SecretState::Current
    );
}

/// A token of the test's own, as an operator would create it for Vectispire.
async fn token(body: Value) -> String {
    let (status, answer) = admin(reqwest::Method::POST, "auth/token/create", Some(body)).await;
    assert_eq!(status, 200, "{answer}");
    answer["auth"]["client_token"]
        .as_str()
        .expect("token")
        .to_owned()
}

/// The `vault-token` job's look, against Vault itself: a short token renewed, one at its maximum TTL said so, a
/// new token in the file adopted, and a revoked one marked for the probe.
#[tokio::test]
async fn the_token_is_renewed_replaced_from_its_file_and_a_revoked_one_is_marked() {
    let key = transit_key("renewal", true).await;
    let no_file = |_: &str| None;

    // Two minutes of life: within three looks of its end, renewed for its TTL again.
    let short = token(json!({ "policies": ["root"], "ttl": "2m", "renewable": true })).await;
    let transit = start(settings(&key, &short)).await.expect("started");
    // A second gone, so the lease granted is longer than what is left.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let outcome = transit.tend_token(&no_file).await;
    assert!(
        matches!(outcome.state, TokenState::Renewed(lease) if lease.as_secs() > 100),
        "{outcome:?}"
    );

    // Capped by its maximum TTL: renewed no further than it had.
    let capped =
        token(json!({ "policies": ["root"], "ttl": "2m", "explicit_max_ttl": "2m" })).await;
    let transit = start(settings(&key, &capped)).await.expect("started");
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let outcome = transit.tend_token(&no_file).await;
    assert!(
        matches!(outcome.state, TokenState::AtMaximum(_)),
        "{outcome:?}"
    );

    // A new token written into the file is adopted; the old one revoked changes nothing then.
    let first = token(json!({ "policies": ["root"], "ttl": "1h" })).await;
    let next = token(json!({ "policies": ["root"], "ttl": "1h" })).await;
    let file = std::env::temp_dir().join(format!(
        "vectispire-vault-token-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&file, format!("{first}\n")).expect("written");
    let path = file.to_string_lossy().into_owned();
    let transit = start(VaultSettings {
        token_file: Some(path.clone()),
        ..settings(&key, &first)
    })
    .await
    .expect("started");
    let read = |p: &str| std::fs::read_to_string(p).ok();
    assert_eq!(transit.tend_token(&read).await.file, None, "unchanged");
    std::fs::write(&file, format!("{next}\n")).expect("rewritten");
    assert_eq!(
        transit.tend_token(&read).await.file,
        Some(TokenFile::Adopted(path.clone()))
    );
    admin(
        reqwest::Method::POST,
        "auth/token/revoke",
        Some(json!({ "token": first })),
    )
    .await;
    let kms = Kms::Vault {
        transit: Arc::new(transit),
        local: Keyring::none(),
    };
    let context = Context::ticket_token();
    let sealed = kms
        .seal("t", &context)
        .await
        .expect("sealed with the new token");
    assert_eq!(
        kms.open(&sealed, &context).await.state(),
        SecretState::Current
    );

    // Revoked: Vault refuses it, and the probe is told.
    admin(
        reqwest::Method::POST,
        "auth/token/revoke",
        Some(json!({ "token": next })),
    )
    .await;
    let outcome = kms.transit().expect("vault").tend_token(&read).await;
    assert!(
        matches!(outcome.state, TokenState::Refused(_)),
        "{outcome:?}"
    );
    assert!(!format!("{outcome:?}").contains(&next));
    assert!(kms.token_refused());
    std::fs::remove_file(&file).ok();
}

/// Vault addressed by the DNS hostname `localhost` rather than an IP literal resolves and seals, while a Vault
/// URL pointing at the reserved database port is refused even across the `127.0.0.1` / `localhost` spelling.
#[tokio::test]
async fn a_dns_hostname_reaches_vault_and_a_reserved_database_port_is_refused() {
    let key = transit_key("hostname", true).await;
    let parsed = reqwest::Url::parse(&address()).expect("vault URL");
    let port = parsed.port_or_known_default().expect("port");
    let by_hostname = format!("{}://localhost:{port}", parsed.scheme());

    let transit = start(VaultSettings {
        endpoint: by_hostname.clone(),
        ..settings(&key, &root_token())
    })
    .await
    .expect("localhost resolves through SystemResolver");
    let kms = Kms::Vault {
        transit: Arc::new(transit),
        local: Keyring::none(),
    };
    let context = Context::ticket_token();
    let sealed = kms.seal("hostname-secret", &context).await.expect("sealed");
    assert_eq!(
        kms.open(&sealed, &context).await,
        Decrypted::Current(Secret::new("hostname-secret"))
    );

    let reserved = vectispire_domain::outbound::of_datasource(&format!(
        "jdbc:mysql://127.0.0.1:{port}/vectispire"
    ))
    .expect("reserved");
    let guard = Outbound::new(
        OutboundSettings {
            reserved,
            ..OutboundSettings::default()
        },
        Arc::new(SystemResolver),
    )
    .guard;
    let refused = Transit::start(
        VaultSettings {
            endpoint: by_hostname,
            ..settings(&key, &root_token())
        },
        guard,
    )
    .await
    .expect_err("Vault endpoint naming the database port must be refused");
    assert!(
        refused
            .to_string()
            .contains("is the database, which no setting may send requests to."),
        "{refused}"
    );
}
