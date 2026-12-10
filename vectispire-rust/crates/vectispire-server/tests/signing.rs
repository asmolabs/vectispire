//! The document signing key and `/api/v1/crypto/*` against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL) — Java's `CryptoRoutesTest` and `SigningKeyServiceTest`, carried: the key generated, sealed and
//! read back; the key a Java control plane stored, opened; rotation, revocation and the record's refusals.
//! Fails without the URL: a suite that skips itself reports green having checked nothing.

#![allow(clippy::expect_used, clippy::too_many_lines, clippy::indexing_slicing)]

mod doc_app;

use axum::http::{Method, StatusCode, header};
use doc_app::{App, PASSWORD, now};
use serde_json::{Value, json};
use vectispire_crypto::cosign::SigningKey;
use vectispire_crypto::{Context, EncryptionKey, open};
use vectispire_domain::role::Role;
use vectispire_server::signing::{SigningSettings, Store};
use vectispire_storage::settings;

const STORED: &str = "internal.document_signing_key";
const SEALED_RECORD: &str = "internal.document_signing_keys.sealed";

fn encryption_key() -> EncryptionKey {
    use base64::Engine as _;
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([1_u8; 32]))
        .expect("key")
}

/// The key `parity/Cosign.java` generated and sealed under `encryption_key()` — as a Java control plane
/// left it in `t_setting` — and a signature the JVM made with it.
const JVM_SEALED_KEY: &str = "v2:F0FCjHKtDUSsC31Da0n0Tj3KnD+9dEHojQWudun1N/EQdhleWpBbyBkJYdaJ9fiVYoW9CUOjSwqGys9cbzilRPk4G4bG62Q4JGVXoMUZFJV5D0VUBgtyjHYCqrZLEUGWJG843XNm7qd+u/cNK6/yrdPzpM9OmlMVvoR9r2zhjP7Euccep5FdxInE0Rgt3m3mzJSiAailZ+7gDCTy5X9WzEUdJged7daVF4QvSOCqZho=";
const JVM_KEY_ID: &str = "6a151e544d7237ab1b6413b25115d114379a191f4ac41337afe32502d9c43182";
const JVM_SIGNED: (&str, &str) = (
    "{\"status\": \"passed\", \"scanId\": 42}",
    "MEYCIQCfQh5zD0X1LJ9krD0XeDu9fk/XEBSXHZ5o15Z/5k2ZUgIhAPQlxV08KwZAzEITJVj0Kzno/hy78L1dpM+rEyyvbqD6",
);

async fn app(name: &str, keys: Vec<EncryptionKey>, signing: SigningSettings) -> App {
    App::build(
        &format!("vectispire_rust_signing_{name}"),
        keys,
        signing,
        |_| {},
    )
    .await
}

#[tokio::test]
async fn the_generated_key_is_sealed_published_and_served_by_its_id() {
    let app = app(
        "generated",
        vec![encryption_key()],
        SigningSettings::default(),
    )
    .await;
    let pem = app
        .anonymous(Method::GET, "/api/v1/crypto/public-key.pub", None)
        .await;
    assert_eq!(pem.status, StatusCode::OK);
    assert_eq!(
        pem.header(header::CONTENT_DISPOSITION),
        "attachment; filename=\"vectispire-signing-key.pub\""
    );
    assert_eq!(pem.header(header::CONTENT_TYPE), "application/x-pem-file");
    assert!(pem.text.starts_with("-----BEGIN PUBLIC KEY-----\n"));

    // Stored sealed and bound to its row, as Java stores it.
    let stored = settings::get(&app.db, STORED)
        .await
        .expect("read")
        .expect("a row");
    assert!(stored.starts_with("v2:"));
    let private =
        open(&encryption_key(), &stored, &Context::document_signing_key()).expect("opens");
    let key = SigningKey::parse(private.expose()).expect("a P-256 key");
    assert_eq!(key.public().to_pem(), pem.text);
    assert!(
        settings::get(&app.db, SEALED_RECORD)
            .await
            .expect("read")
            .is_some(),
        "recorded"
    );

    let list = app
        .anonymous(Method::GET, "/api/v1/crypto/public-keys", None)
        .await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body.as_array().map(Vec::len), Some(1));
    assert_eq!(list.body[0]["keyId"], key.key_id());
    assert_eq!(list.body[0]["status"], "ACTIVE");
    assert_eq!(list.body[0]["publicKey"], pem.text);
    assert!(list.body[0]["activeFrom"].is_string());
    assert!(
        list.body[0]["retiredAt"].is_null(),
        "null written, as Jackson writes it"
    );

    let by_id = app
        .anonymous(
            Method::GET,
            &format!(
                "/api/v1/crypto/public-keys/{}.pub",
                key.key_id().to_uppercase()
            ),
            None,
        )
        .await;
    assert_eq!(by_id.status, StatusCode::OK, "the id's case is ignored");
    assert_eq!(
        by_id.header(header::CONTENT_DISPOSITION),
        format!(
            "attachment; filename=\"vectispire-signing-key-{}.pub\"",
            &key.key_id()[..12]
        )
    );
    assert_eq!(by_id.text, pem.text);
    let unknown = app
        .anonymous(
            Method::GET,
            &format!("/api/v1/crypto/public-keys/{}.pub", "0".repeat(64)),
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.detail(), "Signing key not found.");
    let no_suffix = app
        .anonymous(
            Method::GET,
            &format!("/api/v1/crypto/public-keys/{}", key.key_id()),
            None,
        )
        .await;
    assert_eq!(no_suffix.status, StatusCode::NOT_FOUND);

    // A second instance on the same database signs with the same key: nothing is generated again.
    let again = App::over(&app.db, vec![encryption_key()], SigningSettings::default()).await;
    let reread = again
        .anonymous(Method::GET, "/api/v1/crypto/public-key.pub", None)
        .await;
    assert_eq!(reread.text, pem.text);
}

#[tokio::test]
async fn without_encryption_key_nothing_is_improvised() {
    let app = app("no_key", Vec::new(), SigningSettings::default()).await;
    let pem = app
        .anonymous(Method::GET, "/api/v1/crypto/public-key.pub", None)
        .await;
    assert_eq!(pem.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(pem.body["code"], "encryption-key-missing");
    // The list is still served: empty, since nothing was ever signed.
    let list = app
        .anonymous(Method::GET, "/api/v1/crypto/public-keys", None)
        .await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body, json!([]));
    assert_eq!(settings::get(&app.db, STORED).await.expect("read"), None);
}

#[tokio::test]
async fn a_key_java_stored_is_the_key_that_signs_and_verifies_here() {
    let app = app(
        "java_stored",
        vec![encryption_key()],
        SigningSettings::default(),
    )
    .await;
    settings::put(&app.db, STORED, JVM_SEALED_KEY)
        .await
        .expect("seed");
    let token = app.signed_in("reader", Role::Auditor).await;
    let helper = app
        .request(
            Method::GET,
            "/api/v1/crypto/cosign-cli-helper",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(helper.status, StatusCode::OK);
    assert_eq!(helper.body["keyId"], JVM_KEY_ID);
    assert_eq!(helper.body["keyAlgorithm"], "ECDSA_P256");
    for command in [
        "cosignVerifyManifest",
        "cosignVerifyVex",
        "cosignVerifyCycloneDx",
    ] {
        assert!(
            helper.body["commands"][command]
                .as_str()
                .is_some_and(|c| c.contains("--insecure-ignore-tlog=true")),
            "{command}"
        );
    }
    let (payload, signature) = JVM_SIGNED;
    let verified = app
        .request(
            Method::POST,
            "/api/v1/crypto/verify",
            Some(&token),
            Some(json!({"payload": payload, "signature": signature})),
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK);
    assert_eq!(
        verified.body,
        json!({"valid": true, "keyId": JVM_KEY_ID, "vectispireKey": true, "keyStatus": "ACTIVE",
               "algorithm": "SHA256withECDSA", "message": "Signature valid: signed with Vectispire's signing key."})
    );
    // The stored row is left as Java wrote it: the current key opened it, nothing to re-seal.
    assert_eq!(
        settings::get(&app.db, STORED)
            .await
            .expect("read")
            .as_deref(),
        Some(JVM_SEALED_KEY)
    );
}

#[tokio::test]
async fn a_stored_key_no_configured_key_opens_is_refused_and_never_replaced() {
    let other = EncryptionKey::derive(&"another passphrase of length".repeat(2)).expect("key");
    let app = app("unreadable", vec![other], SigningSettings::default()).await;
    settings::put(&app.db, STORED, JVM_SEALED_KEY)
        .await
        .expect("seed");
    let pem = app
        .anonymous(Method::GET, "/api/v1/crypto/public-key.pub", None)
        .await;
    assert_eq!(pem.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        settings::get(&app.db, STORED)
            .await
            .expect("read")
            .as_deref(),
        Some(JVM_SEALED_KEY),
        "never replaced"
    );
}

#[tokio::test]
async fn a_rotated_key_is_retired_not_forgotten_and_a_revoked_one_verifies_nothing() {
    let app = app(
        "rotation",
        vec![encryption_key()],
        SigningSettings::default(),
    )
    .await;
    let token = app.signed_in("writer", Role::User).await;
    let payload = "{\"status\": \"passed\"}";
    let (signature, old_id) = app
        .state
        .documents
        .signing
        .sign(Store::from(&app.state), payload.as_bytes())
        .await
        .expect("signed");

    let configured = SigningKey::generate().expect("key");
    let pem = configured.to_pem().expect("pem");
    let rotated = App::over(
        &app.db,
        vec![encryption_key()],
        SigningSettings::new(Some(&pem), "", "").expect("settings"),
    )
    .await;
    let list = rotated
        .anonymous(Method::GET, "/api/v1/crypto/public-keys", None)
        .await;
    assert_eq!(list.body[0]["keyId"], configured.key_id());
    assert_eq!(list.body[0]["status"], "ACTIVE");
    assert_eq!(list.body[1]["keyId"], old_id);
    assert_eq!(list.body[1]["status"], "RETIRED");
    assert!(list.body[1]["retiredAt"].is_string());
    let retired = rotated
        .request(
            Method::POST,
            "/api/v1/crypto/verify",
            Some(&token),
            Some(json!({"payload": payload, "signature": signature})),
        )
        .await;
    assert_eq!(retired.body["valid"], true);
    assert_eq!(retired.body["keyStatus"], "RETIRED");
    assert_eq!(retired.body["keyId"], old_id);
    assert!(
        retired.body["message"]
            .as_str()
            .is_some_and(|m| m.contains("retired, not revoked"))
    );
    assert_eq!(
        rotated
            .anonymous(Method::GET, "/api/v1/crypto/public-key.pub", None)
            .await
            .text,
        configured.public().to_pem()
    );

    let revoked = App::over(
        &app.db,
        vec![encryption_key()],
        SigningSettings::new(Some(&pem), &format!(" {} ", old_id.to_uppercase()), "")
            .expect("settings"),
    )
    .await;
    let answer = revoked
        .request(
            Method::POST,
            "/api/v1/crypto/verify",
            Some(&token),
            Some(json!({"payload": payload, "signature": signature})),
        )
        .await;
    assert_eq!(
        answer.body["valid"], false,
        "a revoked key's match proves nothing"
    );
    assert_eq!(answer.body["keyStatus"], "REVOKED");
    let list = revoked
        .anonymous(Method::GET, "/api/v1/crypto/public-keys", None)
        .await;
    assert_eq!(list.body[1]["status"], "REVOKED", "still published, marked");

    // The configured key revoked: the deployment does not start.
    let refused = SigningSettings::new(Some(&pem), &configured.key_id(), "");
    assert!(refused.is_err());
    // The generated key revoked, no key configured: refused at start too.
    let state = App::over(
        &app.db,
        vec![encryption_key()],
        SigningSettings::new(None, &old_id, "").expect("settings"),
    )
    .await
    .state;
    assert!(
        state
            .documents
            .signing
            .start(Store::from(&state))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn verification_names_the_key_it_was_checked_against() {
    let app = app("verify", vec![encryption_key()], SigningSettings::default()).await;
    let payload = "{\"status\": \"passed\", \"scanId\": 42}";
    let anonymous = app
        .anonymous(
            Method::POST,
            "/api/v1/crypto/verify",
            Some(json!({"payload": payload, "signature": "x"})),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.anonymous(Method::GET, "/api/v1/crypto/cosign-cli-helper", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let token = app.signed_in("reviewer", Role::User).await;
    let (signature, key_id) = app
        .state
        .documents
        .signing
        .sign(Store::from(&app.state), payload.as_bytes())
        .await
        .expect("signed");
    let verify = |body: Value| {
        let app = &app;
        let token = token.clone();
        async move {
            app.request(
                Method::POST,
                "/api/v1/crypto/verify",
                Some(&token),
                Some(body),
            )
            .await
        }
    };
    let valid = verify(json!({"payload": payload, "signature": signature})).await;
    assert_eq!(valid.body["valid"], true);
    assert_eq!(valid.body["keyId"], key_id);
    let tampered = verify(
        json!({"payload": "{\"status\": \"failed\", \"scanId\": 42}", "signature": signature}),
    )
    .await;
    assert_eq!(
        tampered.body,
        json!({"valid": false, "keyId": null, "vectispireKey": true, "keyStatus": null,
               "algorithm": "SHA256withECDSA",
               "message": "Signature does not match any of Vectispire's signing keys for this payload."})
    );
    // A forger's own key: valid for that key, never Vectispire's.
    let forger = SigningKey::generate().expect("key");
    let forged = verify(
        json!({"payload": payload, "signature": forger.sign(payload.as_bytes()),
                               "publicKey": forger.public().to_pem()}),
    )
    .await;
    assert_eq!(forged.body["valid"], true);
    assert_eq!(forged.body["vectispireKey"], false);
    assert_eq!(forged.body["keyId"], forger.key_id());
    assert!(
        forged.body["message"]
            .as_str()
            .is_some_and(|m| m.contains("not Vectispire's"))
    );
    // Vectispire's own key, supplied: named as such.
    let own = verify(json!({"payload": payload, "signature": signature,
                            "publicKey": app.anonymous(Method::GET, "/api/v1/crypto/public-key.pub", None).await.text}))
    .await;
    assert_eq!(
        (own.body["valid"].clone(), own.body["keyStatus"].clone()),
        (json!(true), json!("ACTIVE"))
    );
    let unreadable =
        verify(json!({"payload": payload, "signature": signature, "publicKey": "not a key"})).await;
    assert_eq!(unreadable.status, StatusCode::BAD_REQUEST);
    assert_eq!(unreadable.detail(), "Invalid ECDSA public key format");
    let incomplete = verify(json!({"payload": payload})).await;
    assert_eq!(incomplete.status, StatusCode::OK);
    assert_eq!(
        incomplete.body["message"],
        "Payload and signature are required."
    );
    assert_eq!(incomplete.body["vectispireKey"], false);
}

#[tokio::test]
async fn a_record_nobody_sealed_publishes_nothing_until_the_operator_vouches_for_its_keys() {
    let app = app(
        "unsealed",
        vec![encryption_key()],
        SigningSettings::default(),
    )
    .await;
    let planted = SigningKey::generate().expect("key");
    let line = vectispire_crypto::signing_record::Known::of(planted.public(), None, None).line();
    // The unsealed row of a pre-1.0 build: never trusted.
    settings::put(&app.db, "internal.document_signing_keys", &line)
        .await
        .expect("seed");
    // A clear value where the sealed record lives: refused whole.
    let elsewhere = App::over(&app.db, vec![encryption_key()], SigningSettings::default()).await;
    elsewhere
        .state
        .documents
        .signing
        .start(Store::from(&elsewhere.state))
        .await
        .expect("start");
    let list = elsewhere
        .anonymous(Method::GET, "/api/v1/crypto/public-keys", None)
        .await;
    let ids: Vec<&str> = list
        .body
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|k| k["keyId"].as_str())
        .collect();
    assert!(
        !ids.contains(&planted.key_id().as_str()),
        "not published without the operator's word"
    );

    let vouched = App::over(
        &app.db,
        vec![encryption_key()],
        SigningSettings::new(None, "", &planted.key_id()).expect("settings"),
    )
    .await;
    vouched
        .state
        .documents
        .signing
        .start(Store::from(&vouched.state))
        .await
        .expect("start");
    let list = vouched
        .anonymous(Method::GET, "/api/v1/crypto/public-keys", None)
        .await;
    let ids: Vec<String> = list
        .body
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|k| k["keyId"].as_str().map(str::to_owned))
        .collect();
    assert!(ids.contains(&planted.key_id()), "adopted at start");
    assert_eq!(
        settings::get(&app.db, "internal.document_signing_keys")
            .await
            .expect("read")
            .as_deref(),
        Some(line.as_str()),
        "the unsealed row is read, never rewritten"
    );

    // A record in the clear where the sealed one lives: refused whole, never overwritten.
    let clear = App::build(
        "vectispire_rust_signing_clear_record",
        vec![encryption_key()],
        SigningSettings::default(),
        |_| {},
    )
    .await;
    settings::put(&clear.db, SEALED_RECORD, &line)
        .await
        .expect("seed");
    let list = clear
        .anonymous(Method::GET, "/api/v1/crypto/public-keys", None)
        .await;
    assert_eq!(
        list.body.as_array().map(Vec::len),
        Some(1),
        "only the active key"
    );
    assert_ne!(list.body[0]["keyId"], planted.key_id());
    assert_eq!(
        settings::get(&clear.db, SEALED_RECORD)
            .await
            .expect("read")
            .as_deref(),
        Some(line.as_str())
    );
    let _ = PASSWORD;
    let _ = now();
}
