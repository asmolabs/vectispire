//! The ID token's signature against real RSA keys: signed here with `ring` and a throwaway key
//! (`tests/fixtures/oidc`), verified by `vectispire_crypto::oidc` against the JWK set a provider publishes.

#![expect(clippy::expect_used)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RSA_PKCS1_SHA512, RsaKeyPair};
use vectispire_crypto::oidc::{JwsError, KeySet, read, s256};

const KEY_A: &str = include_str!("fixtures/oidc/provider-a.pem");
const KEY_B: &str = include_str!("fixtures/oidc/provider-b.pem");

fn pair(pem: &str) -> RsaKeyPair {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD.decode(body).expect("base64");
    RsaKeyPair::from_pkcs8(&der)
        .or_else(|_| RsaKeyPair::from_der(&der))
        .expect("an RSA key")
}

fn jwk(pem: &str, kid: &str) -> serde_json::Value {
    let key = pair(pem);
    let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(key.public());
    serde_json::json!({
        "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(&public.n),
        "e": URL_SAFE_NO_PAD.encode(&public.e),
    })
}

fn sign(pem: &str, header: &serde_json::Value, claims: &serde_json::Value) -> String {
    sign_with(pem, header, claims, &RSA_PKCS1_SHA256)
}

fn sign_with(
    pem: &str,
    header: &serde_json::Value,
    claims: &serde_json::Value,
    algorithm: &'static dyn ring::signature::RsaEncoding,
) -> String {
    let key = pair(pem);
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        algorithm,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .expect("signed");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn set(keys: &[serde_json::Value]) -> KeySet {
    KeySet::parse(&serde_json::json!({ "keys": keys }).to_string()).expect("a key set")
}

#[test]
fn a_token_signed_by_the_providers_key_verifies() {
    let claims = serde_json::json!({"sub": "sub-1", "nonce": "n"});
    let token = sign(
        KEY_A,
        &serde_json::json!({"alg": "RS256", "kid": "a"}),
        &claims,
    );
    let unverified = read(&token).expect("readable");
    assert_eq!(unverified.kid.as_deref(), Some("a"));
    let payload = unverified
        .verify(&set(&[jwk(KEY_B, "b"), jwk(KEY_A, "a")]))
        .expect("verified");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&payload).expect("json"),
        claims
    );

    // No `kid`: any of the provider's signing keys may verify it.
    let anonymous = sign(KEY_A, &serde_json::json!({"alg": "RS256"}), &claims);
    assert!(
        read(&anonymous)
            .expect("readable")
            .verify(&set(&[jwk(KEY_B, "b"), jwk(KEY_A, "a")]))
            .is_ok()
    );
}

#[test]
fn a_token_the_provider_did_not_sign_is_refused() {
    let claims = serde_json::json!({"sub": "sub-1"});
    // Signed by another key under the provider's `kid`.
    let forged = sign(
        KEY_B,
        &serde_json::json!({"alg": "RS256", "kid": "a"}),
        &claims,
    );
    assert_eq!(
        read(&forged)
            .expect("readable")
            .verify(&set(&[jwk(KEY_A, "a")])),
        Err(JwsError::Signature)
    );
    // A `kid` the provider does not publish: the caller fetches the set again, once.
    let rotated = sign(
        KEY_B,
        &serde_json::json!({"alg": "RS256", "kid": "b"}),
        &claims,
    );
    assert!(!set(&[jwk(KEY_A, "a")]).knows(Some("b")));
    assert_eq!(
        read(&rotated)
            .expect("readable")
            .verify(&set(&[jwk(KEY_A, "a")])),
        Err(JwsError::UnknownKey)
    );
    // The payload changed after signing.
    let genuine = sign(
        KEY_A,
        &serde_json::json!({"alg": "RS256", "kid": "a"}),
        &claims,
    );
    let parts: Vec<&str> = genuine.split('.').collect();
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(r#"{"sub":"admin"}"#),
        parts[2]
    );
    assert_eq!(
        read(&tampered)
            .expect("readable")
            .verify(&set(&[jwk(KEY_A, "a")])),
        Err(JwsError::Signature)
    );
    // RS512 with the right key, named RS256: the algorithm is this client's, the signature does not hold.
    let other_hash = sign_with(
        KEY_A,
        &serde_json::json!({"alg": "RS256", "kid": "a"}),
        &claims,
        &RSA_PKCS1_SHA512,
    );
    assert_eq!(
        read(&other_hash)
            .expect("readable")
            .verify(&set(&[jwk(KEY_A, "a")])),
        Err(JwsError::Signature)
    );
    // The key a token carries in its own header is never read.
    let self_vouched = sign(
        KEY_B,
        &serde_json::json!({"alg": "RS256", "kid": "a", "jwk": jwk(KEY_B, "a")}),
        &claims,
    );
    assert_eq!(
        read(&self_vouched)
            .expect("readable")
            .verify(&set(&[jwk(KEY_A, "a")])),
        Err(JwsError::Signature)
    );
}

/// `RSA_PKCS1_2048_8192_SHA256`: a provider's 1024-bit key verifies nothing. `ring` signs with no such key,
/// so the token was signed once by `openssl dgst -sha256 -sign` with a throwaway 1024-bit key, kept here with
/// the key's public half only.
#[test]
fn a_short_key_verifies_nothing() {
    const TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6InNob3J0In0.eyJzdWIiOiJzdWItMSJ9.k0XePiDDoOuo21cmCT7QvYzNmUETRboIZGPg7BH0FzLyLS1nFE8Fp-v8eB3TyEHn_pdL1uQkGA6InbuuQtER62rawGQOsVtojyWwHswsTrfYuhRlb19zucm4wD0tguO1VZc0hVz5J07tfk4i37EsaBuTKS2GaoMrB_vSH17H520";
    const MODULUS: &str = "xSzp7zZxdl5qhA5NsF4TTLjax65R6h75-pOKbdQwi4nJUKFWl3pCFkQJ6mW2x7sQXvOotCLNSDqlcRphMa3COENoOKuGKHDpBIYWKaq7e0yE_P4aux6FQ2ZJ2vNvoRvtgTRrnlehuYIL416IMkPGgT4O0QDvPQwOtjcIJH2j0_s";
    let short = serde_json::json!({"kty": "RSA", "kid": "short", "n": MODULUS, "e": "AQAB"});
    assert!(set(std::slice::from_ref(&short)).knows(Some("short")));
    assert_eq!(
        read(TOKEN).expect("readable").verify(&set(&[short])),
        Err(JwsError::Signature)
    );
}

/// The nonce sent to the provider, from the JVM: `parity/Oidc.java`'s `nonces()` (Spring's `createHash`).
#[test]
fn the_nonce_sent_is_the_jvms() {
    for (kept, sent) in [
        (
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        ),
        ("abc", "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"),
        (
            &"x".repeat(96),
            "1H8Idt1pF3AuQNIVkHyXWpyPa4FAUQhBwevuQ0l6rJU",
        ),
    ] {
        assert_eq!(s256(kept), sent);
    }
}

#[test]
fn every_authorization_request_carries_fresh_secrets() {
    let one = vectispire_crypto::oidc::AuthorizationSecrets::generate().expect("random");
    let two = vectispire_crypto::oidc::AuthorizationSecrets::generate().expect("random");
    assert_eq!(
        (
            one.state.expose().len(),
            one.nonce.expose().len(),
            one.code_verifier.expose().len()
        ),
        (43, 128, 128)
    );
    assert_ne!(one.state, two.state);
    assert_ne!(one.nonce, two.nonce);
    assert_ne!(one.code_verifier, two.code_verifier);
    vectispire_kernel::secret::assert_redacted(&one, one.state.expose());
    vectispire_kernel::secret::assert_redacted(&one, one.nonce.expose());
    vectispire_kernel::secret::assert_redacted(&one, one.code_verifier.expose());
}
