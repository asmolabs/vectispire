//! The document signing key against the JVM, both directions — `parity/Cosign.java` (OpenJDK 25.0.4,
//! vectispire-common's `CosignSigner` and `SecretCipher` on BouncyCastle 1.80), its output pasted below
//! unchanged.
//!
//! **JVM → Rust** (the constants `JVM_*`): a key the JVM generated as `SigningKeyService` does, its PEM
//! sealed into `internal.document_signing_key` by `SecretCipher` — the stored ciphertext the migration
//! carries —, a sealed record of published keys, signatures (randomized on the JVM, two per payload, so
//! high and low `s` both occur) and a DSSE envelope. Rust opens, reads and verifies every one, and computes
//! the same key id, public PEM and PAE byte for byte.
//!
//! **Rust → JVM** (the constants `RUST_*`): `print_rust_vectors` (ignored; run with `--ignored
//! --nocapture`) prints what Rust generated, sealed and signed; `java … parity/Cosign.java <that output>`
//! opened the sealed key with `SecretCipher`, parsed it with `CosignSigner.parsePrivateKey`, recomputed the
//! id and the PEM, and verified every signature and the envelope — "ALL OK" on 2026-12-07. Rust's
//! signatures are deterministic (RFC 6979), so `the_jvm_verified_these_rust_signatures` holds that signing
//! again yields exactly what the JVM verified.

#![allow(clippy::expect_used)]

use vectispire_crypto::cosign::{PublicKey, SigningKey, pre_authentication_encoding};
use vectispire_crypto::signing_record::{Known, Record};
use vectispire_crypto::{Context, EncryptionKey, Keyring, open};
use vectispire_domain::signing::{DsseEnvelope, DsseSignature};

fn key() -> EncryptionKey {
    use base64::Engine as _;
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([1_u8; 32]))
        .expect("key")
}

// JVM: CosignSigner.generateKeyPair, toPem, derivePublicKey, computeKeyId
pub const JVM_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCCdmO4e6Il4VHkzFHJT\nNEUyNdX5ivJtPhOUKbLa23WccA==\n-----END PRIVATE KEY-----\n";
pub const JVM_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdNBSfCqimuXsy58tPJVElyuW3Omc\nvaTF0xv73HIKc+HZ2WjauRA1ZWnQNOn4WkeTeewMdpSK2yjJsm0T6OyfCg==\n-----END PUBLIC KEY-----\n";
pub const JVM_KEY_ID: &str = "54c0872ccd2f0c1c6783aa42afce1012da6675d3d42a5c55a61657fb9e52658e";
pub const JVM_PUBLIC_DER_BASE64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdNBSfCqimuXsy58tPJVElyuW3OmcvaTF0xv73HIKc+HZ2WjauRA1ZWnQNOn4WkeTeewMdpSK2yjJsm0T6OyfCg==";
// SecretCipher.encrypt(key 0x01…, the PEM, "internal:document_signing_key"): t_setting's internal.document_signing_key as a Java control plane stored it
pub const JVM_SEALED_KEY: &str = "v2:WrSfcHfjFsOyOeBSGCct83v+MgFlGKjSkPsDNuul5c3SyJVusBcfvVQQ+pG7nOW+kF5MU3QIpOoHL+73vwec7fI3ZRDAQGLY6tiv2T4BkmhO8Am9c4sF3mYaW7GDoSQV6ZS3Mx/is5MLD9xjESUur7H1iHb6KCrVzDqNjBf7FizIiyBI2bQ8HJsWDywHv7WvpuEE9fDmuipxOjqlIx6/gKdpaCYJ5yNttPDvm+KLB+s=";
pub const JVM_RECORD: &str = "54c0872ccd2f0c1c6783aa42afce1012da6675d3d42a5c55a61657fb9e52658e;2026-01-02T03:04:05.123456Z;-;MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdNBSfCqimuXsy58tPJVElyuW3OmcvaTF0xv73HIKc+HZ2WjauRA1ZWnQNOn4WkeTeewMdpSK2yjJsm0T6OyfCg==";
pub const JVM_SEALED_RECORD: &str = "v2:YGF4MEfjVAJUdlMY3gYLpNDX1LHfdzUQDoSWqmygV6rUeFAG99U55nG/4gb72eOFin7F9/AoVIKPhNoRHnExzkBOMWvwb2vbPTClAAXSeeA4nrVFUYACnHNZ18gwelU6pZxYzfnldFac+/D3pkijopMJtfdvZdYG1r/FWRgkcFFJ/YcLyRJQIJUTYclBDnRs23O0t7FKMtouZTS/zS3j78f/TM1qk1Il8QqzA4oW2JsdZH7jgKxEvpuSv0besGQHAxeUVWhuqO1ADL7ZgG9a+gffKD2wdNFQKrTCzCt6jLRlOvBSKzBTZhl5q/cunwqvSYSdzYMB0g==";
// CosignSigner.sign over each payload, twice: the JVM's signatures are randomized
pub const JVM_SIGNATURES: &[(&str, &str)] = &[
    (
        "",
        "MEQCICMacN6ZaJmcQwKfZYe2Uu3knkjhEkEuYXufWVZhjzaBAiBEOn74jIGjvmDjlHzcoJEeYiIadKH26RTYpddUcfoZmg==",
    ),
    (
        "",
        "MEUCIQDZOQZRC3TqoY54OgRUSrFWtbINJHqfoiROdwBSlxGZDQIgHgveSjX1uN23oIcDPSUMWP5h5zJ2zKLX0EXMlDMjzj4=",
    ),
    (
        "{\"status\": \"passed\", \"scanId\": 42}",
        "MEQCIE2ZgZWQL227wuYflD2xHwN/LVgmzKHVLachlwgnX7sBAiAs1JPmwOdqUMW+ejODq3U6qqnjuigynHJDAMQYMRSSNA==",
    ),
    (
        "{\"status\": \"passed\", \"scanId\": 42}",
        "MEYCIQCXsPHTsP2Mzuc5Dkc8Iw2ssrHd6qT2B5AfPh6qK3EifgIhAKhgUXV0dLUdxzw2Py4vXy0QT+gaz0sXQeN6hAmB23WY",
    ),
    (
        "\u{e9}t\u{e9} \u{2014} \u{fc}n\u{ef}c\u{f6}d\u{e9} \u{2713}",
        "MEUCIHhkHk62nhOeHN+DRz7SVWqGxDthf21i5M5btXkhWf9WAiEA7StInYEoGdiZis/o5dTweBj+QdpNHbnMxyDeNo9n8MU=",
    ),
    (
        "\u{e9}t\u{e9} \u{2014} \u{fc}n\u{ef}c\u{f6}d\u{e9} \u{2713}",
        "MEUCIQCGm9SiSn7PFvTew9idvKYyOrVBxxNDzxINcXKrQ4wt7QIgZyNevXBTif4wkdG/95m1Jr8j+0Q62XZlxMdopRzYWWs=",
    ),
    (
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "MEQCIE2klyIJRefH3/awAL0/Rp9o4p7VEnKnfwmW+c9MMue7AiBnn2gmyfbbkuIDiaglmVJrJPxiF1xUkIciwK1HeBGYkQ==",
    ),
    (
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "MEQCIC56ylZqLb+6+Lk1bjnkOTxp7dDkXpZUb7/Rr0S8b3tcAiAT5MlAf2YJVzlnUl6a5iSnOdvcgbmfUcpk6xMplMveWg==",
    ),
];
// CosignSigner.wrapAndSignDsse("application/vnd.in-toto+json", {"_type":"x"})
pub const JVM_DSSE: (&str, &str, &str, &str) = (
    "application/vnd.in-toto+json",
    "eyJfdHlwZSI6IngifQ==",
    "54c0872ccd2f0c1c6783aa42afce1012da6675d3d42a5c55a61657fb9e52658e",
    "MEUCIGlJ1/Tqoo1CE8kn3sj0hgnxW+M/YLzv7Y2rjZmcBHbVAiEAkDFBSBMoF/YwLbFuvUiKLyt4nKBAU8J+USZLoibAMEI=",
);
// CosignSigner.preAuthenticationEncoding, hex
pub const JVM_PAE: &[(&str, &str, &str)] = &[
    (
        "application/vnd.in-toto+json",
        "{}",
        "445353457631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e2032207b7d",
    ),
    ("t", "", "44535345763120312074203020"),
    ("\u{e9}", "\u{fc}", "445353457631203220c3a9203220c3bc"),
];

#[test]
fn the_key_the_jvm_stored_opens_and_reads_here() {
    let pem = open(&key(), JVM_SEALED_KEY, &Context::document_signing_key()).expect("opens");
    assert_eq!(pem.expose(), JVM_PRIVATE_PEM);
    assert_eq!(
        open(&key(), JVM_SEALED_KEY, &Context::document_signing_keys()),
        None,
        "bound to its row"
    );
    let signing = SigningKey::parse(pem.expose()).expect("a P-256 key");
    assert_eq!(signing.key_id(), JVM_KEY_ID);
    assert_eq!(signing.public().to_pem(), JVM_PUBLIC_PEM);
    assert_eq!(signing.public().der_base64(), JVM_PUBLIC_DER_BASE64);
    assert_eq!(
        PublicKey::parse(JVM_PUBLIC_PEM).expect("public"),
        *signing.public()
    );
}

#[test]
fn the_record_the_jvm_sealed_opens_to_its_lines() {
    let text = open(&key(), JVM_SEALED_RECORD, &Context::document_signing_keys()).expect("opens");
    assert_eq!(text.expose(), JVM_RECORD);
    let record = Record::read(Some(text.expose()));
    assert!(record.refused.is_empty());
    assert_eq!(record.keys[0].key_id, JVM_KEY_ID);
    assert_eq!(
        record.keys[0].line(),
        JVM_RECORD,
        "written back as the JVM wrote it"
    );
    assert_eq!(Known::parse(JVM_RECORD), Some(record.keys[0].clone()));
}

#[test]
fn every_jvm_signature_verifies_here_and_only_over_its_payload() {
    let public = PublicKey::parse(JVM_PUBLIC_PEM).expect("public");
    for (payload, signature) in JVM_SIGNATURES {
        assert!(public.verify(payload.as_bytes(), signature), "{payload:?}");
        assert!(
            !public.verify(format!("{payload}!").as_bytes(), signature),
            "{payload:?}"
        );
    }
    let (payload_type, payload, keyid, sig) = JVM_DSSE;
    let envelope = DsseEnvelope {
        payload_type: payload_type.to_owned(),
        payload: payload.to_owned(),
        signatures: vec![DsseSignature {
            keyid: keyid.to_owned(),
            sig: sig.to_owned(),
        }],
    };
    assert!(public.verify_dsse(&envelope));
}

#[test]
fn the_pae_is_the_jvms() {
    for (payload_type, payload, hex) in JVM_PAE {
        assert_eq!(
            hex::encode(pre_authentication_encoding(
                payload_type,
                payload.as_bytes()
            )),
            *hex
        );
    }
}

/// The payloads Rust signs for the JVM: the JVM's own, so both directions cover the same inputs.
fn payloads() -> Vec<&'static str> {
    let mut seen = Vec::new();
    for (payload, _) in JVM_SIGNATURES {
        if !seen.contains(payload) {
            seen.push(*payload);
        }
    }
    seen
}

fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\n', "\\n")
}

/// What `parity/Cosign.java <file>` reads: `NAME value`, `\n` and `\\` escaped.
#[test]
#[ignore = "prints the Rust vectors for parity/Cosign.java"]
#[allow(clippy::print_stdout)]
fn print_rust_vectors() {
    let signing = SigningKey::parse(RUST_PRIVATE_PEM).expect("key");
    let pem = signing.to_pem().expect("pem");
    println!("PRIVATE_PEM {}", escaped(&pem));
    println!(
        "SEALED_KEY {}",
        Keyring::from(key())
            .seal(&pem, &Context::document_signing_key())
            .expect("seal")
    );
    println!("KEY_ID {}", signing.key_id());
    println!("PUBLIC_PEM {}", escaped(&signing.public().to_pem()));
    let record = Known::of(signing.public(), None, None).line();
    println!("RECORD {record}");
    println!(
        "SEALED_RECORD {}",
        Keyring::from(key())
            .seal(&record, &Context::document_signing_keys())
            .expect("seal")
    );
    for payload in payloads() {
        println!(
            "SIGNED {}\t{}",
            escaped(payload),
            signing.sign(payload.as_bytes())
        );
    }
    let envelope = signing.wrap_and_sign_dsse("application/vnd.in-toto+json", b"{\"_type\":\"x\"}");
    println!(
        "DSSE {}\t{}\t{}\t{}",
        envelope.payload_type,
        envelope.payload,
        envelope.signatures[0].keyid,
        envelope.signatures[0].sig
    );
}

/// A throwaway key Rust generated for these vectors (`SigningKey::generate`, `to_pem`) — test material only.
const RUST_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBkwQL4C+fcjeHjeR\n++UNM2VBhFCZFXOilZd+2/0XUm+hRANCAATc0gfH5d7ky4UKRWYtO5Z+YOdkknXq\nDq1YJCdc6kWQOxeXjN1pB4tlIea03bUzkBc9kKMWOtxCoagiJjv0TA5H\n-----END PRIVATE KEY-----\n";

/// What `print_rust_vectors` printed and `parity/Cosign.java` accepted ("ALL OK"): the key's id, the key and
/// record Rust sealed — which `SecretCipher` opened —, and Rust's signatures, which `CosignSigner.verify` accepted.
const RUST_KEY_ID: &str = "45a88fc47d7dfeb15534c91bf74d94ad1d8d8324d36f10f90a1972333df8598b";
const RUST_SEALED_KEY: &str = "v2:OpDCjFPuG4warqQ9CPEwpsqnn6VAoBhb8AKWZ0gvpzSnEwzvDMSGKbkCtYgHZyEJlIYh5JS5xHacoHLWw9W6uf3XQwLE7S+Y2JZF1egdA/Y+4ca9/F692Nv0nu7qnIvrJaOwXxnnJD3ZRyHU+z8vx51ICnsN+FxcCX3D5M3z8Li4r99fvLB4hrEjm5lOMZRYqGBB6GIlo3jQYVB9CgjRX5SG2QV6KxPlbY4lDh3mpX0p/SH2AS9TlQlI2X9YKHCJfWvPt3nGBqAP7S80j5t6m2uPIc/WmUPsCQLjNZ9qEWPW+vsBCHcGP9Y0Y0z7ybQ+MoLjBK5hxz2BTbhcaGG3ZeCRPVdBWjaU9pMrXXg=";
const RUST_SEALED_RECORD: &str = "v2:bWFHTbJ/bEeqbaeCBsuYKa9Pe5GY/768PQSfECK4tjHlnumUaTos5X15W2Ym+1Lz3UU67odZ434eMUiCoefq4ctHEQeZquLaPKwuK69eebU1FtL/F8Wvky0LZ3o9hlZ+rrYln7XAD43I5FlNdSGYMsQMFuRIE6ZBhaWfYRBfjCCCeJ3g7ZYqQq20yrDTiWiWDVygebaKsFOT0iEZzwRIAmZVMkPCm+C1cfZ5LGmskAh0sxuJwLnTVyNoGnhqmA0a36iqhS6e6ifQECG75KibNyZCXpOq1R1TsEtXVyc=";
const RUST_SIGNATURES: &[(&str, &str)] = &[
    (
        "",
        "MEUCIGRJCcaH/yuw+tK6aoCElDzxJQlauaPRGaBrWC4c7M1fAiEA9eAAO4yJig9JBf840U/oIQamRSSqy+ynDC+3vrmcn+k=",
    ),
    (
        "{\"status\": \"passed\", \"scanId\": 42}",
        "MEUCIQDX6H2MEGaXmKFFIWX5fATN0/6UYJ9Kunt0OllWCb4RrAIgEGoxi10gNDmzYeu8vkK5MyepwNuxhNayjfNMZznjZ6A=",
    ),
    (
        "été — ünïcödé ✓",
        "MEUCIANEdfLyTcw1Gl2q5MfEGBsbi2GZARpWviwdlD868ad7AiEAvzU7UkIYozJPocSFkJdiuwcGERoN2flNv1jo+V2FcQI=",
    ),
    (
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "MEQCIHfN4u86f0uodkvDSaORzHc8EU7Mlaa581D2bQoZlACcAiBZlMjlCrmh/JrJB/JpVMy7WdxYDAlDjHMHqUbBJNg3vA==",
    ),
];
const RUST_DSSE_SIGNATURE: &str = "MEYCIQC0lms+sSbbDWChX144cIBSGFW/UXwSwT3nknQTGxrY8QIhAN4o086SXT+LRmHVUdzpHFDwu6WIs2Ym7EVINihRnWrK";

#[test]
fn the_jvm_verified_these_rust_signatures() {
    let signing = SigningKey::parse(RUST_PRIVATE_PEM).expect("key");
    assert_eq!(signing.key_id(), RUST_KEY_ID);
    for (payload, signature) in RUST_SIGNATURES {
        assert_eq!(
            signing.sign(payload.as_bytes()),
            *signature,
            "deterministic: {payload:?}"
        );
    }
    let envelope = signing.wrap_and_sign_dsse("application/vnd.in-toto+json", b"{\"_type\":\"x\"}");
    assert_eq!(envelope.signatures[0].sig, RUST_DSSE_SIGNATURE);
    assert_eq!(envelope.signatures[0].keyid, RUST_KEY_ID);
    let pem = open(&key(), RUST_SEALED_KEY, &Context::document_signing_key()).expect("opens");
    assert_eq!(pem.expose(), signing.to_pem().expect("pem").as_str());
    let record = open(
        &key(),
        RUST_SEALED_RECORD,
        &Context::document_signing_keys(),
    )
    .expect("opens");
    assert_eq!(
        Record::read(Some(record.expose())).keys[0].key_id,
        RUST_KEY_ID
    );
}
