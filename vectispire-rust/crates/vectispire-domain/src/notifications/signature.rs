//! Proof that a webhook message came from this Vectispire — Java's `WebhookSignature`.
//!
//! **A contract with code outside this repository**: a receiver — a script, a bus, a gateway — reimplements
//! it from the documentation, so a change that keeps Vectispire self-consistent breaks every verifier in the
//! field, silently. The values are pinned against the JVM's `javax.crypto.Mac`.
//!
//! The signed string is `<unix seconds>.<body>`: the timestamp travels in a header of its own **and** inside
//! the MAC, or an attacker rewrites it freely and the receiver's replay window is theirs. The body signed is
//! the body sent — the encoded bytes, never an object serialized a second time.

use vectispire_kernel::digest::hmac_sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::non_blank;

/// `sha256=<hex>`, prefixed so a second algorithm can be added without ambiguity.
pub const SIGNATURE_HEADER: &str = "X-Vectispire-Signature";
/// Unix seconds, covered by the signature.
pub const TIMESTAMP_HEADER: &str = "X-Vectispire-Timestamp";
const ALGORITHM_PREFIX: &str = "sha256=";

/// The headers to add, or none at all when no secret is configured — **never a signature over an empty
/// key**, which any receiver could compute and which would look like authentication.
///
/// `secret` is the shared secret, decrypted; blank (Java's `isBlank`) means "not configured".
#[must_use]
pub fn headers(secret: &str, at: Instant, encoded_body: &str) -> Vec<(String, String)> {
    if non_blank(Some(secret)).is_none() {
        return Vec::new();
    }
    let timestamp = epoch_second(at).to_string();
    let signature = format!(
        "{ALGORITHM_PREFIX}{}",
        hex(secret, &timestamp, encoded_body)
    );
    vec![
        (TIMESTAMP_HEADER.to_owned(), timestamp),
        (SIGNATURE_HEADER.to_owned(), signature),
    ]
}

/// The signature's hex: HMAC-SHA256 keyed by the secret's UTF-8 bytes, over [`signed_string`].
#[must_use]
pub fn hex(secret: &str, timestamp: &str, encoded_body: &str) -> String {
    hmac_sha256_hex(secret.as_bytes(), &signed_string(timestamp, encoded_body))
}

/// What is run through the MAC: the timestamp, a full stop, the exact body. The timestamp first, so a body
/// beginning with digits cannot be confused with it.
#[must_use]
pub fn signed_string(timestamp: &str, encoded_body: &str) -> String {
    format!("{timestamp}.{encoded_body}")
}

/// Java's `Instant.getEpochSecond`: floored, so a moment before 1970 with a fraction is the second before.
#[must_use]
pub fn epoch_second(at: Instant) -> i64 {
    at.unix_millis().div_euclid(1_000)
}
