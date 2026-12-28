//! An agent's signature on what it reports — Java's `ResultAttestation`.
//!
//! An administrator pins an agent's Ed25519 public key (decision 0031); from then on its results and
//! failure reports are believed only when the `X-Vectispire-Agent-Signature` header verifies. The
//! signed message binds the report to its scan and to what it says:
//! `SHA-256(context NUL scanId NUL SHA-256(body))`, with a context per kind of report so a signed
//! failure cannot be replayed as a result. **A protocol contract** — the previous agent signs this
//! way — proven against the JDK's Ed25519 (`parity/Golden.java`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use vectispire_kernel::digest::sha256;

/// The header the signature travels in.
pub const HEADER: &str = "X-Vectispire-Agent-Signature";

/// What a signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    Result,
    Failure,
}

impl Report {
    const fn context(self) -> &'static [u8] {
        match self {
            Self::Result => b"vectispire:agent-result:v1",
            Self::Failure => b"vectispire:agent-failure:v1",
        }
    }
}

fn message(report: Report, scan_id: i64, body: &[u8]) -> [u8; 32] {
    message_of_digest(report, scan_id, &sha256(&[body]))
}

fn message_of_digest(report: Report, scan_id: i64, body_sha256: &[u8; 32]) -> [u8; 32] {
    sha256(&[
        report.context(),
        b"\0",
        scan_id.to_string().as_bytes(),
        b"\0",
        body_sha256,
    ])
}

/// Base64 (standard alphabet, padding optional as Java's decoder) of exactly `N` bytes, trimmed.
fn decode<const N: usize>(text: Option<&str>) -> Option<[u8; N]> {
    let text = text
        .map(vectispire_kernel::text::java_trim)
        .filter(|t| !t.is_empty())?;
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    lenient.decode(text).ok()?.try_into().ok()
}

/// Whether `signature` verifies `body` for `scan_id` under the pinned `public_key`. Every malformed
/// input — not base64, the wrong length, an invalid point — is `false`, never an error: the caller
/// refuses and audits the same way whatever was wrong.
#[must_use]
pub fn verify(
    report: Report,
    public_key: &str,
    scan_id: i64,
    body: &[u8],
    signature: Option<&str>,
) -> bool {
    verify_digest(report, public_key, scan_id, &sha256(&[body]), signature)
}

/// [`verify`] for a body that was not kept: `body_sha256` is its SHA-256, taken as it arrived. The signed
/// message only ever held the body's digest, so a result of hundreds of megabytes is verified without
/// being held in memory — the digest must be of the very bytes received, never of a re-serialization.
#[must_use]
pub fn verify_digest(
    report: Report,
    public_key: &str,
    scan_id: i64,
    body_sha256: &[u8; 32],
    signature: Option<&str>,
) -> bool {
    let (Some(key), Some(signature)) = (decode::<32>(Some(public_key)), decode::<64>(signature))
    else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key) else {
        return false;
    };
    key.verify(
        &message_of_digest(report, scan_id, body_sha256),
        &Signature::from_bytes(&signature),
    )
    .is_ok()
}

/// The agent's side: the signature for a report, from the 32-byte seed in base64.
#[must_use]
pub fn sign(report: Report, private_key: &str, scan_id: i64, body: &[u8]) -> Option<String> {
    let seed = decode::<32>(Some(private_key))?;
    let signature = SigningKey::from_bytes(&seed).sign(&message(report, scan_id, body));
    Some(STANDARD.encode(signature.to_bytes()))
}

/// The public half of a seed, in base64 — what an administrator pins.
#[must_use]
pub fn public_key(private_key: &str) -> Option<String> {
    let seed = decode::<32>(Some(private_key))?;
    Some(STANDARD.encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()))
}

/// A signing pair made here, for an administrator who asked for one: the seed in base64 — what the
/// agent is configured with, shown once — and the public half, which is pinned.
#[must_use]
pub fn generate() -> (vectispire_kernel::secret::Secret, String) {
    let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
    // Panics if the OS source fails, as `OsRng` did: a seed made of anything else would be worse.
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(getrandom::SysRng), seed.as_mut());
    let key = SigningKey::from_bytes(&seed);
    (
        vectispire_kernel::secret::Secret::new(STANDARD.encode(seed.as_ref())),
        STANDARD.encode(key.verifying_key().to_bytes()),
    )
}

/// Whether a pinned key could verify anything: 32 bytes of base64, as Java checks it.
#[must_use]
pub fn is_usable_public_key(text: &str) -> bool {
    decode::<32>(Some(text)).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Signed by the JDK's Ed25519 with the seed of 32 sevens over `{"attempt":1}` for scan 42.
    /// Ed25519 is deterministic, so the Rust signature must be the same bytes.
    const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const JVM_RESULT: &str =
        "PgIwlHk9HKme+KV1O0r5y3poTLeH8ANKEi4ci7rIdLQ+eXrZR920MuYkTalVRUza6nieaj3voSbXZbWcVBDEAw==";
    const JVM_FAILURE: &str =
        "863tuTYnh8ljsHBJpQeUejavbuwC/XCSG/hilQEIbtYcFIefCNXcgGnM52/+PdjIjx4v7l7quOFBKYLqaipIBA==";

    #[test]
    fn signatures_are_the_jvms() {
        let body = br#"{"attempt":1}"#;
        assert_eq!(
            sign(Report::Result, SEED, 42, body).as_deref(),
            Some(JVM_RESULT)
        );
        assert_eq!(
            sign(Report::Failure, SEED, 42, body).as_deref(),
            Some(JVM_FAILURE)
        );
        let public = public_key(SEED).expect("public key");
        assert!(verify(
            Report::Failure,
            &public,
            42,
            body,
            Some(JVM_FAILURE)
        ));
    }

    #[test]
    fn a_digest_verifies_as_the_body_it_is_of() {
        let public = public_key(SEED).expect("public key");
        let body = br#"{"attempt":1}"#;
        let digest = sha256(&[body.as_slice()]);
        assert!(verify_digest(
            Report::Result,
            &public,
            42,
            &digest,
            Some(JVM_RESULT)
        ));
        assert!(!verify_digest(
            Report::Result,
            &public,
            42,
            &sha256(&[b"another body".as_slice()]),
            Some(JVM_RESULT)
        ));
        assert!(!verify_digest(
            Report::Failure,
            &public,
            42,
            &digest,
            Some(JVM_RESULT)
        ));
        assert!(!verify_digest(Report::Result, &public, 42, &digest, None));
    }

    #[test]
    fn a_signature_binds_its_kind_its_scan_and_its_body() {
        let public = public_key(SEED).expect("public key");
        let body = br#"{"attempt":1}"#;
        assert!(
            !verify(Report::Result, &public, 42, body, Some(JVM_FAILURE)),
            "a failure is not a result"
        );
        assert!(
            !verify(Report::Failure, &public, 43, body, Some(JVM_FAILURE)),
            "another scan"
        );
        assert!(
            !verify(
                Report::Failure,
                &public,
                42,
                br#"{"attempt":2}"#,
                Some(JVM_FAILURE)
            ),
            "another body"
        );
        assert!(!verify(Report::Failure, &public, 42, body, None));
        assert!(!verify(
            Report::Failure,
            &public,
            42,
            body,
            Some("not base64")
        ));
        assert!(!verify(
            Report::Failure,
            "short",
            42,
            body,
            Some(JVM_FAILURE)
        ));
    }
}
