//! The document signing key's arithmetic — Java's `CosignSigner`: ECDSA P-256 over SHA-256
//! (`SHA256withECDSA`), signatures as cosign writes them (base64 of the DER), keys as PKCS#8 and SPKI PEM,
//! a key named by the SHA-256 of its SPKI encoding, and DSSE's pre-authentication encoding.
//!
//! **Parity is both directions, not bytes.** The JVM's ECDSA signatures are randomized and these are
//! RFC 6979's, so no signature is compared byte for byte: a signature the JVM made verifies here, and one
//! made here verifies on the JVM (`tests/java_parity.rs`, `parity/Cosign.java`). What *is* byte for byte:
//! the key id, the public PEM a consumer downloads, and the PAE a DSSE signature covers.
//!
//! **The secret never prints.** [`SigningKey`]'s `Debug` names the key by its id; the scalar is
//! zeroized when the key is dropped (p256's `SecretKey` is `ZeroizeOnDrop`), and its PEM is handed out as
//! [`Zeroizing`] text, for the one place it goes — sealed into its row.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::der::Decode as _;
use p256::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
};
use sha2::{Digest as _, Sha256};
use std::fmt;
use vectispire_kernel::signing::{DsseEnvelope, DsseSignature};
use zeroize::Zeroizing;

/// `java.util.Base64.getDecoder()`: padding optional, non-canonical trailing bits tolerated, nothing
/// outside the alphabet.
const JAVA_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// The PKCS#8 OID of an elliptic-curve key, whatever its curve.
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// Why a configured or stored private key is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrivateKeyError {
    #[error("Invalid ECDSA private key format")]
    Unreadable,
    /// An EC key on another curve: Java reads it, then refuses to derive its public half.
    #[error("The signing key must be an ECDSA P-256 private key.")]
    NotP256,
    #[error("the operating system's random source failed")]
    Random,
}

/// A public key a reviewer pasted that cannot be read — theirs to correct, a 400.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Invalid ECDSA public key format")]
pub struct PublicKeyError;

/// The public half of a P-256 key, with its SPKI encoding — what its id and PEM are computed from.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    verifying: VerifyingKey,
    der: Vec<u8>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.key_id())
    }
}

impl PublicKey {
    fn of(key: p256::PublicKey) -> Result<Self, PublicKeyError> {
        let der = key
            .to_public_key_der()
            .map_err(|_| PublicKeyError)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            verifying: VerifyingKey::from(key),
            der,
        })
    }

    /// A SubjectPublicKeyInfo, DER.
    pub fn from_der(der: &[u8]) -> Result<Self, PublicKeyError> {
        Self::of(p256::PublicKey::from_public_key_der(der).map_err(|_| PublicKeyError)?)
    }

    /// Java's `parsePublicKey`: a PEM `PUBLIC KEY` block, or base64 of the SPKI with any PEM markers and
    /// whitespace taken out.
    pub fn parse(pem_or_base64: &str) -> Result<Self, PublicKeyError> {
        if let Some(block) = pem_block(pem_or_base64)
            && block.label == "PUBLIC KEY"
        {
            return Self::from_der(&block.der().ok_or(PublicKeyError)?);
        }
        Self::from_der(&stripped_base64(pem_or_base64).ok_or(PublicKeyError)?)
    }

    /// `getEncoded()`, base64 — the record's fourth field.
    #[must_use]
    pub fn der_base64(&self) -> String {
        STANDARD.encode(&self.der)
    }

    /// `computeKeyId`: the SHA-256 of the SPKI encoding, lower-case hex.
    #[must_use]
    pub fn key_id(&self) -> String {
        hex_lower(&Sha256::digest(&self.der))
    }

    /// The PEM a consumer downloads, as BouncyCastle's `JcaPEMWriter` writes it: 64 characters a line,
    /// `\n` after each line and after the footer.
    #[must_use]
    pub fn to_pem(&self) -> String {
        pem("PUBLIC KEY", &self.der)
    }

    /// `CosignSigner.verify`: the signature base64 (`String.trim`med first), DER; `false` for anything
    /// unreadable — never an error.
    #[must_use]
    pub fn verify(&self, payload: &[u8], base64_signature: &str) -> bool {
        let Ok(bytes) = JAVA_BASE64.decode(vectispire_kernel::text::java_trim(base64_signature))
        else {
            return false;
        };
        Signature::from_der(&bytes)
            .is_ok_and(|signature| self.verifying.verify(payload, &signature).is_ok())
    }

    /// `verifyDsse`: any of the envelope's signatures over its PAE.
    #[must_use]
    pub fn verify_dsse(&self, envelope: &DsseEnvelope) -> bool {
        let Ok(payload) = JAVA_BASE64.decode(&envelope.payload) else {
            return false;
        };
        let signed = pre_authentication_encoding(&envelope.payload_type, &payload);
        let key_id = self.key_id();
        envelope.signatures.iter().any(|entry| {
            (entry.keyid.is_empty() || entry.keyid == key_id) && self.verify(&signed, &entry.sig)
        })
    }
}

/// A P-256 private key and its public half. Not `Clone`: one copy of the secret, dropped — and zeroized —
/// once.
pub struct SigningKey {
    signing: p256::ecdsa::SigningKey,
    public: PublicKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({})", self.public.key_id())
    }
}

impl SigningKey {
    fn of(secret: &p256::SecretKey) -> Result<Self, PrivateKeyError> {
        Ok(Self {
            signing: p256::ecdsa::SigningKey::from(secret),
            public: PublicKey::of(secret.public_key()).map_err(|_| PrivateKeyError::Unreadable)?,
        })
    }

    /// A new key, from the operating system's random source.
    pub fn generate() -> Result<Self, PrivateKeyError> {
        // A scalar out of range (zero, or past the order) has a probability near 2^-128: tried again.
        for _ in 0..8 {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            crate::token::fill_random(bytes.as_mut()).map_err(|_| PrivateKeyError::Random)?;
            if let Ok(secret) = p256::SecretKey::from_slice(bytes.as_ref()) {
                return Self::of(&secret);
            }
        }
        Err(PrivateKeyError::Random)
    }

    /// Java's `parsePrivateKey` followed by `derivePublicKey`: a PEM `PRIVATE KEY` (PKCS#8) or
    /// `EC PRIVATE KEY` (SEC1) block, or base64 PKCS#8 with markers and whitespace taken out.
    pub fn parse(pem_or_base64: &str) -> Result<Self, PrivateKeyError> {
        let block = pem_block(pem_or_base64);
        let secret = match &block {
            Some(block) if block.label == "PRIVATE KEY" => {
                pkcs8(&block.der().ok_or(PrivateKeyError::Unreadable)?)?
            }
            Some(block) if block.label == "EC PRIVATE KEY" => {
                let der = block.der().ok_or(PrivateKeyError::Unreadable)?;
                // A SEC1 key names its curve only inside: another curve's is unreadable here, where Java
                // read it and refused its curve — refused either way.
                p256::SecretKey::from_sec1_der(&der).map_err(|_| PrivateKeyError::Unreadable)?
            }
            _ => pkcs8(&stripped_base64(pem_or_base64).ok_or(PrivateKeyError::Unreadable)?)?,
        };
        Self::of(&secret)
    }

    /// `toPem(PrivateKey)`: PKCS#8, `PRIVATE KEY`, 64 characters a line — the text sealed into its row.
    pub fn to_pem(&self) -> Result<Zeroizing<String>, PrivateKeyError> {
        let secret = p256::SecretKey::from(self.signing.as_nonzero_scalar());
        let der = secret
            .to_pkcs8_der()
            .map_err(|_| PrivateKeyError::Unreadable)?;
        Ok(Zeroizing::new(pem("PRIVATE KEY", der.as_bytes())))
    }

    #[must_use]
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    #[must_use]
    pub fn key_id(&self) -> String {
        self.public.key_id()
    }

    /// `CosignSigner.sign`: base64 of the DER signature over `payload`'s SHA-256 — what
    /// `cosign verify-blob --signature` and `openssl dgst -sha256 -verify` read.
    #[must_use]
    pub fn sign(&self, payload: &[u8]) -> String {
        let signature: Signature = self.signing.sign(payload);
        STANDARD.encode(signature.to_der().as_bytes())
    }

    /// `wrapAndSignDsse`: the payload base64 in the envelope, the signature over its PAE.
    #[must_use]
    pub fn wrap_and_sign_dsse(&self, payload_type: &str, payload: &[u8]) -> DsseEnvelope {
        DsseEnvelope {
            payload_type: payload_type.to_owned(),
            payload: STANDARD.encode(payload),
            signatures: vec![DsseSignature {
                keyid: self.key_id(),
                sig: self.sign(&pre_authentication_encoding(payload_type, payload)),
            }],
        }
    }
}

/// DSSE's pre-authentication encoding: `"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`, the lengths
/// in ASCII decimal bytes — what is signed, so that the `payloadType` is authenticated too.
#[must_use]
pub fn pre_authentication_encoding(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoded = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    encoded.extend_from_slice(payload);
    encoded
}

fn pkcs8(der: &[u8]) -> Result<p256::SecretKey, PrivateKeyError> {
    p256::SecretKey::from_pkcs8_der(der).map_err(|_| {
        // Read as Java's `KeyFactory("EC")` reads it: an EC key on another curve is a key, refused for
        // its curve; anything else is unreadable.
        match p256::pkcs8::PrivateKeyInfoRef::from_der(der) {
            Ok(info) if info.algorithm.oid.to_string() == EC_PUBLIC_KEY => PrivateKeyError::NotP256,
            _ => PrivateKeyError::Unreadable,
        }
    })
}

/// The first PEM block of a text, as BouncyCastle's `PEMParser.readObject` finds it.
struct PemBlock<'a> {
    label: &'a str,
    body: &'a str,
}

impl PemBlock<'_> {
    /// The body's base64, whitespace ignored as BouncyCastle's decoder ignores it.
    fn der(&self) -> Option<Zeroizing<Vec<u8>>> {
        let text: Zeroizing<String> = Zeroizing::new(
            self.body
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect(),
        );
        STANDARD.decode(text.as_bytes()).ok().map(Zeroizing::new)
    }
}

fn pem_block(text: &str) -> Option<PemBlock<'_>> {
    const BEGIN: &str = "-----BEGIN ";
    let start = text.find(BEGIN)?;
    let after = &text[start + BEGIN.len()..];
    let label_end = after.find("-----")?;
    let label = &after[..label_end];
    let body_start = after[label_end + 5..].trim_start_matches(['\r', '\n']);
    let footer = format!("-----END {label}-----");
    let end = body_start.find(&footer)?;
    Some(PemBlock {
        label,
        body: &body_start[..end],
    })
}

/// Java's fallback: `replaceAll("-----[^-]+-----", "")`, `replaceAll("\\s+", "")`, then the basic
/// decoder.
fn stripped_base64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut kept = Zeroizing::new(String::with_capacity(text.len()));
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if let Some(length) = marker_at(&text[at..]) {
            at += length;
            continue;
        }
        let c = text[at..].chars().next()?;
        // `\s` in a Java regex: space, \t, \n, \x0B, \f, \r.
        if !matches!(c, ' ' | '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r') {
            kept.push(c);
        }
        at += c.len_utf8();
    }
    JAVA_BASE64.decode(kept.as_bytes()).ok().map(Zeroizing::new)
}

/// The length of `-----[^-]+-----` at the start of `text`, if it matches there.
fn marker_at(text: &str) -> Option<usize> {
    let rest = text.strip_prefix("-----")?;
    let inner = rest.find('-').unwrap_or(rest.len());
    if inner == 0 {
        return None;
    }
    rest[inner..].starts_with("-----").then_some(5 + inner + 5)
}

fn pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_key_signs_what_its_public_half_verifies() {
        let key = SigningKey::generate().expect("key");
        let signature = key.sign(b"payload");
        assert!(key.public().verify(b"payload", &signature));
        assert!(!key.public().verify(b"payloaD", &signature));
        assert!(!key.public().verify(b"payload", "not base64!"));
        assert!(
            key.public().verify(b"payload", &format!("  {signature}\n")),
            "trimmed as String.trim trims"
        );
    }

    #[test]
    fn a_key_reads_back_from_its_pem_and_its_public_half_from_its_own() {
        let key = SigningKey::generate().expect("key");
        let pem = key.to_pem().expect("pem");
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let again = SigningKey::parse(&pem).expect("parse");
        assert_eq!(again.key_id(), key.key_id());
        let public = PublicKey::parse(&key.public().to_pem()).expect("public");
        assert_eq!(public, *key.public());
        // Without its markers, as base64 alone.
        let bare: String = key
            .public()
            .to_pem()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert_eq!(PublicKey::parse(&bare).expect("bare"), *key.public());
    }

    #[test]
    fn the_secret_never_prints() {
        let key = SigningKey::generate().expect("key");
        let printed = format!("{key:?}");
        assert_eq!(printed, format!("SigningKey({})", key.key_id()));
    }

    #[test]
    fn unreadable_keys_are_refused_by_cause() {
        assert_eq!(
            SigningKey::parse("nothing").err(),
            Some(PrivateKeyError::Unreadable)
        );
        assert_eq!(
            PublicKey::parse("-----BEGIN PUBLIC KEY-----\n!!\n-----END PUBLIC KEY-----\n"),
            Err(PublicKeyError)
        );
    }

    #[test]
    fn the_pae_is_dsse_v1() {
        assert_eq!(
            pre_authentication_encoding("application/vnd.in-toto+json", b"{}"),
            b"DSSEv1 28 application/vnd.in-toto+json 2 {}".to_vec()
        );
        let key = SigningKey::generate().expect("key");
        let envelope = key.wrap_and_sign_dsse("t", b"body");
        assert!(key.public().verify_dsse(&envelope));
        let mut wrong_key_id = envelope.clone();
        wrong_key_id.signatures[0].keyid = "0".repeat(64);
        assert!(!key.public().verify_dsse(&wrong_key_id));
        let mut relabelled = envelope;
        relabelled.payload_type = "u".to_owned();
        assert!(!key.public().verify_dsse(&relabelled));
    }
}
