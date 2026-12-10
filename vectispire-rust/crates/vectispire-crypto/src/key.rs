//! The key protecting the secrets Vectispire stores — Java's `EncryptionKey`.

use base64::Engine as _;
use base64::alphabet::{STANDARD, URL_SAFE};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use std::fmt;
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use vectispire_domain::secret::Secret;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const LENGTH_BYTES: usize = 32;

/// The shortest passphrase accepted as the *current* key. The scrypt salt is fixed and public, so
/// a passphrase is worth what an attacker holding the database must guess offline; below twenty
/// characters only a human choice fits, and a human choice falls to a dictionary.
pub const MIN_PASSPHRASE_LENGTH: usize = 20;

/// scrypt N = 2¹⁵, r = 8, p = 1: about 100 ms and 32 MiB, paid once at start.
const SCRYPT_LOG_N: u8 = 15;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
/// Fixed, application-specific, not a secret: a per-deployment salt would have to be stored
/// somewhere, and the operator who can read it can read the database too.
const SCRYPT_SALT: &[u8] = b"vectispire.encryption.v2";

const PLACEHOLDERS: [&str; 4] = ["changeme", "replaceme", "yourkeyhere", "putyourkeyhere"];

/// Java's decoders: padding optional, trailing bits tolerated.
const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const STANDARD_LENIENT: GeneralPurpose = GeneralPurpose::new(&STANDARD, LENIENT);
const URL_LENIENT: GeneralPurpose = GeneralPurpose::new(&URL_SAFE, LENIENT);

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("the encryption key could not be derived: {0}")]
    Derivation(String),
}

/// Thirty-two bytes, wiped when dropped, never printed, compared in constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptionKey {
    material: [u8; LENGTH_BYTES],
}

impl EncryptionKey {
    /// From the configured secret: 32 random bytes in base64 (either alphabet) used as they are,
    /// or a passphrase stretched with scrypt after NFKC normalisation — two byte sequences that
    /// display alike must open the same secrets, whatever keyboard typed them.
    ///
    /// Expensive for a passphrase: call it once at start and keep the result.
    pub fn derive(secret: &str) -> Result<Self, KeyError> {
        if let Some(material) = decode_exact_key(secret) {
            return Ok(Self { material });
        }
        // The normalised passphrase is the key's whole input: wiped as soon as scrypt has read it.
        let password: Zeroizing<String> = Zeroizing::new(secret.nfkc().collect());
        let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, LENGTH_BYTES)
            .map_err(|e| KeyError::Derivation(e.to_string()))?;
        let mut material = [0_u8; LENGTH_BYTES];
        scrypt::scrypt(password.as_bytes(), SCRYPT_SALT, &params, &mut material)
            .map_err(|e| KeyError::Derivation(e.to_string()))?;
        Ok(Self { material })
    }

    /// Why `secret` must not be the key new values are sealed under, or `None` when it may.
    ///
    /// Not applied by [`Self::derive`]: a *previous* key is the one being rotated away from, and
    /// refusing it would strand the very values the rotation exists to move. The answer never
    /// quotes the secret — it ends up in a log.
    #[must_use]
    pub fn refusal_as_current_key(secret: &str) -> Option<String> {
        let trimmed = java_trim(secret);
        let letters: Zeroizing<String> = Zeroizing::new(
            trimmed
                .nfkc()
                .flat_map(char::to_lowercase)
                .filter(|c| c.is_alphanumeric())
                .collect(),
        );
        if PLACEHOLDERS.iter().any(|p| letters.contains(p)) {
            return Some("it is a template's placeholder, published with the template".to_owned());
        }
        if decode_exact_key(trimmed).is_some() {
            return None;
        }
        let length = trimmed.chars().count();
        (length < MIN_PASSPHRASE_LENGTH).then(|| {
            format!(
                "it is a passphrase of {length} characters, and one shorter than {MIN_PASSPHRASE_LENGTH} \
                 is a guess away for whoever holds a copy of the database"
            )
        })
    }

    /// A fresh key in the recommended form, ready for `ENCRYPTION_KEY` — a [`Secret`], wiped once printed.
    pub fn generate() -> Result<Secret, rand_core::Error> {
        let mut material = Zeroizing::new([0_u8; LENGTH_BYTES]);
        crate::token::fill_random(material.as_mut())?;
        Ok(Secret::new(
            base64::engine::general_purpose::STANDARD.encode(material.as_ref()),
        ))
    }

    pub(crate) const fn material(&self) -> &[u8; LENGTH_BYTES] {
        &self.material
    }
}

impl PartialEq for EncryptionKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.material.ct_eq(&other.material))
    }
}

impl Eq for EncryptionKey {}

impl fmt::Debug for EncryptionKey {
    /// Never the material: a key that prints itself ends up in a log, an exception and a bug
    /// report, in that order.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncryptionKey[32 bytes]")
    }
}

fn java_trim(value: &str) -> &str {
    vectispire_domain::text::java_trim(value)
}

/// Base64 for exactly 32 bytes. The shape alone is not enough: a 44-character string that is not
/// valid base64 must not be taken for a key a lenient decoder made shorter.
fn decode_exact_key(secret: &str) -> Option<[u8; LENGTH_BYTES]> {
    let trimmed = java_trim(secret);
    let body = trimmed.trim_end_matches('=');
    let shaped = (43..=44).contains(&body.len())
        && trimmed.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-'));
    if !shaped {
        return None;
    }
    let engine = if trimmed.contains(['-', '_']) {
        &URL_LENIENT
    } else {
        &STANDARD_LENIENT
    };
    let decoded = zeroize::Zeroizing::new(engine.decode(trimmed).ok()?);
    decoded.as_slice().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_key_is_used_as_is() {
        let encoded = EncryptionKey::generate().expect("random");
        let key = EncryptionKey::derive(encoded.expose()).expect("key");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(encoded.expose())
            .expect("b64");
        assert_eq!(key.material().as_slice(), raw.as_slice());
        assert_eq!(
            EncryptionKey::refusal_as_current_key(encoded.expose()),
            None
        );
        vectispire_domain::secret::assert_redacted(&encoded, encoded.expose());
        assert_eq!(format!("{key:?}"), "EncryptionKey[32 bytes]");
    }

    #[test]
    fn placeholders_and_short_passphrases_are_refused_as_current() {
        assert!(
            EncryptionKey::refusal_as_current_key("CHANGE_ME_generate_with_openssl_rand").is_some()
        );
        assert!(EncryptionKey::refusal_as_current_key("<Replace Me>").is_some());
        assert!(
            EncryptionKey::refusal_as_current_key("hunter2")
                .is_some_and(|r| r.contains("7 characters"))
        );
        assert_eq!(
            EncryptionKey::refusal_as_current_key("correct horse battery staple"),
            None
        );
    }

    #[test]
    fn a_passphrase_is_stretched_deterministically() {
        let a = EncryptionKey::derive("correct horse battery staple").expect("key");
        let b = EncryptionKey::derive("correct horse battery staple").expect("key");
        assert_eq!(a, b);
        assert_ne!(
            a,
            EncryptionKey::derive("correct horse battery stapler").expect("key")
        );
    }
}
