//! Vectispire's cryptography, in one crate so that "what do we encrypt, hash and sign with, and
//! where" is answered by reading it.
//!
//! Every format here is the Java one, byte for byte — a ciphertext sealed by the Java control
//! plane opens here and the other way round, a password hashed there verifies here — because
//! the two run against the same database during the switch.

pub mod attestation;
mod cipher;
pub mod cosign;
mod key;
mod keyring;
pub mod oidc;
mod password;
pub mod sealing;
pub mod signing_record;
mod token;
pub mod totp;

pub use cipher::{Context, Decrypted, FORMAT_PREFIX, SecretState, open, open_with_any, seal};
pub use key::{EncryptionKey, KeyError, MIN_PASSPHRASE_LENGTH};
pub use keyring::Keyring;
pub use password::{
    PasswordError, hash_password, hash_password_with, needs_rehash, verify_password,
};
pub use token::{
    API_KEY_PREFIX_LENGTH, HANDOFF_KEY_PREFIX, IssuedApiKey, IssuedToken, handoff_hash_of,
    issue_api_key, issue_session_token, random_bytes, session_hash_of,
};

/// Compares two secrets without stopping at the first differing byte, whose position an
/// ordinary comparison leaks through its duration.
#[must_use]
pub fn secret_equals(left: &str, right: &str) -> bool {
    use subtle::ConstantTimeEq;
    left.len() == right.len() && bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}
