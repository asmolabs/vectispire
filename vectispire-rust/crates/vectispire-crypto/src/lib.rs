//! Vectispire's cryptography, in one crate so that "what do we encrypt, hash and sign with, and
//! where" is answered by reading it.
//!
//! Every format here is the Java one, byte for byte — a ciphertext sealed by the Java control
//! plane opens here and the other way round, a password hashed there verifies here — because
//! the two run against the same database during the switch.

// An item `pub` but unreachable from the crate's root says more than it means: every crate reads this one, and
// its public surface is what they may rely on. Here and in crypto only: the other crates held some 520 such
// items on 10/12/2026, 427 of them the server's — narrowing those is a change of its own.

pub mod attestation;
mod cipher;
pub mod cosign;
mod key;
mod keyring;
pub mod oidc;
mod password;
pub mod sealing;
pub mod signing_record;
pub mod timestamp;
mod token;
pub mod totp;
pub mod transit;

pub use cipher::{Context, Decrypted, FORMAT_PREFIX, SecretState, open, open_with_any};
pub use key::{EncryptionKey, KeyError, MIN_PASSPHRASE_LENGTH};
pub use keyring::{Keyring, SealFailure};
pub use password::{
    PasswordError, hash_password, hash_password_with, needs_rehash, verify_password,
};
pub use token::{
    API_KEY_PREFIX_LENGTH, HANDOFF_KEY_PREFIX, IssuedApiKey, IssuedToken, RandomFailure,
    handoff_hash_of, issue_api_key, issue_session_id, issue_session_token, random_bytes,
    session_hash_of,
};

/// Whether a stored value is a ciphertext of either kind this control plane reads — `v2:` (the local key) or
/// `vault:` (Vault Transit) — Java's `EncryptionService.isCiphertext`. Anything else was stored before it was
/// encrypted. A `vault:` value read as a clear one would hand its ciphertext to a tracker as its token.
#[must_use]
pub fn is_ciphertext(stored: &str) -> bool {
    stored.starts_with(FORMAT_PREFIX) || transit::is_transit(stored)
}

/// Compares two secrets without stopping at the first differing byte or leaking their lengths: both
/// operands are hashed with SHA-256 and the fixed-size digests compared in constant time.
#[must_use]
pub fn secret_equals(left: &str, right: &str) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    let left_digest = Sha256::digest(left.as_bytes());
    let right_digest = Sha256::digest(right.as_bytes());
    bool::from(left_digest.ct_eq(&right_digest))
}
