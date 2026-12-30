//! Password hashing — Java's `PasswordHasher`: Argon2id, OWASP's parameters, PHC strings.
//!
//! `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`: the parameters travel with the hash, so a
//! raised cost leaves stored hashes verifiable and [`needs_rehash`] says when to rewrite one —
//! on the next successful sign-in, the one moment the plain text is in hand.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};

/// 19 MiB, in kibibytes: the memory cost is what makes a rack of GPUs no better than a laptop.
pub(crate) const MEMORY_KIB: u32 = 19 * 1024;
pub(crate) const ITERATIONS: u32 = 2;
pub(crate) const PARALLELISM: u32 = 1;
const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("the random source failed: {0}")]
    Random(#[from] crate::RandomFailure),
    #[error("the password could not be hashed: {0}")]
    Hashing(String),
}

/// Hashes at today's cost.
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    hash_password_with(password, MEMORY_KIB, ITERATIONS, PARALLELISM)
}

/// Hashes at a stated cost — for a rehearsal of a past deployment, or a deliberate raise.
pub fn hash_password_with(
    password: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<String, PasswordError> {
    let mut salt = [0_u8; SALT_BYTES];
    crate::token::fill_random(&mut salt)?;
    let params = Params::new(memory_kib, iterations, parallelism, Some(HASH_BYTES))
        .map_err(|e| PasswordError::Hashing(e.to_string()))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| PasswordError::Hashing(e.to_string()))
}

/// `false` for a wrong password **and** for a malformed or absent hash: a corrupt row must fail
/// the sign-in, not take the endpoint down, and an attacker must not tell the two apart. The
/// comparison is constant-time inside `argon2`.
///
/// CPU- and memory-heavy: the server runs it on a blocking thread under a bound on concurrent
/// derivations, so a burst of sign-ins cannot exhaust memory.
#[must_use]
pub fn verify_password(password: &str, encoded: Option<&str>) -> bool {
    let Some(parsed) = encoded
        .filter(|e| !e.trim().is_empty())
        .and_then(|e| PasswordHash::new(e).ok())
    else {
        return false;
    };
    if parsed.algorithm.as_str() != "argon2id" {
        return false;
    }
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Whether a stored hash is weaker than today's parameters, or not an Argon2id hash at all.
#[must_use]
pub fn needs_rehash(encoded: Option<&str>) -> bool {
    let Some(parsed) = encoded
        .filter(|e| e.starts_with("$argon2id$"))
        .and_then(|e| PasswordHash::new(e).ok())
    else {
        return true;
    };
    let read = |name: &str| parsed.params.get_decimal(name);
    match (read("m"), read("t")) {
        (Some(m), Some(t)) => m < MEMORY_KIB || t < ITERATIONS,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_the_java_shape() {
        let hash = hash_password_with("pw", 64, 1, 1).expect("hash");
        assert!(hash.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        assert!(verify_password("pw", Some(&hash)));
        assert!(!verify_password("pW", Some(&hash)));
        assert!(!verify_password(" pw ", Some(&hash)));
        assert!(needs_rehash(Some(&hash)));

        let long_a = format!("{}a", "x".repeat(199));
        let long_b = format!("{}b", "x".repeat(199));
        let long_hash = hash_password_with(&long_a, 64, 1, 1).expect("long hash");
        assert!(verify_password(&long_a, Some(&long_hash)));
        assert!(!verify_password(&long_b, Some(&long_hash)));
    }

    #[test]
    fn malformed_hashes_refuse_without_failing() {
        assert!(!verify_password("pw", None));
        assert!(!verify_password("pw", Some("")));
        assert!(!verify_password(
            "pw",
            Some("$2b$10$abcdefghijklmnopqrstuu")
        ));
        assert!(needs_rehash(Some("$2b$10$x")));
    }

    #[test]
    fn todays_cost_needs_no_rehash() {
        let hash = hash_password("long enough passphrase").expect("hash");
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(!needs_rehash(Some(&hash)));
    }
}
