//! Session tokens and the OS random source.
//!
//! A session token is 256 random bits, handed to the client once and **stored only as its
//! SHA-256**: a copy of `t_session` opens no session.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use std::fmt;
use vectispire_domain::digest::sha256_hex;

const TOKEN_BYTES: usize = 32;

pub(crate) fn fill_random(buffer: &mut [u8]) -> Result<(), rand_core::Error> {
    OsRng.try_fill_bytes(buffer)
}

/// `n` bytes from the OS.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, rand_core::Error> {
    let mut buffer = vec![0_u8; n];
    fill_random(&mut buffer)?;
    Ok(buffer)
}

/// The token for the client and the hash for the table. `Debug` shows neither.
pub struct IssuedToken {
    pub token: String,
    pub hash: String,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedToken(<redacted>)")
    }
}

pub fn issue_session_token() -> Result<IssuedToken, rand_core::Error> {
    let mut material = [0_u8; TOKEN_BYTES];
    fill_random(&mut material)?;
    let token = URL_SAFE_NO_PAD.encode(material);
    let hash = session_hash_of(&token);
    Ok(IssuedToken { token, hash })
}

/// The stored form of a presented session token.
#[must_use]
pub fn session_hash_of(presented: &str) -> String {
    sha256_hex(presented)
}

/// The stored form of a one-time handoff code — prefixed, so a handoff code presented as a
/// session token matches no row.
#[must_use]
pub fn handoff_hash_of(presented: &str) -> String {
    sha256_hex(format!("handoff:{presented}"))
}

/// An integration key just issued: the full key, shown once and never stored, and its prefix, stored
/// in the clear to narrow the lookup — Java's `ApiKeys.generate`: `zsk_` and 32 random bytes in
/// URL-safe base64, the prefix its first twelve characters.
pub struct IssuedApiKey {
    pub key: String,
    pub prefix: String,
}

impl fmt::Debug for IssuedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedApiKey")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// The characters an integration key is looked up by before its hash is checked.
pub const API_KEY_PREFIX_LENGTH: usize = 12;

pub fn issue_api_key() -> Result<IssuedApiKey, rand_core::Error> {
    let mut secret = [0_u8; 32];
    OsRng.try_fill_bytes(&mut secret)?;
    let key = format!("zsk_{}", URL_SAFE_NO_PAD.encode(secret));
    let prefix = key[..API_KEY_PREFIX_LENGTH].to_owned();
    Ok(IssuedApiKey { key, prefix })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_256_bits_and_stored_hashed() {
        let issued = issue_session_token().expect("random");
        assert_eq!(issued.token.len(), 43);
        assert_eq!(issued.hash, session_hash_of(&issued.token));
        assert_ne!(issued.hash, handoff_hash_of(&issued.token));
        assert_eq!(format!("{issued:?}"), "IssuedToken(<redacted>)");
    }
}
