//! The API keys this process verified recently: what spares a key its Argon2id derivation on every request.
//!
//! **The cache holds an Argon2 result, never a decision.** Each request still reads the key's row by its
//! prefix (`idx_api_key_prefix`), and the row decides: a revoked key has no row, an expired one says so, an
//! owner deactivated is read again by [`crate::auth`]. What the cache answers is only "this presented token
//! was verified against *this* stored hash a moment ago" — so revocation, expiry and a deactivated owner are
//! seen on the very next request, on every instance, and the cache needs no invalidation message between
//! them. A rotation that stores a new hash under the same id misses too, since the hash is part of the match.
//!
//! **Keyed by the SHA-256 of the presented token**, never the token: the process's memory holds no usable
//! credential beyond the request that brought it. The tokens are random and long, so the digest reveals
//! nothing a guess could use. A token sharing a key's prefix but not its secret has another digest and is
//! verified — and refused — by Argon2 like any other.
//!
//! **Bounded** in count and in time: at most [`CAPACITY`] entries, the least recently verified forgotten
//! first, each trusted for [`TTL`] after its derivation. A flood of distinct wrong tokens fills nothing:
//! only a token that verified is remembered.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use vectispire_kernel::instant::{Duration, Instant};

/// How long a verified token is trusted without a new derivation.
pub(crate) const TTL: Duration = Duration::seconds(60);
/// Entries remembered at once.
pub(crate) const CAPACITY: usize = 4_096;

/// The digest a presented token is remembered under.
pub(crate) type TokenDigest = [u8; 32];

#[must_use]
pub(crate) fn digest_of(token: &str) -> TokenDigest {
    Sha256::digest(token.as_bytes()).into()
}

#[derive(Debug, Clone)]
struct Verified {
    key_id: String,
    /// The stored hash the token was verified against: a key rotated in place no longer matches.
    key_hash: String,
    at: Instant,
}

/// The verified keys of this process.
#[derive(Debug)]
pub struct VerifiedKeys {
    ttl: Duration,
    capacity: usize,
    entries: Mutex<HashMap<TokenDigest, Verified>>,
}

impl Default for VerifiedKeys {
    fn default() -> Self {
        Self::new(TTL, CAPACITY)
    }
}

impl VerifiedKeys {
    #[must_use]
    pub(crate) fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            ttl,
            capacity: capacity.max(1),
            entries: Mutex::default(),
        }
    }

    /// Whether `token` was verified against this very row — its id and its stored hash — less than the TTL
    /// ago. An entry that lapsed is forgotten on the way.
    pub(crate) fn holds(
        &self,
        token: &TokenDigest,
        key_id: &str,
        key_hash: &str,
        now: Instant,
    ) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(token) else {
            return false;
        };
        if now >= entry.at + self.ttl || now < entry.at {
            entries.remove(token);
            return false;
        }
        entry.key_id == key_id && entry.key_hash == key_hash
    }

    /// Remembers a token Argon2 just verified against `key_hash`.
    pub(crate) fn remember(&self, token: TokenDigest, key_id: &str, key_hash: &str, now: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !entries.contains_key(&token) && entries.len() >= self.capacity {
            // Lapsed entries first; then the oldest. Linear, and only when full: a full cache is a
            // deployment with thousands of keys in use within a minute.
            let ttl = self.ttl;
            entries.retain(|_, entry| now < entry.at + ttl);
            if entries.len() >= self.capacity
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.at)
                    .map(|(digest, _)| *digest)
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(
            token,
            Verified {
                key_id: key_id.to_owned(),
                key_hash: key_hash.to_owned(),
                at: now,
            },
        );
    }

    /// Forgets every token of `key_id` — called where this instance revokes a key, so its memory holds
    /// nothing of it. Not what makes revocation work (the row does), but nothing outlives its key here.
    pub(crate) fn forget(&self, key_id: &str) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, entry| entry.key_id != key_id);
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> Instant {
        Instant::utc(2026, 12, 9, 10, 0, 0).unwrap_or(Instant::EPOCH)
    }

    #[test]
    fn a_verified_token_is_held_for_its_row_and_its_ttl_only() {
        let cache = VerifiedKeys::default();
        let token = digest_of("zsk_abcdefghsecret");
        cache.remember(token, "k1", "$argon2id$one", start());
        assert!(cache.holds(&token, "k1", "$argon2id$one", start()));
        assert!(cache.holds(
            &token,
            "k1",
            "$argon2id$one",
            start() + Duration::seconds(59)
        ));
        // Another row under the same prefix, or the same row rotated to another hash: not this verification.
        assert!(!cache.holds(&token, "k2", "$argon2id$one", start()));
        assert!(!cache.holds(&token, "k1", "$argon2id$two", start()));
        // A token sharing the prefix is another digest.
        assert!(!cache.holds(
            &digest_of("zsk_abcdefghsecreT"),
            "k1",
            "$argon2id$one",
            start()
        ));
        // Lapsed: forgotten.
        assert!(!cache.holds(&token, "k1", "$argon2id$one", start() + TTL));
        assert!(cache.is_empty());
    }

    #[test]
    fn the_cache_is_bounded_and_forgets_a_revoked_key() {
        let cache = VerifiedKeys::new(TTL, 2);
        let (a, b, c) = (digest_of("a"), digest_of("b"), digest_of("c"));
        cache.remember(a, "ka", "h", start());
        cache.remember(b, "kb", "h", start() + Duration::seconds(1));
        cache.remember(c, "kc", "h", start() + Duration::seconds(2));
        assert_eq!(cache.len(), 2);
        // The oldest went.
        assert!(!cache.holds(&a, "ka", "h", start() + Duration::seconds(2)));
        assert!(cache.holds(&c, "kc", "h", start() + Duration::seconds(2)));
        cache.forget("kc");
        assert!(!cache.holds(&c, "kc", "h", start() + Duration::seconds(2)));
        assert_eq!(cache.len(), 1);
    }
}
