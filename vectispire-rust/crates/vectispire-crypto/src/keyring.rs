//! The configured keys: the one new values are sealed under, and the ones a rotation still reads.
//!
//! **Only `ENCRYPTION_KEY` seals.** The keys were once a list whose first entry sealed: with
//! `ENCRYPTION_KEY` unset and `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` set, a key being rotated *away from*
//! became the one new values were sealed under, and the census called the values it opened `current`.
//! The two roles are separate fields here, so a caller that seals asks for [`Keyring::current`] and is
//! answered `None` when there is none — never handed a previous key.

use crate::cipher::{Decrypted, SecretState, open, seal};
use crate::{Context, EncryptionKey};
use vectispire_kernel::secret::Secret;

/// Why nothing was sealed.
#[derive(Debug, thiserror::Error)]
pub enum SealFailure {
    /// No `ENCRYPTION_KEY`: previous keys only open, so there is no key to seal under.
    #[error("no current encryption key is configured")]
    NoCurrentKey,
    #[error("the system's random source failed: {0}")]
    Random(#[from] crate::RandomFailure),
}

/// The current key, if one is configured, and the previous ones, which only open.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Keyring {
    current: Option<EncryptionKey>,
    /// Never the current key again: a key listed as both is tried once, as the current one.
    previous: Vec<EncryptionKey>,
}

impl Keyring {
    /// `current` from `ENCRYPTION_KEY`, `previous` from `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` in their order;
    /// a repeated key is kept once.
    #[must_use]
    pub fn new(
        current: Option<EncryptionKey>,
        previous: impl IntoIterator<Item = EncryptionKey>,
    ) -> Self {
        let mut kept: Vec<EncryptionKey> = Vec::new();
        for key in previous {
            if current.as_ref() != Some(&key) && !kept.contains(&key) {
                kept.push(key);
            }
        }
        Self {
            current,
            previous: kept,
        }
    }

    /// No key at all: nothing can be sealed nor opened.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The key new values are sealed under — `None` without `ENCRYPTION_KEY`, whatever previous keys are
    /// listed: the routes that store a secret then answer `encryption-key-missing`.
    #[must_use]
    pub const fn current(&self) -> Option<&EncryptionKey> {
        self.current.as_ref()
    }

    /// Seals `plain` for `context` under the current key — **the only way to seal**: a previous key is one being
    /// rotated away from, and a value sealed under it would have to be moved again. An empty value stays empty,
    /// as in Java: a column that held `""` keeps meaning "not set".
    ///
    /// # Errors
    /// [`SealFailure::NoCurrentKey`] without `ENCRYPTION_KEY` (even for an empty value: a caller that seals must
    /// be able to), [`SealFailure::Random`] when the system's random source fails.
    pub fn seal(&self, plain: &str, context: &Context) -> Result<String, SealFailure> {
        let key = self.current.as_ref().ok_or(SealFailure::NoCurrentKey)?;
        Ok(seal(key, plain, context)?)
    }

    /// Whether no key is configured, current or previous.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.current.is_none() && self.previous.is_empty()
    }

    /// Every key that opens, the current one first.
    pub fn readers(&self) -> impl Iterator<Item = &EncryptionKey> {
        self.current.iter().chain(&self.previous)
    }

    /// Opens `sealed` with the current key, then each previous one. **`Current` only when the current key
    /// opened it**: a value a previous key opens is `PreviousKey` even when no current key is set, so the
    /// census never calls a rotation finished that has not begun. There is no fallback without associated
    /// data: it would be one more way of accepting a relocated ciphertext.
    #[must_use]
    pub fn open(&self, sealed: &str, context: &Context) -> Decrypted {
        let current = self
            .current
            .iter()
            .find_map(|key| open(key, sealed, context))
            .map(|plain| (plain, SecretState::Current));
        current
            .or_else(|| {
                self.previous
                    .iter()
                    .find_map(|key| open(key, sealed, context))
                    .map(|plain| (plain, SecretState::PreviousKey))
            })
            .map_or(
                Decrypted {
                    plain: Secret::default(),
                    state: SecretState::Unreadable,
                },
                |(plain, state)| Decrypted { plain, state },
            )
    }
}

/// One key, current — a fixture that seals as a deployment with that `ENCRYPTION_KEY` would.
impl From<EncryptionKey> for Keyring {
    fn from(key: EncryptionKey) -> Self {
        Self::new(Some(key), [])
    }
}

/// The first key current, the rest previous — for tests and fixtures that list keys in that order. A
/// deployment's keyring is built by [`Keyring::new`] from the two settings, which keeps the roles apart.
impl From<Vec<EncryptionKey>> for Keyring {
    fn from(keys: Vec<EncryptionKey>) -> Self {
        let mut keys = keys.into_iter();
        let current = keys.next();
        Self::new(current, keys)
    }
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("current", &self.current.is_some())
            .field("previous", &self.previous.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn key(seed: u8) -> EncryptionKey {
        EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([seed; 32]))
            .expect("key")
    }

    /// The defect this type exists for: previous keys alone seal nothing and call nothing current.
    #[test]
    fn a_previous_key_never_seals_nor_reads_as_current() {
        let context = Context::ticket_token();
        let sealed = Keyring::from(key(1)).seal("t", &context).expect("seal");

        let previous_only = Keyring::new(None, [key(1)]);
        assert!(previous_only.current().is_none());
        assert!(!previous_only.is_empty());
        assert!(matches!(
            previous_only.seal("t", &context),
            Err(SealFailure::NoCurrentKey)
        ));
        let opened = previous_only.open(&sealed, &context);
        assert_eq!(
            (opened.plain.expose(), opened.state),
            ("t", SecretState::PreviousKey)
        );

        let rotating = Keyring::new(Some(key(2)), [key(1)]);
        assert_eq!(rotating.current(), Some(&key(2)));
        assert_eq!(
            rotating.open(&sealed, &context).state,
            SecretState::PreviousKey
        );
        let resealed = rotating.seal("t", &context).expect("seal");
        assert_eq!(
            rotating.open(&resealed, &context).state,
            SecretState::Current
        );

        assert_eq!(
            Keyring::new(Some(key(3)), []).open(&sealed, &context).state,
            SecretState::Unreadable
        );
        assert_eq!(
            Keyring::none().open(&sealed, &context).state,
            SecretState::Unreadable
        );
        assert!(Keyring::none().is_empty());
    }

    #[test]
    fn a_key_listed_twice_is_tried_once_as_current() {
        let ring = Keyring::new(Some(key(1)), [key(1), key(2), key(2)]);
        assert_eq!(ring.readers().count(), 2);
        assert_eq!(
            format!("{ring:?}"),
            "Keyring { current: true, previous: 1 }"
        );
        let listed: Keyring = vec![key(4), key(5)].into();
        assert_eq!(listed.current(), Some(&key(4)));
        assert_eq!(listed.readers().count(), 2);
    }
}
