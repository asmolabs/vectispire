//! Every hash in Vectispire, computed in one place — Java's `Digests`.

use crate::instant::Instant;
use hmac::{Hmac, KeyInit as _, Mac};
use sha2::{Digest, Sha256};

/// The separator of every composite hash: NUL, which no hashed value can contain, so a field
/// cannot imitate a boundary the way a path containing `|` could.
pub const SEPARATOR: char = '\0';

/// SHA-256, lowercase hex.
#[must_use]
pub fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

/// The raw digest over several parts, for a caller feeding another primitive.
#[must_use]
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

/// HMAC-SHA256, lowercase hex. Keyed, and named apart from [`sha256_hex`] on purpose:
/// `sha256(secret ‖ message)` is extensible and is not a MAC.
#[must_use]
pub fn hmac_sha256_hex(key: &[u8], message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap_or_else(|_| {
        unreachable!("HMAC hashes a long key and pads a short one: no length is refused")
    });
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// `MessageDigest.isEqual`, the comparison Java makes of a presented secret: equal bytes, in a time that
/// depends on the length of `expected` alone — never on where the first difference is, nor on how long
/// the guess is, so a caller measuring the answer learns nothing byte by byte.
#[must_use]
pub fn constant_time_equals(expected: &[u8], presented: &[u8]) -> bool {
    if presented.is_empty() {
        return expected.is_empty();
    }
    // Every byte of `expected` is read, each against a byte of `presented` (the first one once the
    // guess is shorter), and the lengths' difference folded in: one pass, whatever the guess.
    let mut difference = expected.len() ^ presented.len();
    for (index, byte) in expected.iter().enumerate() {
        let other = presented
            .get(index)
            .or(presented.first())
            .copied()
            .unwrap_or_default();
        difference |= usize::from(byte ^ other);
    }
    difference == 0
}

/// An ordered list of fields, NUL-separated, hashed.
///
/// `None` and `Some("")` are deliberately the same: both mean "no value", and telling them apart
/// would make the hash depend on how a driver renders an empty column.
#[must_use]
pub fn sha256_fields<'a>(fields: impl IntoIterator<Item = Option<&'a str>>) -> String {
    let mut joined = String::new();
    for (index, field) in fields.into_iter().enumerate() {
        if index > 0 {
            joined.push(SEPARATOR);
        }
        joined.push_str(field.unwrap_or_default());
    }
    sha256_hex(joined)
}

/// An instant's hashed form: ISO-8601, UTC, **exactly three** fraction digits, truncated.
///
/// The width is the contract (Java's `appendInstant(3)`): a format dropping a zero fraction would
/// hash an entry landing on the second one way here and another way there, and the alarm that
/// followed would name integrity when the cause was formatting.
#[must_use]
pub fn canonical_instant(value: Instant) -> String {
    value.canonical_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instant::Duration;

    #[test]
    fn empty_and_absent_fields_hash_alike() {
        assert_eq!(
            sha256_fields([Some("a"), None, Some("b")]),
            sha256_fields([Some("a"), Some(""), Some("b")])
        );
        assert_ne!(
            sha256_fields([Some("a|b"), Some("c")]),
            sha256_fields([Some("a"), Some("b|c")])
        );
    }

    #[test]
    fn instants_always_carry_three_digits_truncated() {
        let on_the_second = Instant::utc(2026, 3, 4, 5, 6, 7).expect("valid");
        assert_eq!(canonical_instant(on_the_second), "2026-03-04T05:06:07.000Z");
        let micro = on_the_second + Duration::microseconds(123_999);
        assert_eq!(canonical_instant(micro), "2026-03-04T05:06:07.123Z");
    }

    #[test]
    fn known_vectors() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // RFC 4231, test case 2.
        assert_eq!(
            hmac_sha256_hex(b"Jefe", "what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
