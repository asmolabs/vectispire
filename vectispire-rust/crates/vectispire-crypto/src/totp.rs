//! The second factor — Java's `Totp`: RFC 6238 over HMAC-SHA1, six digits every thirty seconds, a step
//! either side accepted for the clocks' drift; RFC 4648 Base32 read as leniently as Java reads it; the
//! `otpauth://` URI an authenticator app scans; the backup codes.
//!
//! **Every value here is a contract**: a secret enrolled on the Java control plane is opened and checked
//! here after the switch, and the code an app shows must be the one this side computes. Proven by the
//! JVM's own values (`parity/Totp.java`, `tests/java_parity.rs`), never by re-deriving the formula.
//!
//! **One thing is deliberately not Java's**: a code is compared in constant time, against all three steps
//! of the window whatever matches first. Java's `String.equals` stops at the first differing digit; the
//! answer is the same, the timing no longer says how many digits were right.

use crate::secret_equals;
use crate::token::fill_random;
use hmac::{Hmac, KeyInit as _, Mac};
use sha1::Sha1;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::java_trim;

const STEP_SECONDS: i64 = 30;
const CODE_DIGITS: usize = 6;
const DIGIT_MODULO: u32 = 1_000_000;
const SECRET_BYTES: usize = 20;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// The characters of a backup code, as `Totp.generateBackupCodes` draws them: digits, then lower-case letters.
const BACKUP_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// What `/mfa/setup` hands out: what the app is told, issuer included. Java's `"Vectispire"`.
pub const ISSUER: &str = "Vectispire";

/// How many backup codes an enrolment hands out (`generateBackupCodes(8)`).
pub const BACKUP_CODES: usize = 8;

/// A new secret: 160 random bits, Base32 without padding — 32 characters.
pub fn generate_secret() -> Result<String, crate::RandomFailure> {
    let mut bytes = [0_u8; SECRET_BYTES];
    fill_random(&mut bytes)?;
    Ok(base32_encode(&bytes))
}

/// `Totp.qrCodeUri`: the issuer and the account name as `URLEncoder.encode` writes them — a space as `+`,
/// every byte outside `A-Za-z0-9.-*_` as `%XX` of its UTF-8 — the secret as given.
#[must_use]
pub fn otpauth_uri(username: &str, secret: &str, issuer: &str) -> String {
    let issuer = java_url_encode(issuer);
    format!(
        "otpauth://totp/{issuer}:{}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30",
        java_url_encode(username)
    )
}

/// `URLEncoder.encode(value, UTF_8)` — `application/x-www-form-urlencoded`, which a URI's path is not,
/// and which every authenticator app reads all the same. Kept because the URI is Java's.
fn java_url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// `count` one-time recovery codes, `xxxx-xxxx` over `[0-9a-z]`, each character drawn uniformly — the
/// bytes past the last whole multiple of 36 are drawn again rather than folded, which would favour the
/// first four characters.
pub fn backup_codes(count: usize) -> Result<Vec<String>, crate::RandomFailure> {
    let mut codes = Vec::with_capacity(count);
    while codes.len() < count {
        let mut code = String::with_capacity(9);
        while code.len() < 9 {
            if code.len() == 4 {
                code.push('-');
                continue;
            }
            let mut byte = [0_u8; 1];
            fill_random(&mut byte)?;
            // 252 = 7 × 36: a byte past it is drawn again.
            if byte[0] < 252 {
                let c = BACKUP_ALPHABET[usize::from(byte[0]) % 36];
                code.push(char::from(c));
            }
        }
        // Eight distinct codes, as Java's test asserts: a repeat would be one code spent twice.
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    Ok(codes)
}

/// `Totp.encodeBase32`: RFC 4648's alphabet, no padding, the last group's bits shifted up.
#[must_use]
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet(buffer >> bits));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(alphabet(buffer << (5 - bits)));
    }
    out
}

fn alphabet(index: u32) -> char {
    BASE32
        .get(usize::try_from(index & 0x1F).unwrap_or(0))
        .map_or('A', |&c| char::from(c))
}

/// `Totp.decodeBase32`, **as leniently as Java reads a secret**: upper-cased by the full Unicode mappings
/// (`ß` reads `SS`, `ı` reads `I`), every character outside `A-Z2-7` dropped — spaces, dashes, padding —
/// and the bits past the last whole byte ignored. A secret with no Base32 letter decodes to nothing.
#[must_use]
pub fn base32_decode(secret: &str) -> Vec<u8> {
    let digits: Vec<u32> = secret
        .to_uppercase()
        .bytes()
        .filter_map(|c| {
            BASE32
                .iter()
                .position(|&a| a == c)
                .and_then(|i| u32::try_from(i).ok())
        })
        .collect();
    let mut out = Vec::with_capacity(digits.len() * 5 / 8);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for digit in digits {
        buffer = ((buffer << 5) | digit) & 0x1FFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).unwrap_or(0));
        }
    }
    out
}

/// The time step an instant falls in: Java's `getEpochSecond() / 30`, truncated as Java's `/` is.
#[must_use]
pub fn step_of(at: Instant) -> i64 {
    at.unix_millis().div_euclid(1000) / STEP_SECONDS
}

/// The code of `step` for `key`: HMAC-SHA1 over the step's eight big-endian bytes, RFC 4226's dynamic
/// truncation, six digits with their leading zeros.
fn code_for_step(key: &[u8], step: i64) -> String {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(key) else {
        return String::new();
    };
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(hash.last().copied().unwrap_or(0) & 0x0F);
    let word = hash
        .get(offset..offset + 4)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map_or(0, |bytes| u32::from_be_bytes(bytes) & 0x7FFF_FFFF);
    format!("{:06}", word % DIGIT_MODULO)
}

/// `Totp.generateCode`: the code an app shows at `at`, or `None` for a secret that is no key.
#[must_use]
pub fn code_at(secret: &str, at: Instant) -> Option<String> {
    let key = base32_decode(secret);
    (!key.is_empty()).then(|| code_for_step(&key, step_of(at)))
}

/// `Totp.matchingStep`: the step a code belongs to within the window — the step before `now`, its own,
/// the one after — or `None`. The code is read after `String.trim` and must then be six UTF-16 units;
/// the step, not a yes, so the caller can refuse a step already used.
#[must_use]
pub fn matching_step(secret: &str, code: &str, now: Instant) -> Option<i64> {
    let cleaned = java_trim(code);
    if cleaned.encode_utf16().count() != CODE_DIGITS {
        return None;
    }
    let key = base32_decode(secret);
    if key.is_empty() {
        return None;
    }
    let current = step_of(now);
    // Every candidate is compared, whichever matched: the time taken does not depend on the code.
    (current - 1..=current + 1)
        .map(|step| (step, secret_equals(cleaned, &code_for_step(&key, step))))
        .fold(None, |found, (step, equal)| found.or(equal.then_some(step)))
}

/// The bits of key a secret decodes to — what an enrolment holds against a floor.
#[must_use]
pub fn key_bits(secret: &str) -> usize {
    base32_decode(secret).len() * 8
}

/// Which of the stored backup codes `presented` is, by position — compared in constant time against each
/// of them, whichever matches. `presented` is read after `String.trim`, as Java reads it.
#[must_use]
pub fn backup_code_position(codes: &[&str], presented: &str) -> Option<usize> {
    let cleaned = java_trim(presented);
    codes
        .iter()
        .enumerate()
        .map(|(index, code)| (index, secret_equals(code, cleaned)))
        .fold(None, |found, (index, equal)| {
            found.or(equal.then_some(index))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_160_bits_of_base32() {
        let secret = generate_secret().expect("random");
        assert_eq!(secret.len(), 32);
        assert!(secret.bytes().all(|c| BASE32.contains(&c)));
        assert_eq!(base32_decode(&secret).len(), 20);
        assert_ne!(secret, generate_secret().expect("random"));
    }

    #[test]
    fn backup_codes_are_eight_distinct_and_shaped() {
        let codes = backup_codes(BACKUP_CODES).expect("random");
        assert_eq!(codes.len(), 8);
        for code in &codes {
            assert_eq!(code.len(), 9);
            assert_eq!(code.as_bytes()[4], b'-');
            assert!(
                code.bytes()
                    .enumerate()
                    .all(|(i, c)| i == 4 || BACKUP_ALPHABET.contains(&c))
            );
        }
        let mut sorted = codes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 8);
    }

    #[test]
    fn a_backup_code_is_found_by_position() {
        let codes = ["a1b2-c3d4", "e5f6-g7h8"];
        assert_eq!(backup_code_position(&codes, " e5f6-g7h8 "), Some(1));
        assert_eq!(backup_code_position(&codes, "e5f6-g7h9"), None);
        assert_eq!(backup_code_position(&codes, ""), None);
    }
}
