//! A signer's public key as registration reads it — BouncyCastle's `PemReader` and
//! `SubjectPublicKeyInfo`, as `PluginSignature.requireKey` uses them: one PEM block, `PUBLIC KEY`, of a
//! kind cosign verifies — ECDSA on P-256, P-384 or P-521, Ed25519, or RSA of at least 2048 bits.
//!
//! **Written from BouncyCastle's behaviour, not measured on it**: the JDK alone has no PEM reader, so
//! `parity/` cannot run it. What is stored and hashed — the key text, normalized — is the manifest's,
//! proven by the JVM; this only decides which keys a governor may register.

use base64::Engine as _;

const ID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const SECP256R1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const SECP521R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const ED25519: &[u8] = &[0x2B, 0x65, 0x70];
const MIN_RSA_BITS: usize = 2048;

/// Why a key is refused, in Java's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum KeyRefusal {
    #[error("The signer's public key is not a readable PEM public key.")]
    Unreadable,
    #[error(
        "The signer's public key is one PEM block, BEGIN PUBLIC KEY — as `cosign generate-key-pair` writes cosign.pub."
    )]
    NotOnePublicKey,
    #[error("An ECDSA signer's key is on P-256, P-384 or P-521.")]
    Curve,
    #[error("The signer's RSA key is not readable.")]
    RsaUnreadable,
    #[error("An RSA signer's key has at least 2048 bits.")]
    RsaTooShort,
    #[error("The signer's key is ECDSA, Ed25519 or RSA — the kinds cosign verifies.")]
    Kind,
}

/// One PEM object: its type and its decoded content.
struct PemObject {
    kind: String,
    content: Vec<u8>,
}

/// `PemReader.readPemObject` from `lines`: the next `-----BEGIN …-----` line, its body up to the
/// matching end, headers (`Name: value`) skipped. `Ok(None)` when no object begins.
fn read_object<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
) -> Result<Option<PemObject>, KeyRefusal> {
    let kind = loop {
        let Some(line) = lines.next() else {
            return Ok(None);
        };
        if let Some(kind) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
        {
            break kind.to_owned();
        }
    };
    let end = format!("-----END {kind}-----");
    let mut body = String::new();
    loop {
        let line = lines.next().ok_or(KeyRefusal::Unreadable)?;
        if line == end {
            break;
        }
        if line.contains(':') {
            continue;
        }
        body.push_str(line.trim());
    }
    let content = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| KeyRefusal::Unreadable)?;
    Ok(Some(PemObject { kind, content }))
}

/// A DER element: its tag and its content.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0_usize, |acc, b| (acc << 8) | usize::from(*b));
        (length, &rest[count..])
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

/// The bit length of a DER INTEGER's magnitude, as `BigInteger.bitLength` reads a positive one.
fn bit_length(integer: &[u8]) -> usize {
    let digits: &[u8] = {
        let start = integer
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(integer.len());
        &integer[start..]
    };
    digits.first().map_or(0, |first| {
        (digits.len() - 1) * 8 + (8 - first.leading_zeros() as usize)
    })
}

/// `PluginSignature.requireKey`'s reading, after its length and character checks.
///
/// # Errors
/// [`KeyRefusal`], the first thing wrong.
pub(super) fn require_key(pem: &str) -> Result<(), KeyRefusal> {
    let mut lines = pem.lines();
    let object = read_object(&mut lines)?;
    let more = object.is_some() && read_object(&mut lines)?.is_some();
    let Some(object) = object.filter(|o| o.kind == "PUBLIC KEY" && !more) else {
        return Err(KeyRefusal::NotOnePublicKey);
    };
    let (0x30, info, _) = element(&object.content).ok_or(KeyRefusal::Unreadable)? else {
        return Err(KeyRefusal::Unreadable);
    };
    let (0x30, algorithm, rest) = element(info).ok_or(KeyRefusal::Unreadable)? else {
        return Err(KeyRefusal::Unreadable);
    };
    let (0x03, bits, _) = element(rest).ok_or(KeyRefusal::Unreadable)? else {
        return Err(KeyRefusal::Unreadable);
    };
    let (0x06, oid, parameters) = element(algorithm).ok_or(KeyRefusal::Unreadable)? else {
        return Err(KeyRefusal::Unreadable);
    };
    if oid == ID_EC_PUBLIC_KEY {
        return match element(parameters) {
            Some((0x06, curve, _)) if [SECP256R1, SECP384R1, SECP521R1].contains(&curve) => Ok(()),
            _ => Err(KeyRefusal::Curve),
        };
    }
    if oid == RSA_ENCRYPTION {
        // The BIT STRING's first byte counts its unused bits; the key follows.
        let key = bits
            .split_first()
            .map(|(_, key)| key)
            .ok_or(KeyRefusal::RsaUnreadable)?;
        let Some((0x30, sequence, _)) = element(key) else {
            return Err(KeyRefusal::RsaUnreadable);
        };
        let Some((0x02, modulus, _)) = element(sequence) else {
            return Err(KeyRefusal::RsaUnreadable);
        };
        return if bit_length(modulus) < MIN_RSA_BITS {
            Err(KeyRefusal::RsaTooShort)
        } else {
            Ok(())
        };
    }
    if oid == ED25519 {
        return Ok(());
    }
    Err(KeyRefusal::Kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `openssl genpkey -algorithm ed25519 | openssl pkey -pubout`.
    const ED: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n";
    /// A P-256 key, as `cosign generate-key-pair` writes cosign.pub.
    const P256: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPN7XEtkCzyus2ZwqnFt8tp2WNzuo\n4NxvrTQ6a6nHisX6NdcJMhsw5ZFVpXiMtCB6jaXP5E8uiv3kZrVS7bfMGw==\n-----END PUBLIC KEY-----\n";

    #[test]
    fn the_kinds_cosign_verifies_are_read() {
        assert_eq!(require_key(ED), Ok(()));
        assert_eq!(require_key(P256), Ok(()));
    }

    #[test]
    fn anything_else_is_refused_in_javas_words() {
        assert_eq!(require_key("not a key"), Err(KeyRefusal::NotOnePublicKey));
        assert_eq!(
            require_key(&format!("{ED}{ED}")),
            Err(KeyRefusal::NotOnePublicKey)
        );
        assert_eq!(
            require_key(&ED.replace("PUBLIC KEY", "CERTIFICATE")),
            Err(KeyRefusal::NotOnePublicKey)
        );
        assert_eq!(
            require_key("-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----\n"),
            Err(KeyRefusal::Unreadable)
        );
        assert_eq!(
            require_key("-----BEGIN PUBLIC KEY-----\nMCow\n"),
            Err(KeyRefusal::Unreadable)
        );
        // secp256k1, which cosign does not verify.
        let k1 = "-----BEGIN PUBLIC KEY-----\nMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEcdNfXcnZIfk2Taml2h3ut8Nro4gWBUzy\nDUwvP8v22hgHid4OIZ1qeFvldCEC0hAso7yHMwcj4QYzbCgH/qwwXw==\n-----END PUBLIC KEY-----\n";
        assert_eq!(require_key(k1), Err(KeyRefusal::Curve));
    }

    #[test]
    fn an_rsa_key_has_at_least_2048_bits() {
        let rsa = |bits: usize| {
            let modulus = {
                let mut m = vec![0x00, 0x80];
                m.extend(std::iter::repeat_n(0x01, bits / 8 - 1));
                m
            };
            let der_len = |n: usize| -> Vec<u8> {
                if n < 0x80 {
                    vec![u8::try_from(n).unwrap_or(0)]
                } else {
                    vec![
                        0x82,
                        u8::try_from(n >> 8).unwrap_or(0),
                        u8::try_from(n & 0xFF).unwrap_or(0),
                    ]
                }
            };
            let wrap = |tag: u8, content: &[u8]| {
                let mut out = vec![tag];
                out.extend(der_len(content.len()));
                out.extend_from_slice(content);
                out
            };
            let mut key = wrap(0x02, &modulus);
            key.extend(wrap(0x02, &[0x01, 0x00, 0x01]));
            let key = wrap(0x30, &key);
            let mut bit_string = vec![0x00];
            bit_string.extend(key);
            let mut algorithm = wrap(0x06, RSA_ENCRYPTION);
            algorithm.extend([0x05, 0x00]);
            let mut info = wrap(0x30, &algorithm);
            info.extend(wrap(0x03, &bit_string));
            let der = wrap(0x30, &info);
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                base64::engine::general_purpose::STANDARD.encode(der)
            )
        };
        assert_eq!(require_key(&rsa(2048)), Ok(()));
        assert_eq!(require_key(&rsa(1024)), Err(KeyRefusal::RsaTooShort));
    }
}
