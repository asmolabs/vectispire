//! What single sign-on needs of cryptography: the ID token's signature checked against the provider's
//! published keys, and the random values that bind an authorization request to the browser that started
//! it (state, nonce, PKCE).
//!
//! **RS256 only, as Java's client accepts.** Spring Security's `OidcIdTokenDecoderFactory` resolves the
//! algorithm to RS256 unless told otherwise, and Java told it nothing; every provider signs ID tokens with
//! it by default (Keycloak, Entra ID, Google, Okta). The algorithm is this client's decision, never the
//! token's: a header naming `none`, `HS256` — the public key used as an HMAC secret — or any other is
//! refused before a key is looked at, and the key is chosen among the provider's RSA signing keys, by
//! `kid` when the header names one. A key the header itself carries or points at (`jwk`, `jku`, `x5u`) is
//! never read: the provider's keys come from its discovery document, fetched by the server.
//!
//! **Verification only, on `ring`** — already in the graph as rustls's provider. RSA here is a public-key
//! operation; RUSTSEC-2023-0071 (the Marvin attack) is a timing side channel against whoever holds an RSA
//! *private* key, which this process never does (see `deny.toml`). A modulus below 2048 bits is refused
//! (`RSA_PKCS1_2048_8192_SHA256`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt;

/// Why an ID token's signature is not accepted. The sentences say what failed, never what the token held.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwsError {
    #[error("the ID token is not a compact JWS")]
    Malformed,
    #[error("the ID token is signed with {0}, and only RS256 is accepted")]
    Algorithm(String),
    #[error("the ID token names critical header parameters this client does not understand")]
    Critical,
    #[error("none of the provider's published keys matches the ID token's")]
    UnknownKey,
    #[error("the ID token's signature does not verify")]
    Signature,
    #[error("the provider's key set cannot be read ({0})")]
    Keys(String),
}

/// The provider's RSA signing keys, from its `jwks_uri`.
#[derive(Clone, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<RsaKey>,
}

#[derive(Clone, PartialEq, Eq)]
struct RsaKey {
    kid: Option<String>,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.keys.iter().map(|k| k.kid.as_deref().unwrap_or("-")))
            .finish()
    }
}

#[derive(Deserialize)]
struct JwkDocument {
    keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default, rename = "use")]
    usage: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

impl KeySet {
    /// The RSA keys of a JWK set that may verify an RS256 signature: `kty` `RSA`, `use` absent or `sig`,
    /// `alg` absent or `RS256` (Nimbus's `JWSVerificationKeySelector`). Every other key — an encryption
    /// key, an EC or an octet key, one whose members do not read — is left out, not refused: a provider
    /// publishes several kinds.
    ///
    /// # Errors
    /// [`JwsError::Keys`] when the document is not a JWK set.
    pub fn parse(document: &str) -> Result<Self, JwsError> {
        let set: JwkDocument =
            serde_json::from_str(document).map_err(|e| JwsError::Keys(e.to_string()))?;
        let keys = set
            .keys
            .into_iter()
            .filter_map(|value| serde_json::from_value::<Jwk>(value).ok())
            .filter(|jwk| {
                jwk.kty == "RSA"
                    && jwk.usage.as_deref().is_none_or(|u| u == "sig")
                    && jwk.alg.as_deref().is_none_or(|a| a == "RS256")
            })
            .filter_map(|jwk| {
                let modulus = URL_SAFE_NO_PAD.decode(jwk.n?).ok()?;
                let exponent = URL_SAFE_NO_PAD.decode(jwk.e?).ok()?;
                Some(RsaKey {
                    kid: jwk.kid,
                    // A JWK's modulus has no leading zero byte (RFC 7518 §6.3.1.1); some producers add
                    // one, which `ring` would refuse.
                    modulus: without_leading_zeros(modulus),
                    exponent: without_leading_zeros(exponent),
                })
            })
            .collect();
        Ok(Self { keys })
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Whether a key could verify a token naming `kid` — when not, the set is worth fetching again: the
    /// provider has rotated.
    #[must_use]
    pub fn knows(&self, kid: Option<&str>) -> bool {
        self.candidates(kid).next().is_some()
    }

    fn candidates<'a>(&'a self, kid: Option<&'a str>) -> impl Iterator<Item = &'a RsaKey> + 'a {
        self.keys
            .iter()
            .filter(move |key| kid.is_none_or(|wanted| key.kid.as_deref() == Some(wanted)))
    }
}

fn without_leading_zeros(mut bytes: Vec<u8>) -> Vec<u8> {
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    bytes.drain(..zeros.min(bytes.len().saturating_sub(1)));
    bytes
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// A compact JWS read but not yet verified: the key it names, to know whether to fetch the set again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unverified<'a> {
    pub kid: Option<String>,
    signing_input: &'a str,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// Reads a compact JWS — three base64url parts — and its header, refusing any algorithm but RS256 and
/// any critical parameter.
///
/// # Errors
/// [`JwsError::Malformed`], [`JwsError::Algorithm`], [`JwsError::Critical`].
pub fn read(token: &str) -> Result<Unverified<'_>, JwsError> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Malformed);
    };
    let decode = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| JwsError::Malformed)
    };
    let header_bytes = decode(header)?;
    let parsed: Header = serde_json::from_slice(&header_bytes).map_err(|_| JwsError::Malformed)?;
    if parsed.alg != "RS256" {
        // The name is the token's: bounded, so a log line cannot be made to carry a paragraph.
        return Err(JwsError::Algorithm(parsed.alg.chars().take(16).collect()));
    }
    if parsed.crit.is_some() {
        return Err(JwsError::Critical);
    }
    let signature = decode(signature)?;
    if signature.is_empty() {
        return Err(JwsError::Malformed);
    }
    Ok(Unverified {
        kid: parsed.kid,
        signing_input: &token[..header.len() + 1 + payload.len()],
        payload: decode(payload)?,
        signature,
    })
}

impl Unverified<'_> {
    /// The payload, once a key of `keys` — the one the header names, or any when it names none —
    /// verifies the signature.
    ///
    /// # Errors
    /// [`JwsError::UnknownKey`] when no key matches, [`JwsError::Signature`] when none verifies.
    pub fn verify(self, keys: &KeySet) -> Result<Vec<u8>, JwsError> {
        let mut candidates = keys.candidates(self.kid.as_deref()).peekable();
        if candidates.peek().is_none() {
            return Err(JwsError::UnknownKey);
        }
        let verified = candidates.any(|key| {
            RsaPublicKeyComponents {
                n: &key.modulus,
                e: &key.exponent,
            }
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                self.signing_input.as_bytes(),
                &self.signature,
            )
            .is_ok()
        });
        if verified {
            Ok(self.payload)
        } else {
            Err(JwsError::Signature)
        }
    }
}

/// What one authorization request carries and the callback must match, all from the OS random source:
/// the `state` (32 bytes), the `nonce` (96 bytes, as Spring generates it — the provider is sent its
/// hash) and the PKCE verifier (96 bytes: 128 characters, RFC 7636's longest).
pub struct AuthorizationSecrets {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
}

impl fmt::Debug for AuthorizationSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationSecrets(<redacted>)")
    }
}

impl AuthorizationSecrets {
    /// # Errors
    /// The OS random source failed.
    pub fn generate() -> Result<Self, rand_core::Error> {
        let random = |n| crate::random_bytes(n).map(|bytes| URL_SAFE_NO_PAD.encode(bytes));
        Ok(Self {
            state: random(32)?,
            nonce: random(96)?,
            code_verifier: random(96)?,
        })
    }
}

/// `base64url(SHA-256(value))`, no padding: the nonce as the provider is sent it and the ID token carries
/// it (Spring's `createHash`), and the PKCE `S256` challenge of a verifier (RFC 7636 §4.2).
#[must_use]
pub fn s256(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7636, appendix B.
    #[test]
    fn the_pkce_challenge_is_rfc_7636s() {
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn the_algorithm_is_this_clients_never_the_tokens() {
        let part = |json: &str| URL_SAFE_NO_PAD.encode(json);
        for alg in ["none", "HS256", "ES256", "RS512", "PS256", "rs256"] {
            let token = format!(
                "{}.{}.c2ln",
                part(&format!(r#"{{"alg":"{alg}"}}"#)),
                part("{}")
            );
            assert_eq!(
                read(&token).err(),
                Some(JwsError::Algorithm(alg.to_owned())),
                "{alg}"
            );
        }
        let unsigned = format!("{}.{}.", part(r#"{"alg":"RS256"}"#), part("{}"));
        assert_eq!(read(&unsigned).err(), Some(JwsError::Malformed));
        let critical = format!(
            "{}.{}.c2ln",
            part(r#"{"alg":"RS256","crit":["b64"],"b64":false}"#),
            part("{}")
        );
        assert_eq!(read(&critical).err(), Some(JwsError::Critical));
        assert_eq!(read("a.b").err(), Some(JwsError::Malformed));
        assert_eq!(read("a.b.c.d").err(), Some(JwsError::Malformed));
    }

    #[test]
    fn only_rsa_signing_keys_are_kept() {
        let keys = KeySet::parse(
            r#"{"keys":[
                {"kty":"RSA","kid":"sig","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"},
                {"kty":"RSA","kid":"enc","use":"enc","n":"AQAB","e":"AQAB"},
                {"kty":"RSA","kid":"ps","alg":"PS256","n":"AQAB","e":"AQAB"},
                {"kty":"EC","kid":"ec","crv":"P-256","x":"AQAB","y":"AQAB"},
                {"kty":"RSA","kid":"broken","n":"!!","e":"AQAB"},
                {"kty":"RSA","n":"AAEC","e":"AQAB"}
            ]}"#,
        )
        .expect("a set");
        assert_eq!(format!("{keys:?}"), r#"["sig", "-"]"#);
        assert!(keys.knows(Some("sig")));
        assert!(!keys.knows(Some("enc")));
        assert!(keys.knows(None));
        assert!(KeySet::parse("{}").is_err());
        assert_eq!(without_leading_zeros(vec![0, 0, 1]), vec![1]);
        assert_eq!(without_leading_zeros(vec![0]), vec![0]);
    }
}
